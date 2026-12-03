using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;
using AmberTheory.Infrastructure.Data;
using AmberTheory.Infrastructure.Data.Audit;

namespace AmberTheory.Host;

/// <summary>One approved envelope, as <c>ambertheory-mcp envelope --list</c> shows it.</summary>
public sealed record ApprovedEnvelope(string TaskClass, string Sha256, string ApprovedBy, DateTimeOffset ApprovedAtUtc);

/// <summary>
/// The store's verdict that a stored envelope is not the one that was approved. It has a type of its
/// own because the database driver reports its faults in the same family: a connection closed under a
/// query is an <see cref="ObjectDisposedException"/>, which is an <see cref="InvalidOperationException"/>
/// too. A caller that caught the family would report a fault as "nothing is in force", which is an
/// answer the fault never gave.
/// </summary>
public sealed class EnvelopeNotInForceException(string message, Exception? inner = null) : InvalidOperationException(message, inner);

/// <summary>
/// The envelopes the operator approved, and the lease each task last ran under without a refusal.
///
/// Two tables, two kinds of fact. An envelope row is a decision: the approval command writes it in
/// the same transaction as the ledger row that records it, so an approval never exists without its
/// ledger row. A remembered template is a measurement taken under one of those decisions. It is
/// keyed by the task and the envelope's hash together, so replacing or withdrawing an envelope
/// leaves every template remembered under it unreachable, and they are deleted with it.
///
/// A row's text is not trusted for being here: an envelope is parsed and hashed again on every read,
/// and a remembered template goes through admission like a request. That catches a row whose text
/// no longer matches the hash stored beside it. It does not consult the ledger: whoever can write
/// this database can put a whole row in force, text and hash together, that no ledger row records.
/// </summary>
public sealed class TaskEnvelopeStore
{
    /// <summary>Remembered templates kept per envelope. A caller decides how many distinct tasks it runs; this does not grow with it.</summary>
    public const int MaxRememberedPerEnvelope = 256;

    // Each statement is the store's own text, planned in StorageIndexTests against the schema.
    public const string FindEnvelope = "SELECT EnvelopeSha256, EnvelopeJson FROM TaskEnvelopes WHERE TaskClass = $class;";
    public const string ListEnvelopes = "SELECT TaskClass, EnvelopeSha256, ApprovedBy, ApprovedAtUtc FROM TaskEnvelopes ORDER BY TaskClass;";
    public const string FindRemembered = "SELECT EnvelopeSha256, TemplateSha256, TemplateJson FROM TaskTemplates WHERE TaskKey = $key;";
    public const string ForgetRemembered = "DELETE FROM TaskTemplates WHERE EnvelopeSha256 = $sha;";
    public const string TrimRemembered = @"
        DELETE FROM TaskTemplates WHERE EnvelopeSha256 = $sha AND TaskKey NOT IN (
            SELECT TaskKey FROM TaskTemplates WHERE EnvelopeSha256 = $sha ORDER BY RecordedAtUtc DESC LIMIT $limit);";

    private readonly SqliteStorageContext? _writable;
    private readonly Func<SqliteConnection> _open;

    public TaskEnvelopeStore(SqliteStorageContext context)
    {
        _writable = context ?? throw new ArgumentNullException(nameof(context));
        _open = context.CreateConnection;
    }

    private TaskEnvelopeStore(string readOnlyPath) => _open = () =>
    {
        // Unpooled, so no handle outlives the look: a review that left the file held would be the one
        // thing it did to a database it says it does not change.
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = readOnlyPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        connection.Open();
        return connection;
    };

    /// <summary>
    /// A store that can only be asked what is in force. Opening a database the ordinary way creates
    /// whatever tables it lacks, which is a change; a review that says it changes nothing has to be
    /// able to look without doing that. A database with no envelope tables throws a
    /// <see cref="SqliteException"/> on the first read, which a caller reads as "nothing in force".
    /// </summary>
    public static TaskEnvelopeStore ReadOnly(string dbPath) => new(dbPath);

    private SqliteStorageContext Writable => _writable ?? throw new InvalidOperationException("This envelope store was opened to read and cannot be written.");

    /// <summary>
    /// The task a call is, for remembering: the envelope it runs under, its class, its command and its
    /// arguments. An envelope approved again under another hash is another task, so nothing remembered
    /// under the old one is ever read under the new.
    /// </summary>
    public static string TaskKey(LeaseEnvelope envelope, string command, IReadOnlyList<string> argv)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var buffer = new ArrayBufferWriter<byte>();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            json.WriteStartObject();
            json.WriteString("envelopeSha256", envelope.Sha256);
            json.WriteString("taskClass", envelope.TaskClass);
            json.WriteString("command", command);
            json.WriteStartArray("argv");
            foreach (string argument in argv)
            {
                json.WriteStringValue(argument);
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        return Convert.ToHexStringLower(SHA256.HashData(buffer.WrittenSpan));
    }

    /// <summary>
    /// Records the approval and puts the envelope in force, together or not at all. An envelope
    /// already approved for the class is replaced, and what was remembered under it is forgotten.
    /// </summary>
    /// <returns>The hash of the envelope this one replaced, or null when the class had none.</returns>
    public async Task<string?> ApproveAsync(LeaseEnvelope envelope, string approvedBy, SqliteChainedAuditLedger ledger, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        RequireSameDatabase(ledger);

        await using var connection = Writable.CreateConnection();
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct);
        string? replaced = Scalar(connection, transaction, "SELECT EnvelopeSha256 FROM TaskEnvelopes WHERE TaskClass = $class;", ("$class", envelope.TaskClass));

        // The whole envelope goes into the row: the ledger says what was approved, not only its name.
        await ledger.AppendWithinAsync(connection, transaction, Guid.NewGuid(), "task-envelope", "ENVELOPE_APPROVED",
            JsonSerializer.Serialize(new { taskClass = envelope.TaskClass, envelopeSha256 = envelope.Sha256, replacedSha256 = replaced, envelope = envelope.CanonicalJson }),
            approvedBy, ct);

        Execute(connection, transaction, @"
            INSERT INTO TaskEnvelopes (TaskClass, EnvelopeSha256, EnvelopeJson, ApprovedBy, ApprovedAtUtc)
            VALUES ($class, $sha, $json, $by, $at)
            ON CONFLICT(TaskClass) DO UPDATE SET EnvelopeSha256 = excluded.EnvelopeSha256, EnvelopeJson = excluded.EnvelopeJson,
                ApprovedBy = excluded.ApprovedBy, ApprovedAtUtc = excluded.ApprovedAtUtc;",
            ("$class", envelope.TaskClass), ("$sha", envelope.Sha256), ("$json", envelope.CanonicalJson), ("$by", approvedBy), ("$at", Stamp(DateTimeOffset.UtcNow)));
        if (replaced is not null && replaced != envelope.Sha256)
        {
            Execute(connection, transaction, ForgetRemembered, ("$sha", replaced));
        }

        await transaction.CommitAsync(ct);
        return replaced == envelope.Sha256 ? null : replaced;
    }

    /// <summary>Takes a class's envelope out of force, with the ledger row that says so. False when it had none.</summary>
    public async Task<bool> WithdrawAsync(string taskClass, string withdrawnBy, SqliteChainedAuditLedger ledger, CancellationToken ct = default)
    {
        RequireSameDatabase(ledger);
        await using var connection = Writable.CreateConnection();
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct);
        if (Scalar(connection, transaction, "SELECT EnvelopeSha256 FROM TaskEnvelopes WHERE TaskClass = $class;", ("$class", taskClass)) is not { } sha)
        {
            return false;
        }

        await ledger.AppendWithinAsync(connection, transaction, Guid.NewGuid(), "task-envelope", "ENVELOPE_WITHDRAWN",
            JsonSerializer.Serialize(new { taskClass, envelopeSha256 = sha }), withdrawnBy, ct);
        Execute(connection, transaction, "DELETE FROM TaskEnvelopes WHERE TaskClass = $class;", ("$class", taskClass));
        Execute(connection, transaction, ForgetRemembered, ("$sha", sha));
        await transaction.CommitAsync(ct);
        return true;
    }

    /// <summary>
    /// The envelope in force for a class, or null. A row whose text no longer hashes to the hash
    /// stored beside it throws <see cref="EnvelopeNotInForceException"/>: an envelope whose text or
    /// hash somebody edited is not one anybody approved. A row replaced whole, text and hash
    /// together, is not caught here. Anything else thrown here is a fault, not that verdict.
    /// </summary>
    public LeaseEnvelope? Find(string taskClass)
    {
        using var connection = _open();
        using var command = connection.CreateCommand();
        command.CommandText = FindEnvelope;
        command.Parameters.AddWithValue("$class", taskClass);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        string sha = reader.GetString(0), json = reader.GetString(1);
        LeaseEnvelope envelope;
        try
        {
            envelope = LeaseEnvelope.Parse(json);
        }
        catch (InvalidOperationException ex)
        {
            throw new EnvelopeNotInForceException($"The stored envelope for task class '{taskClass}' cannot be read, so it is not in force: {ex.Message}", ex);
        }

        return envelope.Sha256 == sha && envelope.CanonicalJson == json && envelope.TaskClass == taskClass
            ? envelope
            : throw new EnvelopeNotInForceException($"The stored envelope for task class '{taskClass}' is not the one that was approved, so it is not in force. Approve it again.");
    }

    public IReadOnlyList<ApprovedEnvelope> List()
    {
        using var connection = _open();
        using var command = connection.CreateCommand();
        command.CommandText = ListEnvelopes;
        var approved = new List<ApprovedEnvelope>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            approved.Add(new ApprovedEnvelope(reader.GetString(0), reader.GetString(1), reader.GetString(2),
                DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
        }

        return approved;
    }

    /// <summary>
    /// What this task last ran under without a refusal, or null. A row that does not read back as the
    /// template it names is treated as nothing remembered: it could widen nothing either way, since
    /// admission judges it again, and a task with nothing remembered simply starts from its least.
    /// </summary>
    public LeaseTemplate? Remembered(string taskKey, LeaseEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        using var connection = _open();
        using var command = connection.CreateCommand();
        command.CommandText = FindRemembered;
        command.Parameters.AddWithValue("$key", taskKey);
        using var reader = command.ExecuteReader();
        if (!reader.Read() || reader.GetString(0) != envelope.Sha256)
        {
            return null;
        }

        try
        {
            var template = LeaseTemplate.Parse(reader.GetString(2));
            return template.Sha256 == reader.GetString(1) ? template : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Remembers the lease a task just ran under without a refusal, and keeps the newest <see cref="MaxRememberedPerEnvelope"/> per envelope.</summary>
    public void Remember(string taskKey, LeaseEnvelope envelope, LeaseTemplate template, Guid missionId)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(template);
        using var connection = Writable.CreateConnection();
        using var transaction = connection.BeginTransaction();
        Execute(connection, transaction, @"
            INSERT INTO TaskTemplates (TaskKey, EnvelopeSha256, TemplateSha256, TemplateJson, LeaseId, RecordedAtUtc)
            VALUES ($key, $sha, $template, $json, $mission, $at)
            ON CONFLICT(TaskKey) DO UPDATE SET EnvelopeSha256 = excluded.EnvelopeSha256, TemplateSha256 = excluded.TemplateSha256,
                TemplateJson = excluded.TemplateJson, LeaseId = excluded.LeaseId, RecordedAtUtc = excluded.RecordedAtUtc;",
            ("$key", taskKey), ("$sha", envelope.Sha256), ("$template", template.Sha256), ("$json", template.CanonicalJson),
            ("$mission", missionId.ToString("D")), ("$at", Stamp(DateTimeOffset.UtcNow)));
        Execute(connection, transaction, TrimRemembered, ("$sha", envelope.Sha256), ("$limit", MaxRememberedPerEnvelope));
        transaction.Commit();
    }

    // Round-trip text in UTC, so the newest sorts last as text and the index orders it without a function.
    private static string Stamp(DateTimeOffset at) => at.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    private void RequireSameDatabase(SqliteChainedAuditLedger ledger)
    {
        ArgumentNullException.ThrowIfNull(ledger);
        if (!string.Equals(Path.GetFullPath(ledger.DatabasePath), Path.GetFullPath(Writable.DatabasePath),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            throw new InvalidOperationException("An approval and its ledger row commit together, so the ledger must be in the envelope database.");
        }
    }

    private static string? Scalar(SqliteConnection connection, SqliteTransaction transaction, string text, params (string Name, object Value)[] parameters)
    {
        using var command = Command(connection, transaction, text, parameters);
        return command.ExecuteScalar() as string;
    }

    private static void Execute(SqliteConnection connection, SqliteTransaction transaction, string text, params (string Name, object Value)[] parameters)
    {
        using var command = Command(connection, transaction, text, parameters);
        command.ExecuteNonQuery();
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction transaction, string text, (string Name, object Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = text;
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        return command;
    }
}
