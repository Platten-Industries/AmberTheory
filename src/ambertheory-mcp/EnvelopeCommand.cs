using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;
using AmberTheory.Host;
using AmberTheory.Infrastructure.Data;
using AmberTheory.Infrastructure.Data.Audit;

namespace AmberTheoryMcp;

/// <summary>
/// `ambertheory-mcp envelope`: how an envelope comes into force, and the only way one does.
///
/// It is a command and not a tool for the reason an approval is worth anything: the party asking for
/// a wider lease must not be the party that grants it. The server's `confirm_tool` hands its token to
/// the calling session, so an agent can answer its own question; nothing here is reachable from a
/// session at all. On the stdio bridge that is still short of proof of who approved, because any
/// process running as the operator can run this command too - what it does give is a ledger row for
/// every envelope in force, written in the same transaction that puts it there.
///
/// Approval takes the hash the review printed. A file can change between being read and being
/// approved; what goes into force is what the operator saw, or nothing.
/// </summary>
public static class EnvelopeCommand
{
    /// <param name="dbPath">The database the server reads: an approval made anywhere else is one no server sees.</param>
    /// <param name="actor">Who is approving, as the ledger writes an identity.</param>
    public static async Task<int> RunAsync(
        McpServerCommand.Envelope command,
        TextWriter output,
        string dbPath,
        string actor,
        CancellationToken ct = default,
        string? defaultKeyRoot = null)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(output);

        try
        {
            return await ActAsync(command, output, dbPath, actor, defaultKeyRoot, ct);
        }
        catch (SqliteException ex)
        {
            // Said in a sentence, and never as "nothing is in force": a database that is busy, damaged
            // or not a database has not answered that question. An approval and its ledger row are one
            // transaction, so one that failed before its commit left neither.
            output.WriteLine($"The database at {dbPath} could not be used: {ex.Message}");
            output.WriteLine("That is not an answer about what is in force. 'ambertheory-mcp envelope --list' gives one when the database can be read.");
            return McpServerCommand.UsageExitCode;
        }
    }

    private static async Task<int> ActAsync(
        McpServerCommand.Envelope command,
        TextWriter output,
        string dbPath,
        string actor,
        string? defaultKeyRoot,
        CancellationToken ct)
    {
        if (command.List)
        {
            return List(output, dbPath);
        }

        if (command.WithdrawTaskClass is { } taskClass)
        {
            if (!File.Exists(dbPath))
            {
                output.WriteLine($"No envelope is in force for task class '{taskClass}': there is no database at {dbPath}.");
                return McpServerCommand.UsageExitCode;
            }

            var (withdrawStore, withdrawLedger, refusal) = await OpenAsync(dbPath, command.LedgerKeyPath, defaultKeyRoot);
            if (refusal is not null)
            {
                output.WriteLine(refusal);
                return McpServerCommand.UsageExitCode;
            }

            if (!await withdrawStore!.WithdrawAsync(taskClass, actor, withdrawLedger!, ct))
            {
                output.WriteLine($"No envelope is in force for task class '{taskClass}'. Nothing was changed.");
                return McpServerCommand.UsageExitCode;
            }

            output.WriteLine($"Withdrawn: task class '{taskClass}' has no envelope in force, and what its tasks ran under is forgotten.");
            output.WriteLine("run_task refuses the class until an envelope is approved for it again.");
            return 0;
        }

        LeaseEnvelope envelope;
        try
        {
            // Sized before it is read: an envelope is a few hundred bytes, and this is not the place
            // to find out how large a file somebody can point a command at.
            if (new FileInfo(command.Path!).Length > 4 * LeaseEnvelope.MaxFileChars)
            {
                throw new InvalidOperationException("Not an envelope: the file is far larger than one.");
            }

            envelope = LeaseEnvelope.Parse(await File.ReadAllTextAsync(command.Path!, ct));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            output.WriteLine($"{command.Path}: {ex.Message}");
            return McpServerCommand.UsageExitCode;
        }

        if (command.ApproveSha256 is null)
        {
            Review(output, envelope, command.Path!, InForce(dbPath, envelope.TaskClass));
            return 0;
        }

        if (!string.Equals(command.ApproveSha256, envelope.Sha256, StringComparison.Ordinal))
        {
            output.WriteLine($"Not approved. The file's envelope is sha256 {envelope.Sha256},");
            output.WriteLine($"and --approve named            sha256 {command.ApproveSha256}.");
            output.WriteLine("Review the file again: what is approved is what was read, or nothing.");
            return McpServerCommand.UsageExitCode;
        }

        var (store, ledger, problem) = await OpenAsync(dbPath, command.LedgerKeyPath, defaultKeyRoot);
        if (problem is not null)
        {
            output.WriteLine(problem);
            return McpServerCommand.UsageExitCode;
        }

        string? replaced = await store!.ApproveAsync(envelope, actor, ledger!, ct);
        output.WriteLine($"Approved: task class '{envelope.TaskClass}' is bounded by envelope sha256 {envelope.Sha256}.");
        output.WriteLine(replaced is null
            ? "The approval is in the audit ledger. run_task admits a lease for this class from now on, inside the envelope."
            : $"It replaces sha256 {replaced}; what tasks ran under that one is forgotten. The approval is in the audit ledger.");
        return 0;
    }

    /// <summary>
    /// Asks the database without opening it to write. A question creates nothing: not the file, on a
    /// host that never approved an envelope, and not the envelope tables, in a database older than
    /// they are - which is what its first read then trips on, and means nothing is in force. The
    /// database's own bytes do not change. Beside one in WAL mode SQLite may leave an empty -wal
    /// file and its -shm index: a reader needs them and, opened read-only, cannot remove them.
    /// </summary>
    private static T Ask<T>(string dbPath, Func<TaskEnvelopeStore, T> question, T nothingInForce)
    {
        if (!File.Exists(dbPath))
        {
            return nothingInForce;
        }

        try
        {
            return question(TaskEnvelopeStore.ReadOnly(dbPath));
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 1 && ex.Message.Contains("no such table", StringComparison.Ordinal))
        {
            // Only this failure is the answer "nothing": the database is older than envelopes. One
            // that is busy, damaged or not a database fails with another code and goes to the caller,
            // because a question that was not answered is not a no.
            return nothingInForce;
        }
        catch (EnvelopeNotInForceException)
        {
            // A row that is not what was approved is not in force. Only the store's own verdict:
            // any other failure has not answered the question.
            return nothingInForce;
        }
    }

    private static int List(TextWriter output, string dbPath)
    {
        var approved = Ask<IReadOnlyList<ApprovedEnvelope>>(dbPath, store => store.List(), Array.Empty<ApprovedEnvelope>());
        if (approved.Count == 0)
        {
            output.WriteLine("No task envelope is in force. run_task refuses every task class.");
            return 0;
        }

        output.WriteLine("Task envelopes in force:");
        foreach (ApprovedEnvelope envelope in approved)
        {
            // Each row is read the way run_task reads it. A row somebody edited in the database is
            // refused there, and this list is where an operator looks to see what is in force: it
            // must not be the one place that says otherwise.
            output.WriteLine(InForce(dbPath, envelope.TaskClass) == envelope.Sha256
                ? $"  {envelope.TaskClass}  sha256 {envelope.Sha256}  approved {envelope.ApprovedAtUtc.ToString("u", CultureInfo.InvariantCulture)} by {envelope.ApprovedBy}"
                : $"  {envelope.TaskClass}  NOT IN FORCE: the stored row is not the envelope that was approved (it names sha256 {envelope.Sha256}). Approve the envelope again.");
        }

        return 0;
    }

    private static string? InForce(string dbPath, string taskClass) => Ask<string?>(dbPath, store => store.Find(taskClass)?.Sha256, null);

    private static void Review(TextWriter output, LeaseEnvelope envelope, string path, string? inForce)
    {
        LeaseTemplate most = envelope.Maximum;
        output.WriteLine("AmberTheory task envelope - review (nothing is changed)");
        output.WriteLine();
        output.WriteLine($"  task class    {envelope.TaskClass}");
        output.WriteLine($"  description   {envelope.Description}");
        output.WriteLine($"  sha256        {envelope.Sha256}");
        output.WriteLine();
        output.WriteLine("  A run_task lease for this class may hold at most:");
        output.WriteLine($"    executables      {string.Join(", ", most.Executables)}");
        output.WriteLine($"    hosts by name    {(most.EgressHosts.Count == 0 ? "none: no network" : string.Join(", ", most.EgressHosts))}");
        output.WriteLine($"    protected paths  {(most.ProtectedPaths.Count == 0 ? "the daemon's own and the ceiling's" : string.Join(", ", most.ProtectedPaths) + ", with the daemon's own and the ceiling's")}");
        output.WriteLine("    working dir      a workspace the daemon makes for each run and removes after it");
        output.WriteLine($"    workspace        {(most.ReadOnlyFs ? "read-only" : "writable")}");
        output.WriteLine($"    duration         {most.DurationSeconds} s");
        output.WriteLine($"    limits           {most.MaxMemoryBytes / (1024 * 1024)} MiB, {most.MaxCpuPercent}% of a CPU, {most.MaxPids} processes");
        output.WriteLine();
        if (envelope.Interpreters is { Count: > 0 } interpreters)
        {
            output.WriteLine($"  NOTE: {string.Join(", ", interpreters)} {(interpreters.Count == 1 ? "is a shell or interpreter" : "are shells or interpreters")}.");
            output.WriteLine("  A lease holding one can compute anything that program can; the list then bounds");
            output.WriteLine("  which programs start, and the hosts, the jail and the limits bound the rest.");
            output.WriteLine();
        }

        output.WriteLine("  Inside this, run_task asks nobody: the caller chooses executables and hosts from");
        output.WriteLine("  these lists, and nothing else. Outside it, a request is refused before any lease.");
        output.WriteLine("  The guest's ceiling and the server's --egress-host policy bound every lease as well.");
        output.WriteLine();
        output.WriteLine(inForce is null
            ? "  No envelope is in force for this class."
            : inForce == envelope.Sha256 ? "  This envelope is already in force." : $"  In force now: sha256 {inForce}. Approving this one replaces it.");
        output.WriteLine();
        output.WriteLine("  To approve exactly what is shown:");
        output.WriteLine($"    ambertheory-mcp envelope \"{path}\" --approve {envelope.Sha256}");
    }

    /// <summary>The store and the ledger on one database, or the sentence that says why not.</summary>
    private static async Task<(TaskEnvelopeStore? Store, SqliteChainedAuditLedger? Ledger, string? Refusal)> OpenAsync(
        string dbPath,
        string? ledgerKeyPath,
        string? defaultKeyRoot)
    {
        byte[]? ledgerKey;
        try
        {
            ledgerKey = ledgerKeyPath is not null
                ? LedgerKeyFile.Read(ledgerKeyPath)
                : defaultKeyRoot is not null
                    ? HostLedgerKeyStore.EnsureDefaultKey(defaultKeyRoot)
                    : null;
        }
        catch (InvalidOperationException ex)
        {
            return (null, null, ex.Message);
        }

        // The server's own refusal, for its own reason: an approval nobody can chain is not recorded.
        var chain = await SqliteChainedAuditLedger.InspectAsync(dbPath, ledgerKey);
        if (chain.Keyed && chain.KeyMatches != true)
        {
            return (null, null, ledgerKey is null
                ? $"The audit ledger at {dbPath} is keyed. Re-run with --ledger-key <file>."
                : $"The audit ledger at {dbPath} was not keyed by {ledgerKeyPath ?? HostLedgerKeyStore.DefaultKeyPath(defaultKeyRoot!)}.");
        }

        var context = new SqliteStorageContext(dbPath);
        string? markerPath = defaultKeyRoot is not null ? HostLedgerKeyStore.MarkerPathFor(defaultKeyRoot, dbPath) : null;
        return (new TaskEnvelopeStore(context), new SqliteChainedAuditLedger(context, ledgerKey, markerPath), null);
    }
}
