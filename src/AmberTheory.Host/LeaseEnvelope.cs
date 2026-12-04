using System;
using System.Buffers;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AmberTheory.Host;

/// <summary>
/// The most a lease for one class of task may hold, written and approved by the operator. It is to a
/// task's lease what the guest's ceiling is to every lease: a request inside it proceeds, and one
/// outside it is refused before a lease is asked for.
///
/// It exists because the ceiling is too wide to be the only bound on a lease somebody else writes.
/// The ceiling <c>provision</c> installs admits every binary in six system directories. An envelope
/// names the handful one kind of task may run and the hosts it may reach, and everything inside it is
/// approved in advance - which is the operator's decision to make once, and nobody else's to make at all.
///
/// The file names every field. A missing one is not a default here any more than it is in the
/// daemon's request: an approval has to be of something somebody wrote down.
/// </summary>
public sealed class LeaseEnvelope
{
    /// <summary>The largest file read as an envelope. A real one is a few hundred bytes.</summary>
    public const int MaxFileChars = 16 * 1024;

    private static readonly string[] Fields =
    {
        "schema", "taskClass", "description", "executables", "egressHosts", "protectedPaths", "readOnlyFs",
        "durationSeconds", "maxMemoryBytes", "maxCpuPercent", "maxPids", "allowsInterpreters",
    };

    /// <summary>
    /// Shells and language runtimes, by the name they are installed under. With one of these on a
    /// lease's list the list no longer says what the lease can compute: the kernel still judges every
    /// program it starts, but not what it does in its own process. It is a list of the usual ones, not
    /// of every program that can be made to run code, and it does not claim to be.
    /// </summary>
    private static readonly HashSet<string> InterpreterNames = new(StringComparer.Ordinal)
    {
        "sh", "ash", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "python", "pypy", "perl", "ruby",
        "node", "nodejs", "php", "lua", "awk", "gawk", "mawk", "nawk", "tclsh", "pwsh", "deno", "bun",
    };

    private readonly EgressHostRule[] _hostRules;

    private LeaseEnvelope(string taskClass, string description, bool allowsInterpreters, LeaseTemplate maximum)
    {
        TaskClass = taskClass;
        Description = description;
        AllowsInterpreters = allowsInterpreters;
        Maximum = maximum;
        _hostRules = maximum.EgressHosts.Select(entry => EgressHostRule.TryParse(entry, out EgressHostRule rule) ? rule : null!).ToArray();

        var buffer = new ArrayBufferWriter<byte>();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            json.WriteStartObject();
            json.WriteNumber("schema", 1);
            json.WriteString("taskClass", taskClass);
            json.WriteString("description", description);
            maximum.WriteFields(json);
            json.WriteBoolean("allowsInterpreters", allowsInterpreters);
            json.WriteEndObject();
        }

        CanonicalJson = Encoding.UTF8.GetString(buffer.WrittenSpan);
        Sha256 = Convert.ToHexStringLower(SHA256.HashData(buffer.WrittenSpan));
    }

    /// <summary>The name a caller asks by: lower-case letters and digits in hyphenated words, at most 48 characters.</summary>
    public string TaskClass { get; }

    /// <summary>The operator's own sentence about the class. Part of what is approved, and never read as policy.</summary>
    public string Description { get; }

    /// <summary>Whether the operator approved a shell or interpreter on the list, knowing what that gives up.</summary>
    public bool AllowsInterpreters { get; }

    /// <summary>The widest lease the class may have. Every lease admitted under this envelope is no wider.</summary>
    public LeaseTemplate Maximum { get; }

    /// <summary>The envelope in the one form it is hashed, stored and compared in. Parsing it yields this envelope again.</summary>
    public string CanonicalJson { get; }

    /// <summary>Lower-case hex SHA-256 of <see cref="CanonicalJson"/>: what the operator approves, exactly.</summary>
    public string Sha256 { get; }

    /// <summary>The executables on the list that are shells or interpreters.</summary>
    public IReadOnlyList<string> Interpreters => Maximum.Executables.Where(IsInterpreter).ToArray();

    /// <summary>Whether one of this envelope's host rules admits everything <paramref name="rule"/> does.</summary>
    public bool Covers(EgressHostRule rule) => _hostRules.Any(mine => mine.Covers(rule));

    /// <summary>
    /// Reads an envelope, or says in one sentence why the text is not one. An unknown field, a missing
    /// field, a field written twice, or an interpreter nobody acknowledged each refuses the whole file.
    /// </summary>
    public static LeaseEnvelope Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > MaxFileChars)
        {
            throw new InvalidOperationException($"Not an envelope: it is not a JSON object of at most {MaxFileChars} characters.");
        }

        string? problem;
        LeaseEnvelope? envelope = null;
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 4 });
            problem = Read(document.RootElement, out envelope);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            // Text that is not JSON, a number where a string belongs, or a lease field the template refuses.
            problem = ex.Message;
        }

        return problem is null ? envelope! : throw new InvalidOperationException("Not an envelope: " + problem);
    }

    private static string? Read(JsonElement root, out LeaseEnvelope? envelope)
    {
        envelope = null;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return "it is not a JSON object.";
        }

        string[] written = root.EnumerateObject().Select(field => field.Name).ToArray();
        if (written.Except(Fields, StringComparer.Ordinal).FirstOrDefault() is { } unknown)
        {
            return $"'{unknown}' is not a field of an envelope.";
        }

        if (Fields.Except(written, StringComparer.Ordinal).FirstOrDefault() is { } missing)
        {
            return $"it does not say '{missing}'. Every field is written out: a missing one is not a default.";
        }

        if (written.Length != Fields.Length)
        {
            return "it writes a field twice.";
        }

        if (root.GetProperty("schema").GetInt32() != 1)
        {
            return "only schema 1 is understood.";
        }

        string taskClass = root.GetProperty("taskClass").GetString() ?? string.Empty;
        if (!IsTaskClass(taskClass))
        {
            return "taskClass is lower-case letters and digits in hyphenated words, at most 48 characters.";
        }

        string description = root.GetProperty("description").GetString() ?? string.Empty;
        if (description.Length is 0 or > 200 || description.Any(c => c is < ' ' or > '~' or '"' or '\\'))
        {
            return "description is 1 to 200 printable ASCII characters, without quotes or backslashes.";
        }

        var read = new LeaseEnvelope(taskClass, description, root.GetProperty("allowsInterpreters").GetBoolean(), LeaseTemplate.Read(root));
        if (!read.AllowsInterpreters && read.Interpreters is { Count: > 0 } interpreters)
        {
            return $"{string.Join(", ", interpreters)} {(interpreters.Count == 1 ? "is a shell or interpreter" : "are shells or interpreters")}. "
                + "With one on the list, the list no longer bounds what a lease can compute. Remove it, or set allowsInterpreters to true to approve that.";
        }

        envelope = read;
        return null;
    }

    public static bool IsTaskClass(string name) =>
        name is { Length: > 0 and <= 48 } && Regex.IsMatch(name, "\\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\\z");

    /// <summary>Whether an executable is installed under a shell's or interpreter's name, with or without a version on it.</summary>
    public static bool IsInterpreter(string executable)
    {
        string name = executable[(executable.LastIndexOf('/') + 1)..];
        // python3, python3.12, lua5.4, php8.3: the version is not part of what the program is.
        return InterpreterNames.Contains(name.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '.'));
    }
}
