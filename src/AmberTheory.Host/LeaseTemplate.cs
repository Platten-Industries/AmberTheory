using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using AmberTheory.Core.Interfaces;

namespace AmberTheory.Host;

/// <summary>
/// A lease-shaped policy with nothing of any one run in it: which executables, which hosts by name,
/// which paths are protected, and the clamps. No mission id, no working directory, no resolved
/// address and no inode, so two runs of one template hash alike.
///
/// That is what was missing. The daemon's effectivePolicySha256 covers the mission id and the working
/// directory, and LeaseRunFacts.HashLease hashes a LeaseSpec that holds the mission id, so no digest
/// named a policy apart from the run it was installed for - and nothing could be approved, remembered
/// or audited by a name that changes every time it is used.
///
/// The canonical text is fixed-order JSON over sorted lists, in characters every JSON writer emits
/// as themselves, so the digest can be recomputed from the text by anything that can hash a string.
/// </summary>
public sealed class LeaseTemplate
{
    /// <summary>The most entries any one list holds. The daemon's own maps are far larger; a policy a person approves is not.</summary>
    public const int MaxEntries = 32;

    private static readonly JsonWriterOptions Writer = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private LeaseTemplate(string[] executables, string[] egressHosts, string[] protectedPaths, bool readOnlyFs,
        uint durationSeconds, ulong maxMemoryBytes, uint maxCpuPercent, uint maxPids)
    {
        Executables = executables;
        EgressHosts = egressHosts;
        ProtectedPaths = protectedPaths;
        ReadOnlyFs = readOnlyFs;
        DurationSeconds = durationSeconds;
        MaxMemoryBytes = maxMemoryBytes;
        MaxCpuPercent = maxCpuPercent;
        MaxPids = maxPids;

        var buffer = new ArrayBufferWriter<byte>();
        using (var json = new Utf8JsonWriter(buffer, Writer))
        {
            json.WriteStartObject();
            json.WriteNumber("schema", 1);
            WriteFields(json);
            json.WriteEndObject();
        }

        CanonicalJson = Encoding.UTF8.GetString(buffer.WrittenSpan);
        Sha256 = Convert.ToHexStringLower(SHA256.HashData(buffer.WrittenSpan));
    }

    /// <summary>Absolute guest paths, sorted, each once.</summary>
    public IReadOnlyList<string> Executables { get; }

    /// <summary>Host rules as <see cref="EgressHostRule"/> writes them, <c>name:port</c> or <c>*.suffix:port</c>, sorted, each once.</summary>
    public IReadOnlyList<string> EgressHosts { get; }

    /// <summary>Paths protected beyond the two the daemon always guards and the ceiling's. Sorted, each once.</summary>
    public IReadOnlyList<string> ProtectedPaths { get; }

    public bool ReadOnlyFs { get; }
    public uint DurationSeconds { get; }
    public ulong MaxMemoryBytes { get; }
    public uint MaxCpuPercent { get; }
    public uint MaxPids { get; }

    /// <summary>The exact text <see cref="Sha256"/> is the digest of.</summary>
    public string CanonicalJson { get; }

    /// <summary>Lower-case hex SHA-256 of <see cref="CanonicalJson"/> in UTF-8.</summary>
    public string Sha256 { get; }

    /// <summary>
    /// A template from its parts, or a <see cref="FormatException"/> naming the first part that will
    /// not do. Nothing is repaired: an entry that is not what it should be refuses the template.
    /// </summary>
    public static LeaseTemplate Of(IEnumerable<string> executables, IEnumerable<string> egressHosts, IEnumerable<string> protectedPaths,
        bool readOnlyFs, uint durationSeconds, ulong maxMemoryBytes, uint maxCpuPercent, uint maxPids)
    {
        string[] execs = Paths(executables, "executable");
        if (execs.Length == 0)
        {
            throw new FormatException("a lease that names no executable can run nothing.");
        }

        string[] hosts = Entries(egressHosts, "egress host", entry => EgressHostRule.TryParse(entry, out EgressHostRule rule)
            ? rule.ToString()
            : throw new FormatException($"'{entry}' is not a host rule. Write name, name:port, *.suffix or *.suffix:port, in lower case, never an address."));

        // The compiler's range for a lease, and the daemon's default ceiling: seconds, not hours.
        if (durationSeconds is < 5 or > 300)
        {
            throw new FormatException($"durationSeconds {durationSeconds} is outside 5 to 300.");
        }

        if (maxMemoryBytes < 1024 * 1024 || maxCpuPercent is < 1 or > 100 || maxPids is < 1 or > 1024)
        {
            throw new FormatException("limits need at least 1 MiB of memory, 1 to 100 percent of a CPU and 1 to 1024 processes.");
        }

        return new LeaseTemplate(execs, hosts, Paths(protectedPaths, "protected path"), readOnlyFs, durationSeconds, maxMemoryBytes, maxCpuPercent, maxPids);
    }

    /// <summary>
    /// Reads a template back from its canonical text. Text this class would not have written - another
    /// order, a spare field, an unsorted list - is refused, so what is read is what was hashed.
    /// </summary>
    public static LeaseTemplate Parse(string canonicalJson)
    {
        ArgumentNullException.ThrowIfNull(canonicalJson);
        try
        {
            using var document = JsonDocument.Parse(canonicalJson);
            var template = Read(document.RootElement);
            return template.CanonicalJson == canonicalJson
                ? template
                : throw new FormatException("the text is not a lease template in its canonical form.");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException)
        {
            throw new FormatException("the text is not a lease template.", ex);
        }
    }

    /// <summary>The lease fields of an object that also carries others, as an envelope's file does.</summary>
    internal static LeaseTemplate Read(JsonElement source) => Of(
        Strings(source.GetProperty("executables")),
        Strings(source.GetProperty("egressHosts")),
        Strings(source.GetProperty("protectedPaths")),
        source.GetProperty("readOnlyFs").GetBoolean(),
        source.GetProperty("durationSeconds").GetUInt32(),
        source.GetProperty("maxMemoryBytes").GetUInt64(),
        source.GetProperty("maxCpuPercent").GetUInt32(),
        source.GetProperty("maxPids").GetUInt32());

    /// <summary>The lease fields in their one order, for this class's own text and for an envelope's.</summary>
    internal void WriteFields(Utf8JsonWriter json)
    {
        WriteList(json, "executables", Executables);
        WriteList(json, "egressHosts", EgressHosts);
        WriteList(json, "protectedPaths", ProtectedPaths);
        json.WriteBoolean("readOnlyFs", ReadOnlyFs);
        json.WriteNumber("durationSeconds", DurationSeconds);
        json.WriteNumber("maxMemoryBytes", MaxMemoryBytes);
        json.WriteNumber("maxCpuPercent", MaxCpuPercent);
        json.WriteNumber("maxPids", MaxPids);
    }

    /// <summary>
    /// This template as one run's lease. The workspace is the daemon's to make and remove, the lease
    /// runs only where the daemon is enforcing, and the two paths the daemon always guards are named
    /// with the template's own, as every other lease this host writes names them.
    /// </summary>
    public LeaseSpec ToLease(Guid missionId, string workingDirectory) => new(
        LeaseId: missionId,
        WorkingDirectory: workingDirectory,
        AllowNetwork: EgressHosts.Count > 0,
        AllowedEgressIps: Array.Empty<string>(),
        AllowedEgressPorts: Array.Empty<uint>(),
        ReadOnlyFs: ReadOnlyFs,
        ProtectedInodes: new[] { "/etc/shadow", "/etc/sudoers" }.Concat(ProtectedPaths).Distinct(StringComparer.Ordinal)
            .Select(path => new InodeIdentifierModel(0, 0, path)).ToArray(),
        AllowedExecInodes: Executables.Select(path => new InodeIdentifierModel(0, 0, path)).ToArray(),
        LeaseDurationSeconds: DurationSeconds,
        Limits: new LeaseResourceLimits(MaxMemoryBytes, MaxCpuPercent, MaxPids),
        EphemeralWorkspace: true,
        RequireEnforcing: true,
        // Null, not empty, for a lease with no network: the bridge reads null as "names no hosts".
        AllowedEgressHosts: EgressHosts.Count > 0 ? EgressHosts : null);

    /// <summary>
    /// An absolute guest path written in characters that need no escaping anywhere it travels: this
    /// host's JSON, the daemon's, a shell a person pastes it into. Anything else is refused by name.
    /// </summary>
    public static bool IsGuestPath(string path) =>
        path is { Length: > 1 and <= 255 } && path[0] == '/' && path[^1] != '/'
        && path.Split('/').Skip(1).All(part => part is not ("" or "." or ".."))
        && path.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '/' or '.' or '_' or '-' or '@');

    private static string[] Paths(IEnumerable<string> paths, string what) => Entries(paths, what, path => IsGuestPath(path)
        ? path
        : throw new FormatException($"{what} '{path}' is not an absolute guest path of letters, digits, '.', '_', '-' and '@', without '.' or '..' parts."));

    private static string[] Entries(IEnumerable<string> entries, string what, Func<string, string> canonical)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var seen = new SortedSet<string>(StringComparer.Ordinal);
        foreach (string entry in entries)
        {
            if (entry is null || !seen.Add(canonical(entry)))
            {
                throw new FormatException($"{what} '{entry}' is named twice, or is not a string.");
            }

            if (seen.Count > MaxEntries)
            {
                throw new FormatException($"more than {MaxEntries.ToString(CultureInfo.InvariantCulture)} {what} entries.");
            }
        }

        return seen.ToArray();
    }

    private static IEnumerable<string> Strings(JsonElement list) =>
        list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Select(entry => entry.ValueKind == JsonValueKind.String ? entry.GetString()! : throw new FormatException("a list entry is not a string.")).ToArray()
            : throw new FormatException("a list is not a list.");

    private static void WriteList(Utf8JsonWriter json, string name, IReadOnlyList<string> entries)
    {
        json.WriteStartArray(name);
        foreach (string entry in entries)
        {
            json.WriteStringValue(entry);
        }

        json.WriteEndArray();
    }
}
