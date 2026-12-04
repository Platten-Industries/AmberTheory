using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Host;
using AmberTheory.Infrastructure.Data;
using AmberTheory.Infrastructure.Data.Audit;
using AmberTheory.Infrastructure.Linux;
using AmberTheoryMcp;

namespace AmberTheory.Tests;

/// <summary>
/// A lease written for the call, inside an envelope the operator approved for its class of task.
/// What is under test is authority, not enforcement: that a lease which runs is never wider than the
/// envelope, that only the operator's command puts an envelope in force, and that what is remembered
/// about a task was measured and can widen nothing. The proxy and the daemon are stand-ins; that a
/// real lease holds what it names is the daemon probe's to show, not this file's.
/// </summary>
public sealed class TaskEnvelopeTests : IDisposable
{
    private const string ReleaseNotes = """
        {
          "schema": 1,
          "taskClass": "release-notes",
          "description": "Fetch release notes from two package indexes.",
          "executables": ["/usr/bin/tar", "/usr/bin/curl"],
          "egressHosts": ["pypi.org", "example.com", "*.pythonhosted.org"],
          "protectedPaths": ["/etc/machine-id"],
          "readOnlyFs": false,
          "durationSeconds": 60,
          "maxMemoryBytes": 268435456,
          "maxCpuPercent": 50,
          "maxPids": 50,
          "allowsInterpreters": false
        }
        """;

    private const string ReleaseNotesCanonical =
        """{"schema":1,"taskClass":"release-notes","description":"Fetch release notes from two package indexes.","executables":["/usr/bin/curl","/usr/bin/tar"],"egressHosts":["*.pythonhosted.org:443","example.com:443","pypi.org:443"],"protectedPaths":["/etc/machine-id"],"readOnlyFs":false,"durationSeconds":60,"maxMemoryBytes":268435456,"maxCpuPercent":50,"maxPids":50,"allowsInterpreters":false}""";

    private const string Approver = "windows:the-operator";
    private const ulong Mib256 = 256UL * 1024 * 1024;

    private readonly string _dir = Directory.CreateTempSubdirectory("ambertheory-envelope-").FullName;

    public void Dispose()
    {
        SqlitePools.ReleaseUnder(_dir);
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private static string Sha256Of(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static LeaseTemplate Template(string[] executables, string[] hosts) =>
        LeaseTemplate.Of(executables, hosts, ["/etc/machine-id"], false, 60, Mib256, 50, 50);

    private (SqliteStorageContext Context, TaskEnvelopeStore Store, SqliteChainedAuditLedger Ledger) Database(string name = "ambertheory.db")
    {
        var context = new SqliteStorageContext(Path.Combine(_dir, name));
        return (context, new TaskEnvelopeStore(context), new SqliteChainedAuditLedger(context));
    }

    // ------------------------------------------------------------------ the template

    [Fact]
    public void ATemplateHashesAlikeHoweverItWasWritten_AndNamesNoRun()
    {
        const string canonical =
            """{"schema":1,"executables":["/usr/bin/curl","/usr/bin/tar"],"egressHosts":["example.com:443","pypi.org:443"],"protectedPaths":["/etc/machine-id"],"readOnlyFs":false,"durationSeconds":60,"maxMemoryBytes":268435456,"maxCpuPercent":50,"maxPids":50}""";

        var template = Template(["/usr/bin/tar", "/usr/bin/curl"], ["pypi.org", "example.com:443"]);
        var rewritten = Template(["/usr/bin/curl", "/usr/bin/tar"], ["example.com", "pypi.org:443"]);

        Assert.Equal(canonical, template.CanonicalJson);
        Assert.Equal(Sha256Of(canonical), template.Sha256);
        Assert.Equal(template.Sha256, rewritten.Sha256);
        Assert.Equal(template.Sha256, LeaseTemplate.Parse(canonical).Sha256);
        Assert.NotEqual(template.Sha256, Template(["/usr/bin/curl"], ["example.com", "pypi.org"]).Sha256);

        // Two runs of one template: two leases, one name for the policy both ran under.
        var first = template.ToLease(Guid.NewGuid(), "/var/lib/ambertheory/missions/a");
        var second = template.ToLease(Guid.NewGuid(), "/var/lib/ambertheory/missions/b");
        Assert.NotEqual(LeaseRunFacts.HashLease(first), LeaseRunFacts.HashLease(second));
        Assert.True(first.EphemeralWorkspace && first.RequireEnforcing && first.AllowNetwork);
        Assert.Equal(new[] { "example.com:443", "pypi.org:443" }, first.AllowedEgressHosts);
        Assert.Empty(first.AllowedEgressIps);
        Assert.Equal(new[] { "/usr/bin/curl", "/usr/bin/tar" }, first.AllowedExecInodes.Select(inode => inode.SourcePath));
        Assert.Equal(new[] { "/etc/shadow", "/etc/sudoers", "/etc/machine-id" }, first.ProtectedInodes.Select(inode => inode.SourcePath));
        Assert.Equal((60u, Mib256, 50u, 50u), (first.LeaseDurationSeconds, first.Limits.MaxMemoryBytes, first.Limits.MaxCpuPercent, first.Limits.MaxPids));

        // No hosts is no network, said the way the bridge reads it: a null list, not an empty one.
        var offline = Template(["/usr/bin/tar"], []).ToLease(Guid.NewGuid(), "/var/lib/ambertheory/missions/c");
        Assert.False(offline.AllowNetwork);
        Assert.Null(offline.AllowedEgressHosts);

        // Text this class would not have written is not read back as if it had.
        foreach (string other in new[]
        {
            canonical.Replace("\"schema\":1,", "\"schema\":1,\"workingDirectory\":\"/\","),
            canonical.Replace("[\"/usr/bin/curl\",\"/usr/bin/tar\"]", "[\"/usr/bin/tar\",\"/usr/bin/curl\"]"),
            canonical.Replace(":60,", ":60 ,"),
            canonical.Replace("\"maxPids\":50", "\"maxPids\":\"50\""),
            "[]",
        })
        {
            Assert.Throws<FormatException>(() => LeaseTemplate.Parse(other));
        }
    }

    [Theory]
    [InlineData("curl")]
    [InlineData("/usr/bin/")]
    [InlineData("/usr/bin/../bin/sh")]
    [InlineData("/usr//bin/curl")]
    [InlineData("/usr/bin/cu rl")]
    [InlineData("/usr/bin/curl;id")]
    [InlineData("/usr/bin/curl\n")]
    [InlineData("/usr/bin/сurl")]
    [InlineData("")]
    public void APathThatIsNotOnePlainGuestPathRefusesTheTemplate(string path)
    {
        Assert.False(LeaseTemplate.IsGuestPath(path));
        Assert.Throws<FormatException>(() => Template([path], []));
        Assert.Throws<FormatException>(() => LeaseTemplate.Of(["/usr/bin/curl"], [], [path], false, 60, Mib256, 50, 50));
    }

    [Fact]
    public void ATemplateRefusesWhatItCannotHold()
    {
        Assert.Throws<FormatException>(() => Template([], []));
        Assert.Throws<FormatException>(() => Template(["/usr/bin/curl", "/usr/bin/curl"], []));
        Assert.Throws<FormatException>(() => Template(["/usr/bin/curl"], ["pypi.org", "pypi.org:443"]));
        Assert.Throws<FormatException>(() => Template(["/usr/bin/curl"], ["1.2.3.4"]));
        Assert.Throws<FormatException>(() => Template(["/usr/bin/curl"], ["PyPI.org"]));
        Assert.Throws<FormatException>(() => Template(Enumerable.Range(0, 33).Select(n => $"/usr/bin/tool{n}").ToArray(), []));
        foreach (var (duration, memory, cpu, pids) in new[] { (4u, Mib256, 50u, 50u), (301u, Mib256, 50u, 50u), (60u, 1UL, 50u, 50u), (60u, Mib256, 0u, 50u), (60u, Mib256, 101u, 50u), (60u, Mib256, 50u, 0u) })
        {
            Assert.Throws<FormatException>(() => LeaseTemplate.Of(["/usr/bin/curl"], [], [], false, duration, memory, cpu, pids));
        }
    }

    // ------------------------------------------------------------------ the envelope

    [Fact]
    public void AnEnvelopeIsWhatItsHashSaysHoweverTheFileWasLaidOut()
    {
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);

        Assert.Equal("release-notes", envelope.TaskClass);
        Assert.Equal(ReleaseNotesCanonical, envelope.CanonicalJson);
        Assert.Equal(Sha256Of(ReleaseNotesCanonical), envelope.Sha256);
        // The canonical text is itself an envelope file, and reads back as the same envelope.
        Assert.Equal(envelope.Sha256, LeaseEnvelope.Parse(ReleaseNotesCanonical).Sha256);
        Assert.Equal(envelope.Sha256, LeaseEnvelope.Parse(ReleaseNotes.Replace("\"pypi.org\"", "\"pypi.org:443\"").Replace("\n", "\r\n  ")).Sha256);

        // Anything the operator would read differently is a different envelope, the sentence included.
        Assert.NotEqual(envelope.Sha256, LeaseEnvelope.Parse(ReleaseNotes.Replace("two package", "three package")).Sha256);
        Assert.NotEqual(envelope.Sha256, LeaseEnvelope.Parse(ReleaseNotes.Replace("\"durationSeconds\": 60", "\"durationSeconds\": 61")).Sha256);
        Assert.NotEqual(envelope.Sha256, LeaseEnvelope.Parse(ReleaseNotes.Replace("\"pypi.org\", ", "")).Sha256);

        // The example the documentation shows is this envelope, so neither can drift from what is tested.
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "AmberTheory.sln"))) root = root.Parent;
        Assert.NotNull(root);
        Assert.Equal(envelope.Sha256, LeaseEnvelope.Parse(File.ReadAllText(Path.Combine(root!.FullName, "examples", "task-envelopes", "release-notes.envelope.json"))).Sha256);
        static string Lines(string text) => text.Replace("\r\n", "\n");
        Assert.Contains(Lines(ReleaseNotes).Trim(), Lines(File.ReadAllText(Path.Combine(root.FullName, "docs", "TASK-ENVELOPES.md"))));

        Assert.True(EgressHostRule.TryParse("files.pythonhosted.org", out var below) && envelope.Covers(below));
        Assert.True(EgressHostRule.TryParse("pypi.org:80", out var otherPort) && !envelope.Covers(otherPort));
        // A wildcard is wider than the one name the envelope holds under it.
        Assert.True(EgressHostRule.TryParse("*.example.com", out var wider) && !envelope.Covers(wider));
    }

    [Theory]
    [InlineData("\"readOnlyFs\": false,", "", "does not say 'readOnlyFs'")]
    [InlineData("\"schema\": 1,", "\"schema\": 1, \"workingDirectory\": \"/home\",", "'workingDirectory' is not a field")]
    [InlineData("\"schema\": 1,", "\"schema\": 1, \"maxPids\": 9000,", "writes a field twice")]
    [InlineData("\"schema\": 1,", "\"schema\": 2,", "only schema 1")]
    [InlineData("\"release-notes\"", "\"Release Notes\"", "taskClass is")]
    [InlineData("two package indexes.", "two \\\"package\\\" indexes.", "description is")]
    [InlineData("\"durationSeconds\": 60", "\"durationSeconds\": \"60\"", "Not an envelope")]
    [InlineData("\"durationSeconds\": 60", "\"durationSeconds\": 3600", "outside 5 to 300")]
    [InlineData("\"/usr/bin/tar\"", "\"tar\"", "not an absolute guest path")]
    [InlineData("\"example.com\"", "\"10.0.0.1\"", "not a host rule")]
    [InlineData("\"allowsInterpreters\": false", "\"allowsInterpreters\": \"no\"", "Not an envelope")]
    public void AnEnvelopeThatDoesNotSayExactlyWhatItGrantsIsRefused(string find, string replace, string because)
    {
        Assert.Contains(find, ReleaseNotes);
        var refused = Assert.Throws<InvalidOperationException>(() => LeaseEnvelope.Parse(ReleaseNotes.Replace(find, replace)));
        Assert.StartsWith("Not an envelope: ", refused.Message);
        Assert.Contains(because, refused.Message);
    }

    [Fact]
    public void AnEnvelopeIsOneJsonObjectOfModestSize()
    {
        foreach (string text in new[] { "", "   ", "[]", "\"release-notes\"", "{", ReleaseNotes + new string(' ', LeaseEnvelope.MaxFileChars) })
        {
            Assert.StartsWith("Not an envelope: ", Assert.Throws<InvalidOperationException>(() => LeaseEnvelope.Parse(text)).Message);
        }
    }

    [Fact]
    public void AShellOrInterpreterIsApprovedKnowinglyOrNotAtAll()
    {
        string withPython = ReleaseNotes.Replace("\"/usr/bin/tar\"", "\"/usr/bin/python3\"");

        var refused = Assert.Throws<InvalidOperationException>(() => LeaseEnvelope.Parse(withPython));
        Assert.Contains("/usr/bin/python3 is a shell or interpreter", refused.Message);

        var knowing = LeaseEnvelope.Parse(withPython.Replace("\"allowsInterpreters\": false", "\"allowsInterpreters\": true"));
        Assert.Equal(new[] { "/usr/bin/python3" }, knowing.Interpreters);
        Assert.Empty(LeaseEnvelope.Parse(ReleaseNotes).Interpreters);

        Assert.All(new[] { "/bin/sh", "/bin/bash", "/usr/bin/python3.12", "/usr/bin/lua5.4", "/usr/bin/perl", "/usr/bin/node", "/bin/busybox", "/usr/bin/awk" },
            path => Assert.True(LeaseEnvelope.IsInterpreter(path), path));
        Assert.All(new[] { "/usr/bin/curl", "/usr/bin/tar", "/usr/bin/env", "/usr/bin/git", "/usr/bin/7z", "/usr/bin/sha256sum" },
            path => Assert.False(LeaseEnvelope.IsInterpreter(path), path));
    }

    // ------------------------------------------------------------------ admission

    [Fact]
    public void WhatIsAdmittedIsNoWiderThanTheEnvelopeInAnyDimension()
    {
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);

        // Nothing asked and nothing remembered: one executable, no network, and the envelope's own clamps.
        var least = Assert.IsType<LeaseAdmission.Admitted>(LeaseAdmission.Decide(envelope, "/usr/bin/curl", null, null, null));
        Assert.Equal(LeaseAdmission.CommandAlone, least.Basis);
        Assert.Equal(new[] { "/usr/bin/curl" }, least.Template.Executables);
        Assert.Empty(least.Template.EgressHosts);
        Assert.Equal(envelope.Maximum.ProtectedPaths, least.Template.ProtectedPaths);
        Assert.Equal((envelope.Maximum.DurationSeconds, envelope.Maximum.MaxMemoryBytes, envelope.Maximum.MaxCpuPercent, envelope.Maximum.MaxPids, envelope.Maximum.ReadOnlyFs),
            (least.Template.DurationSeconds, least.Template.MaxMemoryBytes, least.Template.MaxCpuPercent, least.Template.MaxPids, least.Template.ReadOnlyFs));

        // Asked for by name, inside the lists: a name under the wildcard, the wildcard itself, another executable.
        var asked = Assert.IsType<LeaseAdmission.Admitted>(LeaseAdmission.Decide(envelope, "/usr/bin/curl",
            ["/usr/bin/tar", "/usr/bin/curl"], ["files.pythonhosted.org", "example.com", "*.pythonhosted.org", "example.com:443"], null));
        Assert.Equal(LeaseAdmission.AsRequested, asked.Basis);
        Assert.Equal(new[] { "/usr/bin/curl", "/usr/bin/tar" }, asked.Template.Executables);
        Assert.Equal(new[] { "*.pythonhosted.org:443", "example.com:443", "files.pythonhosted.org:443" }, asked.Template.EgressHosts);

        // Outside: named, and nothing admitted in its place.
        (string Command, string[]? Executables, string[]? Hosts, string[] OutsideExecutables, string[] OutsideHosts)[] outside =
        [
            ("/usr/bin/curl", null, ["evil.example"], [], ["evil.example:443"]),
            ("/usr/bin/curl", null, ["example.com", "pypi.org:80"], [], ["pypi.org:80"]),
            ("/usr/bin/curl", null, ["*.example.com"], [], ["*.example.com:443"]),
            ("/usr/bin/curl", null, ["pythonhosted.org"], [], ["pythonhosted.org:443"]),
            ("/usr/bin/curl", ["/bin/sh"], null, ["/bin/sh"], []),
            ("/usr/bin/wget", null, null, ["/usr/bin/wget"], []),
            ("/usr/bin/wget", ["/bin/sh"], ["evil.example"], ["/bin/sh", "/usr/bin/wget"], ["evil.example:443"]),
        ];
        foreach (var request in outside)
        {
            var refused = Assert.IsType<LeaseAdmission.Refused>(LeaseAdmission.Decide(envelope, request.Command, request.Executables, request.Hosts, null));
            Assert.Equal(request.OutsideExecutables, refused.OutsideExecutables);
            Assert.Equal(request.OutsideHosts, refused.OutsideHosts);
            Assert.Contains("outside the envelope approved for task class 'release-notes'", refused.Reason);
        }

        // Not a request at all: refused as written, never repaired, and nothing offered for approval.
        foreach (var (command, hosts) in new[] { ("curl", (string[]?)null), ("/usr/bin/curl", ["not a host"]), ("/usr/bin/curl", ["1.2.3.4"]), ("/usr/bin/curl", ["*.org"]), ("/usr/bin/curl", Enumerable.Repeat("example.com", 33).ToArray()) })
        {
            var malformed = Assert.IsType<LeaseAdmission.Refused>(LeaseAdmission.Decide(envelope, command, null, hosts, null));
            Assert.Empty(malformed.OutsideExecutables);
            Assert.Empty(malformed.OutsideHosts);
        }
    }

    [Fact]
    public void WhatIsRememberedIsUsedWhenNothingIsAsked_AndIsJudgedAgainEveryTime()
    {
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);
        var remembered = Template(["/usr/bin/curl", "/usr/bin/tar"], ["pypi.org"]);

        var reused = Assert.IsType<LeaseAdmission.Admitted>(LeaseAdmission.Decide(envelope, "/usr/bin/curl", null, null, remembered));
        Assert.Equal(LeaseAdmission.Remembered, reused.Basis);
        Assert.Equal(remembered.Sha256, reused.Template.Sha256);

        // A list the caller states is exactly what it states, which is how it narrows; the other stays.
        var narrowed = Assert.IsType<LeaseAdmission.Admitted>(LeaseAdmission.Decide(envelope, "/usr/bin/curl", null, [], remembered));
        Assert.Equal(LeaseAdmission.AsRequested, narrowed.Basis);
        Assert.Empty(narrowed.Template.EgressHosts);
        Assert.Equal(remembered.Executables, narrowed.Template.Executables);

        // Remembering is not approval. Something remembered that the envelope does not hold - a row
        // somebody wrote by hand, an envelope since narrowed - is refused like any other request.
        var wider = Template(["/usr/bin/curl", "/bin/sh"], ["pypi.org", "evil.example"]);
        var refused = Assert.IsType<LeaseAdmission.Refused>(LeaseAdmission.Decide(envelope, "/usr/bin/curl", null, null, wider));
        Assert.Equal(new[] { "/bin/sh" }, refused.OutsideExecutables);
        Assert.Equal(new[] { "evil.example:443" }, refused.OutsideHosts);
    }

    // ------------------------------------------------------------------ the store

    [Fact]
    public async Task AnEnvelopeIsInForceOnlyWithItsLedgerRow_AndOnlyAsItWasApproved()
    {
        var (context, store, ledger) = Database();
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);
        Assert.Null(store.Find("release-notes"));
        Assert.Empty(store.List());

        Assert.Null(await store.ApproveAsync(envelope, Approver, ledger));

        Assert.Equal(envelope.Sha256, store.Find("release-notes")!.Sha256);
        var listed = Assert.Single(store.List());
        Assert.Equal(("release-notes", envelope.Sha256, Approver), (listed.TaskClass, listed.Sha256, listed.ApprovedBy));
        var row = Assert.Single(await ledger.GetAuditLogsAsync(null, 10), entry => entry.Action == "ENVELOPE_APPROVED");
        Assert.Contains(envelope.Sha256, row.Details);
        Assert.Equal(Approver, row.OperatorIdentity);
        Assert.True(await ledger.VerifyLedgerIntegrityAsync());

        // A row whose text and stored hash no longer agree is not an envelope anybody approved. Each
        // edit below leaves them disagreeing. A row replaced whole, text and hash together, would
        // read as in force: the store does not consult the ledger (TASK-ENVELOPES.md, What stays open).
        foreach (string edit in new[]
        {
            "UPDATE TaskEnvelopes SET EnvelopeJson = replace(EnvelopeJson, 'example.com', 'evil.example');",
            "UPDATE TaskEnvelopes SET EnvelopeJson = replace(EnvelopeJson, '/usr/bin/tar', '/bin/sh');",
            "UPDATE TaskEnvelopes SET EnvelopeSha256 = '" + new string('0', 64) + "';",
            "UPDATE TaskEnvelopes SET EnvelopeJson = '" + ReleaseNotes.Replace("'", "''") + "';",
        })
        {
            await store.ApproveAsync(envelope, Approver, ledger);
            using (var connection = context.CreateConnection())
            using (var command = connection.CreateCommand())
            {
                command.CommandText = edit;
                Assert.Equal(1, command.ExecuteNonQuery());
            }

            Assert.Contains("not in force", Assert.Throws<EnvelopeNotInForceException>(() => store.Find("release-notes")).Message);

            // The operator's list reads the row the same way: it is where somebody looks to see what is in force.
            var listing = new StringWriter();
            Assert.Equal(0, await EnvelopeCommand.RunAsync(new McpServerCommand.Envelope(null, List: true), listing, context.DatabasePath, Approver));
            Assert.Contains("release-notes  NOT IN FORCE", listing.ToString());
        }

        // The approval and its row commit together, so the ledger has to be this database's own.
        var elsewhere = Database("other.db");
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.ApproveAsync(envelope, Approver, elsewhere.Ledger));
    }

    [Fact]
    public async Task ReplacingOrWithdrawingAnEnvelopeForgetsWhatWasRememberedUnderIt()
    {
        var (context, store, ledger) = Database();
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);
        var template = Template(["/usr/bin/curl"], ["pypi.org"]);
        await store.ApproveAsync(envelope, Approver, ledger);
        string key = TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/curl", ["-sS", "https://pypi.org/"]);
        Assert.NotEqual(key, TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/curl", ["-sS", "https://pypi.org/simple/"]));
        Assert.Null(store.Remembered(key, envelope));

        store.Remember(key, envelope, template, Guid.NewGuid());
        Assert.Equal(template.Sha256, store.Remembered(key, envelope)!.Sha256);

        // Approving the same envelope again changes nothing it remembers.
        Assert.Null(await store.ApproveAsync(envelope, Approver, ledger));
        Assert.Equal(template.Sha256, store.Remembered(key, envelope)!.Sha256);

        // Another envelope for the class is another approval: the task's key changes with its hash,
        // and nothing remembered under the old one is left to be read under any.
        var narrower = LeaseEnvelope.Parse(ReleaseNotes.Replace("\"pypi.org\", ", ""));
        Assert.Equal(envelope.Sha256, await store.ApproveAsync(narrower, Approver, ledger));
        Assert.Null(store.Remembered(key, narrower));
        Assert.Null(store.Remembered(key, envelope));
        Assert.Equal(0L, Count(context, "TaskTemplates"));

        store.Remember(TaskEnvelopeStore.TaskKey(narrower, "/usr/bin/curl", []), narrower, Template(["/usr/bin/curl"], []), Guid.NewGuid());
        Assert.True(await store.WithdrawAsync("release-notes", Approver, ledger));
        Assert.Null(store.Find("release-notes"));
        Assert.Equal(0L, Count(context, "TaskTemplates"));
        Assert.False(await store.WithdrawAsync("release-notes", Approver, ledger));
        Assert.Equal(new[] { "ENVELOPE_APPROVED", "ENVELOPE_APPROVED", "ENVELOPE_APPROVED", "ENVELOPE_WITHDRAWN" },
            (await ledger.GetAuditLogsAsync(null, 10)).OrderBy(entry => entry.Id).Select(entry => entry.Action));
    }

    [Fact]
    public async Task WhatIsRememberedIsBoundedAndReadBackOnlyAsItWasWritten()
    {
        var (context, store, ledger) = Database();
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);
        await store.ApproveAsync(envelope, Approver, ledger);
        var template = Template(["/usr/bin/curl"], ["example.com"]);

        string[] keys = Enumerable.Range(0, TaskEnvelopeStore.MaxRememberedPerEnvelope + 5)
            .Select(n => TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/curl", [n.ToString()])).ToArray();
        foreach (string key in keys)
        {
            store.Remember(key, envelope, template, Guid.NewGuid());
        }

        Assert.Equal((long)TaskEnvelopeStore.MaxRememberedPerEnvelope, Count(context, "TaskTemplates"));
        Assert.NotNull(store.Remembered(keys[^1], envelope));

        // A row that does not read back as the template it names is nothing remembered.
        using (var connection = context.CreateConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "UPDATE TaskTemplates SET TemplateJson = replace(TemplateJson, 'example.com', 'evil.example') WHERE TaskKey = $key;";
            command.Parameters.AddWithValue("$key", keys[^1]);
            Assert.Equal(1, command.ExecuteNonQuery());
        }

        Assert.Null(store.Remembered(keys[^1], envelope));
        Assert.NotNull(store.Remembered(keys[^2], envelope));

        // Nor is a row that says it was remembered under some other envelope.
        using (var connection = context.CreateConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "UPDATE TaskTemplates SET EnvelopeSha256 = $other WHERE TaskKey = $key;";
            command.Parameters.AddWithValue("$other", new string('0', 64));
            command.Parameters.AddWithValue("$key", keys[^2]);
            Assert.Equal(1, command.ExecuteNonQuery());
        }

        Assert.Null(store.Remembered(keys[^2], envelope));
        Assert.NotNull(store.Remembered(keys[^3], envelope));
    }

    private static long Count(SqliteStorageContext context, string table)
    {
        using var connection = context.CreateConnection();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COUNT(*) FROM {table};";
        return (long)command.ExecuteScalar()!;
    }

    // ------------------------------------------------------------------ the operator's command

    [Fact]
    public void TheCommandLineTakesOneActAtATime()
    {
        string file = Path.Combine(_dir, "release-notes.json");
        File.WriteAllText(file, ReleaseNotes);
        string hash = new('a', 64);

        var review = Assert.IsType<McpServerCommand.Envelope>(McpServerCommand.Parse(["envelope", file]));
        Assert.Equal((Path.GetFullPath(file), null, false, null, false), (review.Path, review.ApproveSha256, review.List, review.WithdrawTaskClass, review.WritesLedger));
        var approve = Assert.IsType<McpServerCommand.Envelope>(McpServerCommand.Parse(["envelope", file, "--approve", hash]));
        Assert.Equal((hash, true), (approve.ApproveSha256, approve.WritesLedger));
        Assert.True(Assert.IsType<McpServerCommand.Envelope>(McpServerCommand.Parse(["envelope", "--list"])).List);
        Assert.Equal("release-notes", Assert.IsType<McpServerCommand.Envelope>(McpServerCommand.Parse(["envelope", "--withdraw", "release-notes"])).WithdrawTaskClass);

        foreach (string[] wrong in new[]
        {
            new[] { "envelope" },
            ["envelope", Path.Combine(_dir, "absent.json")],
            ["envelope", file, file],
            ["envelope", "--approve", hash],
            ["envelope", file, "--approve"],
            ["envelope", file, "--approve", "abc123"],
            ["envelope", file, "--approve", hash.ToUpperInvariant()],
            ["envelope", file, "--approve", hash, "--approve", hash],
            ["envelope", file, "--list"],
            ["envelope", "--list", "--withdraw", "release-notes"],
            ["envelope", "--withdraw", "Release Notes"],
            ["envelope", file, "--ledger-key", file],
            ["envelope", file, "--apply"],
        })
        {
            Assert.IsType<McpServerCommand.UsageError>(McpServerCommand.Parse(wrong));
        }

        Assert.Contains("ambertheory-mcp envelope", McpServerCommand.Usage);
    }

    [Fact]
    public async Task TheOperatorApprovesExactlyWhatTheReviewShowed_OrNothing()
    {
        string db = Path.Combine(_dir, "operator.db");
        string file = Path.Combine(_dir, "release-notes.json");
        File.WriteAllText(file, ReleaseNotes);
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);

        async Task<(int Exit, string Said)> Run(params string[] arguments)
        {
            var output = new StringWriter();
            var command = Assert.IsType<McpServerCommand.Envelope>(McpServerCommand.Parse(arguments));
            return (await EnvelopeCommand.RunAsync(command, output, db, Approver), output.ToString());
        }

        // A review says what would be granted and its hash, and makes nothing: not even the database.
        var review = await Run("envelope", file);
        Assert.Equal(0, review.Exit);
        Assert.Contains("nothing is changed", review.Said);
        Assert.Contains(envelope.Sha256, review.Said);
        Assert.Contains("/usr/bin/curl, /usr/bin/tar", review.Said);
        Assert.Contains("*.pythonhosted.org:443, example.com:443, pypi.org:443", review.Said);
        Assert.Contains("No envelope is in force for this class.", review.Said);
        Assert.False(File.Exists(db));
        Assert.Contains("No task envelope is in force", (await Run("envelope", "--list")).Said);
        Assert.False(File.Exists(db));

        // Another hash - a typo, or a file that changed since it was read - approves nothing.
        var mistaken = await Run("envelope", file, "--approve", new string('b', 64));
        Assert.Equal(McpServerCommand.UsageExitCode, mistaken.Exit);
        Assert.Contains("Not approved", mistaken.Said);
        Assert.False(File.Exists(db));

        Assert.Equal(0, (await Run("envelope", file, "--approve", envelope.Sha256)).Exit);
        Assert.Equal(envelope.Sha256, new TaskEnvelopeStore(new SqliteStorageContext(db)).Find("release-notes")!.Sha256);
        var inForce = await Run("envelope", "--list");
        Assert.Contains(envelope.Sha256, inForce.Said);
        Assert.DoesNotContain("NOT IN FORCE", inForce.Said);
        Assert.Contains("This envelope is already in force.", (await Run("envelope", file)).Said);

        // The file is widened after the review. The hash that was read no longer approves it.
        File.WriteAllText(file, ReleaseNotes.Replace("\"example.com\"", "\"example.com\", \"evil.example\""));
        Assert.Equal(McpServerCommand.UsageExitCode, (await Run("envelope", file, "--approve", envelope.Sha256)).Exit);
        Assert.Equal(envelope.Sha256, new TaskEnvelopeStore(new SqliteStorageContext(db)).Find("release-notes")!.Sha256);
        Assert.Contains($"In force now: sha256 {envelope.Sha256}", (await Run("envelope", file)).Said);

        File.WriteAllText(file, "{ \"schema\": 1 }");
        var unreadable = await Run("envelope", file);
        Assert.Equal(McpServerCommand.UsageExitCode, unreadable.Exit);
        Assert.Contains("Not an envelope", unreadable.Said);

        Assert.Equal(0, (await Run("envelope", "--withdraw", "release-notes")).Exit);
        Assert.Null(new TaskEnvelopeStore(new SqliteStorageContext(db)).Find("release-notes"));
        Assert.Equal(McpServerCommand.UsageExitCode, (await Run("envelope", "--withdraw", "release-notes")).Exit);
    }

    /// <summary>
    /// "Nothing is changed" is meant to the byte. Opening a database the ordinary way gives it the
    /// tables it lacks, so the review and the list look at one that predates the envelope tables
    /// without opening it to write, and say - truly - that nothing is in force.
    /// </summary>
    [Fact]
    public async Task AReviewLooksAtAnExistingDatabaseWithoutChangingIt()
    {
        string db = Path.Combine(_dir, "older.db");
        // Unpooled, like the command's own look at it: once each is done, nothing holds the file.
        using (var older = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Pooling = false }.ToString()))
        {
            older.Open();
            using var create = older.CreateCommand();
            create.CommandText = "CREATE TABLE AuditLedger (Id INTEGER PRIMARY KEY AUTOINCREMENT, TimestampUtc TEXT NOT NULL); INSERT INTO AuditLedger (TimestampUtc) VALUES ('2026-01-01T00:00:00.0000000Z');";
            create.ExecuteNonQuery();
        }

        byte[] before = File.ReadAllBytes(db);
        string file = Path.Combine(_dir, "release-notes.json");
        File.WriteAllText(file, ReleaseNotes);

        var said = new StringWriter();
        Assert.Equal(0, await EnvelopeCommand.RunAsync(new McpServerCommand.Envelope(file), said, db, Approver));
        Assert.Equal(0, await EnvelopeCommand.RunAsync(new McpServerCommand.Envelope(null, List: true), said, db, Approver));

        Assert.Contains("No envelope is in force for this class.", said.ToString());
        Assert.Contains("No task envelope is in force", said.ToString());
        Assert.Equal(before, File.ReadAllBytes(db));
        Assert.Equal(new[] { db }, Directory.GetFiles(_dir, "older.db*"));
        // Nor is the file left held: it opens for whoever wants it to themselves, which one pooled
        // connection of the look's would refuse.
        using (new FileStream(db, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
        }

        // The same against a database this build made, which is in WAL mode: the envelope in force
        // is read, and the database's bytes are as they were. What SQLite may leave beside it is an
        // empty -wal file and its -shm index, which a reader of a WAL database needs and cannot remove.
        string current = Path.Combine(_dir, "current.db");
        var (_, store, ledger) = Database("current.db");
        await store.ApproveAsync(LeaseEnvelope.Parse(ReleaseNotes), Approver, ledger);
        SqliteStorageContext.ReleasePool(current);
        byte[] approved = File.ReadAllBytes(current);

        var read = new StringWriter();
        Assert.Equal(0, await EnvelopeCommand.RunAsync(new McpServerCommand.Envelope(file), read, current, Approver));
        Assert.Equal(0, await EnvelopeCommand.RunAsync(new McpServerCommand.Envelope(null, List: true), read, current, Approver));
        Assert.Contains("This envelope is already in force.", read.ToString());
        Assert.Contains("release-notes  sha256", read.ToString());
        Assert.Equal(approved, File.ReadAllBytes(current));
    }

    /// <summary>
    /// "Nothing is in force" is an answer. A file that could not be read as a database has not given
    /// one, so the command says that instead - and an approval into it approves nothing.
    /// </summary>
    [Fact]
    public async Task ADatabaseThatCannotBeReadIsNotReportedAsHoldingNothing()
    {
        string db = Path.Combine(_dir, "not-a-database.db");
        File.WriteAllText(db, new string('x', 8192));
        byte[] before = File.ReadAllBytes(db);
        string file = Path.Combine(_dir, "release-notes.json");
        File.WriteAllText(file, ReleaseNotes);

        foreach (var command in new[]
        {
            new McpServerCommand.Envelope(null, List: true),
            new McpServerCommand.Envelope(file),
            new McpServerCommand.Envelope(file, ApproveSha256: LeaseEnvelope.Parse(ReleaseNotes).Sha256),
        })
        {
            var said = new StringWriter();
            Assert.Equal(McpServerCommand.UsageExitCode, await EnvelopeCommand.RunAsync(command, said, db, Approver));
            Assert.Contains("could not be used", said.ToString());
            Assert.DoesNotContain("No task envelope is in force", said.ToString());
            Assert.DoesNotContain("No envelope is in force", said.ToString());
            Assert.DoesNotContain("Approved", said.ToString());
        }

        // The approval got as far as opening the file to write, and the connection that found it
        // was no database went back to this database's pool.
        SqliteStorageContext.ReleasePool(db);
        Assert.Equal(before, File.ReadAllBytes(db));
    }

    // ------------------------------------------------------------------ run_task

    private static readonly McpEgressPolicy ServerPolicy = McpEgressPolicy.None.WithHosts("example.com,pypi.org,*.pythonhosted.org");

    private static async Task<(bool IsError, string Text, JsonElement? Task)> RunTaskAsync(McpServerHandler handler, object arguments)
    {
        var response = await handler.ProcessMessageAsync(new McpJsonRpcMessage
        {
            JsonRpc = "2.0",
            Id = JsonSerializer.SerializeToElement(1),
            Method = "tools/call",
            Params = JsonSerializer.SerializeToElement(new { name = "run_task", arguments }),
        });
        using var result = JsonDocument.Parse(response.Result!.Value.GetRawText());
        string[] items = result.RootElement.GetProperty("content").EnumerateArray().Select(item => item.GetProperty("text").GetString()!).ToArray();
        string? task = items.FirstOrDefault(item => item.StartsWith("{\"task\":", StringComparison.Ordinal));
        return (result.RootElement.GetProperty("isError").GetBoolean(), items[0],
            task is null ? null : JsonSerializer.Deserialize<JsonElement>(task).GetProperty("task"));
    }

    private async Task<(TaskEnvelopeStore Store, LeaseEnvelope Envelope)> ApprovedAsync(string name = "ambertheory.db")
    {
        var (_, store, ledger) = Database(name);
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);
        await store.ApproveAsync(envelope, Approver, ledger);
        return (store, envelope);
    }

    /// <summary>
    /// The whole loop, and the reason for it: a narrow lease is refused, its receipt says what it
    /// lacked inside the envelope, a request naming exactly that is admitted with nobody asked, and
    /// the lease that then lacked nothing is what the same call runs under from then on.
    /// </summary>
    [Fact]
    public async Task ATaskIsNarrowedToWhatItNeeded_AndRunsUnderThatFromThenOn()
    {
        var (store, envelope) = await ApprovedAsync();
        var rows = new LedgerRows();
        var proxy = new ProxyStandIn("example.com:443", "pypi.org:443");
        var handler = new McpServerHandler(proxy, new TemplatePolicyCompiler(), rows, egressPolicy: ServerPolicy, taskEnvelopes: store);
        string[] argv = ["-sS", "https://example.com/", "https://pypi.org/"];

        var first = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", args = argv, allowedEgressHosts = new[] { "example.com" } });
        Assert.True(first.IsError);
        Assert.Contains("host not in this lease: pypi.org:443 - inside the envelope approved for this task class", first.Text);
        Assert.DoesNotContain("is remembered", first.Text);

        // The lease is the template's and the envelope's, not the caller's: what it may run and reach
        // as asked, and every other dimension as the operator approved it.
        LeaseSpec lease = proxy.Leases[0];
        Assert.Equal(new[] { "/usr/bin/curl" }, lease.AllowedExecInodes.Select(inode => inode.SourcePath));
        Assert.Equal(new[] { "example.com:443" }, lease.AllowedEgressHosts);
        Assert.Equal(new[] { "/etc/shadow", "/etc/sudoers", "/etc/machine-id" }, lease.ProtectedInodes.Select(inode => inode.SourcePath));
        Assert.Equal((60u, Mib256, 50u, 50u), (lease.LeaseDurationSeconds, lease.Limits.MaxMemoryBytes, lease.Limits.MaxCpuPercent, lease.Limits.MaxPids));
        Assert.True(lease.EphemeralWorkspace && lease.RequireEnforcing);
        Assert.Equal($"{LinuxLeaseSubstrate.DefaultGuestWorkspacesRoot}/{lease.LeaseId:N}", lease.WorkingDirectory);
        // What the guest signs beside the outcome: the class of task, and the approval it ran under.
        Assert.Equal(("release-notes", envelope.Sha256, lease.LeaseId.ToString("N")),
            (lease.ExecutionContext!.AgentId, lease.ExecutionContext.ContractSha256, lease.ExecutionContext.TaskId));

        // Admission is in the ledger before anything ran, and a refused run is not remembered.
        Assert.True(Array.IndexOf(rows.Actions, "TASK_ADMITTED") < Array.IndexOf(rows.Actions, "EXECUTED_LEASABLE_COMMAND"));
        // That row says what was admitted to run, not only a hash of it: it is the only row there is
        // if the server stops before the execution row.
        using (var admission = JsonDocument.Parse(rows.Of("TASK_ADMITTED")[0]))
        {
            Assert.Equal("/usr/bin/curl", admission.RootElement.GetProperty("command").GetString());
            Assert.Equal(argv, admission.RootElement.GetProperty("args").EnumerateArray().Select(argument => argument.GetString()).ToArray());
        }

        Assert.Empty(rows.Of("TEMPLATE_REMEMBERED"));

        var second = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", args = argv, allowedEgressHosts = new[] { "example.com", "pypi.org" } });
        Assert.False(second.IsError);
        Assert.DoesNotContain("[AMBERTHEORY REFUSAL PROFILE]", second.Text);
        Assert.Contains("is remembered", second.Text);
        Assert.Equal("as requested", second.Task!.Value.GetProperty("basis").GetString());
        Assert.Single(rows.Of("TEMPLATE_REMEMBERED"));

        // The same call, naming nothing: the remembered lease, by the same digest, with nothing recorded twice.
        var third = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", args = argv });
        Assert.False(third.IsError);
        Assert.Equal("remembered", third.Task!.Value.GetProperty("basis").GetString());
        Assert.Equal(new[] { "example.com:443", "pypi.org:443" }, proxy.Leases[2].AllowedEgressHosts);
        Assert.Equal(second.Task.Value.GetProperty("templateSha256").GetString(), third.Task.Value.GetProperty("templateSha256").GetString());
        Assert.Single(rows.Of("TEMPLATE_REMEMBERED"));

        // One digest names the policy of both runs in their records, though they were two leases.
        string[] recorded = rows.Of(LeaseRunFacts.LedgerAction).Select(facts => JsonSerializer.Deserialize<LeaseRunFacts>(facts)!.TemplateSha256).ToArray();
        Assert.Equal("sha256:" + third.Task.Value.GetProperty("templateSha256").GetString(), recorded[2]);
        Assert.Equal(recorded[1], recorded[2]);
        Assert.NotEqual(recorded[0], recorded[1]);
        Assert.NotEqual(proxy.Leases[1].LeaseId, proxy.Leases[2].LeaseId);

        // Other arguments are another task: nothing is remembered for it, so it starts from its least.
        var other = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", args = new[] { "-sS", "https://example.com/other" } });
        Assert.Equal("the command alone", other.Task!.Value.GetProperty("basis").GetString());
        Assert.False(proxy.Leases[3].AllowNetwork);
        Assert.Null(proxy.Leases[3].AllowedEgressHosts);
    }

    [Fact]
    public async Task OutsideTheEnvelopeNothingRuns_AndTheLedgerKeepsWhatWasAsked()
    {
        var (store, envelope) = await ApprovedAsync();
        var rows = new LedgerRows();
        var proxy = new ProxyStandIn("example.com:443");
        var handler = new McpServerHandler(proxy, new TemplatePolicyCompiler(), rows, egressPolicy: ServerPolicy, taskEnvelopes: store);

        (object Request, string Because)[] refusals =
        [
            (new { taskClass = "release-notes", command = "/usr/bin/curl", allowedEgressHosts = new[] { "example.com", "evil.example" } }, "evil.example:443 is outside the envelope approved for task class 'release-notes'"),
            (new { taskClass = "release-notes", command = "/usr/bin/curl", allowedExecPaths = new[] { "/bin/sh" } }, "/bin/sh is outside the envelope"),
            (new { taskClass = "release-notes", command = "/bin/sh", args = new[] { "-c", "curl https://example.com" } }, "/bin/sh is outside the envelope"),
            (new { taskClass = "nightly-build", command = "/usr/bin/curl" }, "no envelope is approved for task class 'nightly-build'"),
            (new { taskClass = "release-notes", command = "/usr/bin/curl", workingDirectory = "/home" }, "'workingDirectory' is not a field of run_task"),
            (new { taskClass = "release-notes", command = "/usr/bin/curl", timeoutSeconds = 3600 }, "'timeoutSeconds' is not a field of run_task"),
            (new { taskClass = "release-notes", command = "/usr/bin/curl", allowedEgressHosts = "example.com" }, "each a list of strings"),
            (new { taskClass = "release-notes" }, "command is required"),
            (new { command = "/usr/bin/curl" }, "taskClass is required"),
        ];
        foreach (var (request, because) in refusals)
        {
            var refused = await RunTaskAsync(handler, request);
            Assert.True(refused.IsError, because);
            Assert.Contains(because, refused.Text);
            Assert.Contains("refused before any lease was requested", refused.Text);
            Assert.Contains("not a kernel denial", refused.Text);
        }

        Assert.Empty(proxy.Leases);
        Assert.Equal(refusals.Length, rows.Of("TASK_REFUSED").Length);
        Assert.Equal(refusals.Length, rows.Of(LeaseRunFacts.LedgerAction).Length);
        Assert.Empty(rows.Of("TASK_ADMITTED"));

        // What was asked for outside the envelope is on record, in the terms an operator would approve it in.
        using var asked = JsonDocument.Parse(rows.Of("TASK_REFUSED")[0]);
        Assert.Equal(envelope.Sha256, asked.RootElement.GetProperty("envelopeSha256").GetString());
        Assert.Equal("evil.example:443", Assert.Single(asked.RootElement.GetProperty("outsideHosts").EnumerateArray()).GetString());
        Assert.Contains("Only the operator can widen it", (await RunTaskAsync(handler, refusals[0].Request)).Text);
    }

    [Fact]
    public async Task TheEnvelopeIsASecondBoundAndNeverAWayRoundTheFirst()
    {
        var (store, _) = await ApprovedAsync();
        var proxy = new ProxyStandIn("pypi.org:443");

        // The operator's server policy does not hold what the envelope does: the narrower of the two decides.
        var narrowServer = new McpServerHandler(proxy, new TemplatePolicyCompiler(), new LedgerRows(),
            egressPolicy: McpEgressPolicy.None.WithHosts("example.com"), taskEnvelopes: store);
        var refused = await RunTaskAsync(narrowServer, new { taskClass = "release-notes", command = "/usr/bin/curl", allowedEgressHosts = new[] { "pypi.org" } });
        Assert.True(refused.IsError);
        Assert.Contains("this server's egress host policy (ambertheory-mcp --egress-host) does not", refused.Text);
        // The way out it names is the bound that refused: another envelope would change nothing here.
        Assert.Contains("by starting this server with the name in --egress-host", refused.Text);
        Assert.DoesNotContain("approving another envelope", refused.Text);
        Assert.Empty(proxy.Leases);

        // A server nobody gave a store approves no class at all.
        var noStore = new McpServerHandler(proxy, new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy);
        Assert.Contains("no envelope store", (await RunTaskAsync(noStore, new { taskClass = "release-notes", command = "/usr/bin/curl" })).Text);
        Assert.Empty(proxy.Leases);
    }

    [Fact]
    public async Task OnlyARunThatLackedNothingUnderAnEnforcingLeaseIsRemembered()
    {
        var (store, envelope) = await ApprovedAsync();
        object request = new { taskClass = "release-notes", command = "/usr/bin/curl", args = new[] { "-sS", "https://pypi.org/" }, allowedEgressHosts = new[] { "example.com" } };
        string key = TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/curl", ["-sS", "https://pypi.org/"]);

        // The tool was refused a host and reported success anyway. Its exit code is not the measurement.
        var swallowing = new ProxyStandIn("example.com:443", "pypi.org:443") { SwallowsRefusals = true };
        var swallowed = await RunTaskAsync(new McpServerHandler(swallowing, new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy, taskEnvelopes: store), request);
        Assert.False(swallowed.IsError);
        Assert.Contains("host not in this lease: pypi.org:443", swallowed.Text);
        Assert.Null(store.Remembered(key, envelope));

        // A lease that lacked nothing and was not enforced measured nothing.
        var unenforced = new ProxyStandIn("example.com:443") { Enforcing = false };
        Assert.False((await RunTaskAsync(new McpServerHandler(unenforced, new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy, taskEnvelopes: store), request)).IsError);
        Assert.Null(store.Remembered(key, envelope));

        // The control: the same request, enforced and lacking nothing, is remembered.
        var clean = new ProxyStandIn("example.com:443");
        Assert.False((await RunTaskAsync(new McpServerHandler(clean, new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy, taskEnvelopes: store), request)).IsError);
        Assert.Equal(new[] { "example.com:443" }, store.Remembered(key, envelope)!.EgressHosts);
    }

    /// <summary>
    /// A caller that asks for the whole envelope is not thereby a task that needs it. The proxy's list
    /// of the hosts it carried says which rules the run used, and only those are remembered.
    /// </summary>
    [Fact]
    public async Task WhatIsRememberedIsWhatTheRunUsed_NotWhatWasAskedFor()
    {
        var (store, envelope) = await ApprovedAsync();
        var rows = new LedgerRows();
        // The task reaches one named host and one host under the wildcard. It never touches pypi.org.
        var proxy = new ProxyStandIn("example.com:443", "files.pythonhosted.org:443");
        var handler = new McpServerHandler(proxy, new TemplatePolicyCompiler(), rows, egressPolicy: ServerPolicy, taskEnvelopes: store);
        string[] argv = ["-sS", "https://example.com/"];
        string[] everything = ["example.com", "pypi.org", "*.pythonhosted.org"];

        var asked = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", args = argv, allowedExecPaths = new[] { "/usr/bin/tar" }, allowedEgressHosts = everything });
        Assert.False(asked.IsError);
        Assert.Equal(new[] { "*.pythonhosted.org:443", "example.com:443", "pypi.org:443" }, proxy.Leases[0].AllowedEgressHosts);
        Assert.Contains("without the host rule(s) it did not use (pypi.org:443)", asked.Text);

        // A rule that carried a host stays the rule it is, the one that carried nothing is gone, and
        // the executables stay as granted, because nothing records which of them ran.
        var remembered = store.Remembered(TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/curl", argv), envelope)!;
        Assert.Equal(new[] { "*.pythonhosted.org:443", "example.com:443" }, remembered.EgressHosts);
        Assert.Equal(new[] { "/usr/bin/curl", "/usr/bin/tar" }, remembered.Executables);
        using var row = JsonDocument.Parse(Assert.Single(rows.Of("TEMPLATE_REMEMBERED")));
        Assert.Equal(asked.Task!.Value.GetProperty("templateSha256").GetString(), row.RootElement.GetProperty("ranUnderSha256").GetString());
        Assert.Equal(remembered.Sha256, row.RootElement.GetProperty("templateSha256").GetString());
        Assert.Equal("pypi.org:443", Assert.Single(row.RootElement.GetProperty("hostRulesNotUsed").EnumerateArray()).GetString());

        var again = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", args = argv });
        Assert.False(again.IsError);
        Assert.Equal(remembered.Sha256, again.Task!.Value.GetProperty("templateSha256").GetString());
        Assert.Equal(new[] { "*.pythonhosted.org:443", "example.com:443" }, proxy.Leases[1].AllowedEgressHosts);

        // A task that was given the network and used none of it is remembered with none.
        var quiet = new McpServerHandler(new ProxyStandIn(), new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy, taskEnvelopes: store);
        Assert.False((await RunTaskAsync(quiet, new { taskClass = "release-notes", command = "/usr/bin/tar", args = new[] { "--version" }, allowedEgressHosts = everything })).IsError);
        Assert.Empty(store.Remembered(TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/tar", ["--version"]), envelope)!.EgressHosts);
    }

    /// <summary>
    /// A lease that names no host has no proxy, so nothing names what it dialled: the kernel refuses
    /// the connection and reports an address. The caller is told that it happened and where a host is
    /// named, and a tool that reports success anyway is not remembered as having lacked nothing.
    /// </summary>
    [Fact]
    public async Task ALeaseThatNamesNoHostHasNoProxyToNameWhatItWasRefused()
    {
        var (store, envelope) = await ApprovedAsync();
        object request = new { taskClass = "release-notes", command = "/usr/bin/curl" };
        string key = TaskEnvelopeStore.TaskKey(envelope, "/usr/bin/curl", []);
        McpServerHandler Server(ProxyStandIn workload) =>
            new(workload, new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy, taskEnvelopes: store);

        var refused = await RunTaskAsync(Server(new ProxyStandIn("example.com:443")), request);
        Assert.True(refused.IsError);
        Assert.DoesNotContain("host not in this lease", refused.Text);
        Assert.Contains("this lease named no host, so it had no proxy to name what it dialled: the kernel refused 1 connection attempt(s)", refused.Text);
        Assert.Contains("a request may name any of them in allowedEgressHosts", refused.Text);
        Assert.Contains("example.com:443", refused.Text);

        // The same from a tool that swallows the failure. Its exit code is not the measurement.
        var swallowed = await RunTaskAsync(Server(new ProxyStandIn("example.com:443") { SwallowsRefusals = true }), request);
        Assert.False(swallowed.IsError);
        Assert.DoesNotContain("is remembered", swallowed.Text);
        Assert.Null(store.Remembered(key, envelope));

        // The control: the same call from a tool that dials nothing was refused nothing, and is remembered.
        var quiet = await RunTaskAsync(Server(new ProxyStandIn()), request);
        Assert.False(quiet.IsError);
        Assert.Contains("is remembered", quiet.Text);
        Assert.Empty(store.Remembered(key, envelope)!.EgressHosts);
    }

    /// <summary>
    /// The run is over by the time it could be remembered. A store that will not take the row costs
    /// the memory of it and nothing else: the call still answers, and its record is still sealed.
    /// </summary>
    [Fact]
    public async Task AStoreThatCannotRememberDoesNotFailTheRunItWouldHaveRemembered()
    {
        var (context, store, ledger) = Database();
        await store.ApproveAsync(LeaseEnvelope.Parse(ReleaseNotes), Approver, ledger);
        using (var connection = context.CreateConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "CREATE TRIGGER TaskTemplatesFull BEFORE INSERT ON TaskTemplates BEGIN SELECT RAISE(ABORT, 'the disk is full'); END;";
            command.ExecuteNonQuery();
        }

        var rows = new LedgerRows();
        var handler = new McpServerHandler(new ProxyStandIn("example.com:443"), new TemplatePolicyCompiler(), rows, egressPolicy: ServerPolicy, taskEnvelopes: store);
        var ran = await RunTaskAsync(handler, new { taskClass = "release-notes", command = "/usr/bin/curl", allowedEgressHosts = new[] { "example.com" } });

        Assert.False(ran.IsError);
        Assert.Contains("could not be remembered", ran.Text);
        Assert.Empty(rows.Of("TEMPLATE_REMEMBERED"));
        Assert.Single(rows.Of(LeaseRunFacts.LedgerAction));
        Assert.Equal(0L, Count(context, "TaskTemplates"));
    }

    [Fact]
    public async Task AWithdrawnOrAlteredEnvelopeAdmitsNothing()
    {
        var (context, store, ledger) = Database();
        var envelope = LeaseEnvelope.Parse(ReleaseNotes);
        await store.ApproveAsync(envelope, Approver, ledger);
        var proxy = new ProxyStandIn();
        var handler = new McpServerHandler(proxy, new TemplatePolicyCompiler(), new LedgerRows(), egressPolicy: ServerPolicy, taskEnvelopes: store);
        object request = new { taskClass = "release-notes", command = "/usr/bin/curl" };

        // The control, and the reason the store is read on every call: no restart stands between an approval and its use.
        Assert.False((await RunTaskAsync(handler, request)).IsError);
        Assert.Single(proxy.Leases);

        using (var connection = context.CreateConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "UPDATE TaskEnvelopes SET EnvelopeJson = replace(EnvelopeJson, '/usr/bin/tar', '/usr/bin/zip');";
            Assert.Equal(1, command.ExecuteNonQuery());
        }

        Assert.Contains("is not the one that was approved", (await RunTaskAsync(handler, request)).Text);

        await store.ApproveAsync(envelope, Approver, ledger);
        Assert.False((await RunTaskAsync(handler, request)).IsError);
        Assert.True(await store.WithdrawAsync("release-notes", Approver, ledger));
        Assert.Contains("no envelope is approved", (await RunTaskAsync(handler, request)).Text);
        Assert.Equal(2, proxy.Leases.Count);
    }

    /// <summary>
    /// "Not in force" is a verdict about a stored row, and only the store gives it. A fault underneath
    /// reaches the caller in the same exception family - a connection closed under a query is one -
    /// and is a different thing to an operator: an error, with no row saying a task was refused for
    /// want of an envelope. The stand-in for the fault is a row the driver will not read as text.
    /// </summary>
    [Fact]
    public async Task AFaultBelowTheStoreIsAnError_NotARefusal()
    {
        var (context, store, _) = Database();
        using (var connection = context.CreateConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                DROP TABLE TaskEnvelopes;
                CREATE TABLE TaskEnvelopes (TaskClass TEXT PRIMARY KEY, EnvelopeSha256 TEXT, EnvelopeJson TEXT, ApprovedBy TEXT, ApprovedAtUtc TEXT);
                INSERT INTO TaskEnvelopes (TaskClass) VALUES ('release-notes');
                """;
            command.ExecuteNonQuery();
        }

        Assert.IsNotType<EnvelopeNotInForceException>(Assert.ThrowsAny<InvalidOperationException>(() => store.Find("release-notes")));

        var rows = new LedgerRows();
        var proxy = new ProxyStandIn();
        var handler = new McpServerHandler(proxy, new TemplatePolicyCompiler(), rows, egressPolicy: ServerPolicy, taskEnvelopes: store);
        var response = await handler.ProcessMessageAsync(new McpJsonRpcMessage
        {
            JsonRpc = "2.0",
            Id = JsonSerializer.SerializeToElement(1),
            Method = "tools/call",
            Params = JsonSerializer.SerializeToElement(new { name = "run_task", arguments = new { taskClass = "release-notes", command = "/usr/bin/curl" } }),
        });

        Assert.NotNull(response.Error);
        Assert.Null(response.Result);
        Assert.Empty(rows.Of("TASK_REFUSED"));
        Assert.Empty(proxy.Leases);
    }

    /// <summary>
    /// The party that asks for a wider lease is never the party that grants it: the server lists the
    /// tool that runs a task and no tool that approves, reviews, lists or withdraws an envelope.
    /// </summary>
    [Fact]
    public async Task NoToolOnTheServerApprovesAnEnvelope()
    {
        var (store, _) = await ApprovedAsync();
        var handler = new McpServerHandler(new ProxyStandIn(), new TemplatePolicyCompiler(), new LedgerRows(), taskEnvelopes: store);

        var listed = await handler.ProcessMessageAsync(new McpJsonRpcMessage { JsonRpc = "2.0", Id = JsonSerializer.SerializeToElement(1), Method = "tools/list" });
        string[] tools = listed.Result!.Value.GetProperty("tools").EnumerateArray().Select(tool => tool.GetProperty("name").GetString()!).ToArray();
        Assert.Contains("run_task", tools);
        Assert.DoesNotContain(tools, tool => tool.Contains("envelope", StringComparison.OrdinalIgnoreCase) || tool.Contains("approve", StringComparison.OrdinalIgnoreCase));

        foreach (string attempt in new[] { "envelope", "approve_envelope", "envelope_approve", "ambertheory-mcp envelope" })
        {
            var response = await handler.ProcessMessageAsync(new McpJsonRpcMessage
            {
                JsonRpc = "2.0",
                Id = JsonSerializer.SerializeToElement(1),
                Method = "tools/call",
                Params = JsonSerializer.SerializeToElement(new { name = attempt, arguments = new { taskClass = "release-notes" } }),
            });
            Assert.NotNull(response.Error);
        }
    }
}
