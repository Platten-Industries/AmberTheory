using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using AmberTheory.Core;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Host;
using AmberTheory.Infrastructure.Data;
using AmberTheory.Infrastructure.Data.Audit;
using AmberTheory.Infrastructure.Data.Catalog;
using AmberTheory.Infrastructure.Linux;
using AmberTheoryMcp;

namespace AmberTheory.Tests;

/// <summary>
/// What a refused run can say about the lease it ran under: from its receipt alone, which host the
/// lease lacked and that an executable was lacked, and a second request built from exactly that which
/// is not refused. Nothing here widens anything - the second request is one the operator's own policy
/// already allowed - and nothing here ran a daemon: the proxy and the kernel are stand-ins, fed the
/// words the real ones write. That the real ones write them is probe-daemon.sh's to show
/// (egress_unlisted_host_refused, denials_by_hook_match_the_frames_of_a_complete_receipt).
/// </summary>
public sealed class LeaseRefusalProfileTests
{
    private const string Token = "stand-in-token-for-the-refusal-profile-tests";
    private const string NotInLease = ": " + LeaseRefusalProfile.HostNotInLease;

    private static readonly LeaseOutcome Installed = new(
        CgroupId: 5542,
        CgroupPath: "/sys/fs/cgroup/ambertheory_leases/mission_probe-egress-a",
        Enforcing: true,
        Jailed: true,
        ReadOnlyFs: false,
        Workspace: "/var/lib/ambertheory/missions/probe-egress-a",
        WorkspaceCreated: true,
        WorkspaceRemoved: true,
        WorkloadUid: 2000001);

    private static LeaseViolationEvent Refused(KernelViolationHook hook, ulong detail, bool expired = false) =>
        new(5542, 781, hook, detail, "denied", "sh", DateTime.UnixEpoch, LeaseExpired: expired);

    private static BoundedViolationLog Kept(params LeaseViolationEvent[] frames)
    {
        var log = new BoundedViolationLog();
        foreach (var frame in frames) log.Add(frame);
        return log;
    }

    private static string RepositoryFile(params string[] parts)
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "AmberTheory.sln"))) root = root.Parent;
        Assert.NotNull(root);
        return File.ReadAllText(Path.Combine(new[] { root!.FullName }.Concat(parts).ToArray()));
    }

    /// <summary>
    /// The lease the root probe runs in its section 19d: one host allowed and fetched, one name outside
    /// the rules refused by the proxy, and two connections past the proxy refused by the kernel.
    /// </summary>
    [Fact]
    public void TheReceiptOfARefusedRunNamesTheHostTheLeaseLacked()
    {
        var outcome = Installed with
        {
            ViolationsCounted = 2,
            ViolationsReported = 2,
            ViolationsComplete = true,
            ViolationsByHook = new SortedDictionary<uint, ulong> { [3] = 2 },
            EgressHosts = ["example.com:443"],
            EgressRefused = 1,
            EgressRefusals = ["unlisted.example.com:443" + NotInLease],
        };
        var profile = LeaseRefusalProfile.From(outcome, Kept(
            Refused(KernelViolationHook.Connect, 2586514538), Refused(KernelViolationHook.Connect, 16777343)));

        Assert.Equal(new[] { "unlisted.example.com:443" }, profile.MissingHostRules);
        Assert.Equal(0UL, profile.ProxyRefusalsNotNamed);
        Assert.Equal(0UL, profile.ProxyRefusalsForOtherReasons);
        // A refused connect carries an address and no port, so it is counted and never offered.
        Assert.Empty(profile.RefusedExecInodes);
        Assert.Equal(0UL, profile.ExecRefusalsNotNamed);
        Assert.False(profile.IsEmpty);

        var policy = McpEgressPolicy.None.WithHosts("example.com,*.example.com");
        Assert.Equal(new[] { "unlisted.example.com:443" }, profile.HostRulesInside(policy));
        Assert.Empty(profile.HostRulesInside(McpEgressPolicy.None.WithHosts("example.com")));
        string[] lines = profile.Describe(policy).ToArray();
        Assert.Equal("kernel refusals by hook: Connect=2", lines[0]);
        Assert.StartsWith("host not in this lease: unlisted.example.com:443 - inside this server's egress host policy", lines[1]);
        Assert.Equal(2, lines.Length);

        // A lease that was refused nothing has nothing to say, and a daemon that reported nothing is
        // not thereby a lease that was refused nothing: both are silent, neither claims a clean run.
        Assert.True(LeaseRefusalProfile.From(Installed with { ViolationsByHook = new SortedDictionary<uint, ulong>(), EgressRefused = 0, EgressRefusals = [] }, Kept()).IsEmpty);
        Assert.True(LeaseRefusalProfile.From(null, Kept()).IsEmpty);
    }

    /// <summary>
    /// The kernel's own records, as the root run kept them in the canonical evidence: a refused exec
    /// names an inode and nothing else, and a refused open of a protected file is an attempt on that
    /// file - never something a wider lease should hold.
    /// </summary>
    [Fact]
    public void ARefusedExecIsNamedByItsInodeAndARefusedOpenIsNeverOffered()
    {
        using var evidence = JsonDocument.Parse(RepositoryFile("native", "ambertheory-agent", "evidence", "daemon-probe.json"));
        var frames = evidence.RootElement.GetProperty("violations").EnumerateArray()
            .Select(frame => Refused((KernelViolationHook)frame.GetProperty("hook").GetInt32(), frame.GetProperty("detail").GetUInt64()))
            .ToArray();
        ulong[] execs = frames.Where(f => f.Hook == KernelViolationHook.Exec).Select(f => f.Detail).Distinct().Order().ToArray();
        Assert.NotEmpty(execs);
        Assert.Contains(frames, f => f.Hook == KernelViolationHook.Open);

        var profile = LeaseRefusalProfile.From(Installed with { ViolationsComplete = true }, Kept(frames));

        Assert.Equal(execs, profile.RefusedExecInodes);
        Assert.Equal(0UL, profile.ExecRefusalsNotNamed);
        Assert.Empty(profile.MissingHostRules);
        Assert.All(profile.Describe(McpEgressPolicy.None), line => Assert.StartsWith("executable not in this lease: inode ", line));
    }

    /// <summary>
    /// The refused target is the leased process's own text. It becomes a rule only as one exact name
    /// with its port; anything else is counted, so the profile says it is short, and is never shown.
    /// </summary>
    [Theory]
    [InlineData("*.example.com:443")]
    [InlineData("example.com")]
    [InlineData("EXAMPLE.com:443")]
    [InlineData("1.2.3.4:443")]
    [InlineData("example.com:0")]
    [InlineData("example.com:70000")]
    [InlineData("example.com:443 and-more")]
    [InlineData("")]
    public void ATargetThatIsNotOnePlainHostNameIsCountedAndNeverOffered(string target)
    {
        var profile = LeaseRefusalProfile.From(Installed with { EgressRefused = 1, EgressRefusals = [target + NotInLease] }, Kept());

        Assert.Empty(profile.MissingHostRules);
        Assert.Equal(1UL, profile.ProxyRefusalsNotNamed);
        Assert.Equal("not named: 1 proxy refusal(s) the daemon did not list, or whose target is not one plain host name",
            Assert.Single(profile.Describe(McpEgressPolicy.None)));
    }

    /// <summary>
    /// The daemon cuts a refused target to 80 characters. A target that long may be the front of a
    /// longer name, and a cut name is a different host, so it is not offered; one character shorter
    /// is whole, and is.
    /// </summary>
    [Fact]
    public void ANameLongEnoughToHaveBeenCutIsNotOffered()
    {
        string whole = new string('a', 40) + "." + new string('b', 32) + ".c:443";
        string perhapsCut = new string('a', 40) + "." + new string('b', 33) + ".c:443";
        Assert.Equal((79, 80), (whole.Length, perhapsCut.Length));
        Assert.True(EgressHostRule.TryParse(perhapsCut, out _), "the control: only its length keeps it out");

        var profile = LeaseRefusalProfile.From(Installed with { EgressRefused = 2, EgressRefusals = [whole + NotInLease, perhapsCut + NotInLease] }, Kept());

        Assert.Equal(new[] { whole }, profile.MissingHostRules);
        Assert.Equal(1UL, profile.ProxyRefusalsNotNamed);
    }

    [Fact]
    public void WhatTheProxyDidNotListAndWhatNoLeaseChangesAreCountedApart()
    {
        var outcome = Installed with
        {
            EgressRefused = 40,
            EgressRefusals =
            [
                "a.example.com:443" + NotInLease,
                "a.example.com:443" + NotInLease,
                "b.example.com:8443" + NotInLease,
                "a.example.com:443: the TLS server name is not the host that was asked for",
                ": the target is not a DNS name",
            ],
        };
        var profile = LeaseRefusalProfile.From(outcome, Kept());

        // One rule per name however often it was refused, in the order first refused.
        Assert.Equal(new[] { "a.example.com:443", "b.example.com:8443" }, profile.MissingHostRules);
        Assert.Equal(2UL, profile.ProxyRefusalsForOtherReasons);
        Assert.Equal(35UL, profile.ProxyRefusalsNotNamed);

        // A count with no list at all, as an older bridge or an unreadable list leaves it, names nothing.
        var unlisted = LeaseRefusalProfile.From(Installed with { EgressRefused = 3 }, Kept());
        Assert.Empty(unlisted.MissingHostRules);
        Assert.Equal(3UL, unlisted.ProxyRefusalsNotNamed);
    }

    [Fact]
    public void WithoutTheKernelsTallyTheCountOfRefusedExecsIsUnknownAndNotZero()
    {
        var oneRecord = Kept(Refused(KernelViolationHook.Exec, 1633));

        // The tally says three and one record arrived: two are not named.
        var counted = LeaseRefusalProfile.From(Installed with { ViolationsByHook = new SortedDictionary<uint, ulong> { [1] = 3 } }, oneRecord);
        Assert.Equal(new[] { 1633UL }, counted.RefusedExecInodes);
        Assert.Equal(2UL, counted.ExecRefusalsNotNamed);
        Assert.Contains("not named: 2 refused exec(s) whose record did not reach this server", counted.Describe(McpEgressPolicy.None));

        // No tally, and a receipt that does not say its records are whole: unknown.
        var unknown = LeaseRefusalProfile.From(Installed with { ViolationsComplete = false }, oneRecord);
        Assert.Null(unknown.ExecRefusalsNotNamed);
        Assert.Contains(unknown.Describe(McpEgressPolicy.None), line => line.StartsWith("not counted: ", StringComparison.Ordinal));

        // No tally, a whole receipt, and a host that kept every record: the records are the count.
        Assert.Equal(0UL, LeaseRefusalProfile.From(Installed with { ViolationsComplete = true }, oneRecord).ExecRefusalsNotNamed);
        var capped = new BoundedViolationLog(capacity: 1);
        capped.Add(Refused(KernelViolationHook.Exec, 1633));
        capped.Add(Refused(KernelViolationHook.Exec, 1634));
        Assert.Null(LeaseRefusalProfile.From(Installed with { ViolationsComplete = true }, capped).ExecRefusalsNotNamed);

        // A workload decides how many executables it reaches for; the text handed back does not grow with it.
        var many = LeaseRefusalProfile.From(Installed with { ViolationsComplete = true },
            Kept(Enumerable.Range(1, 40).Select(inode => Refused(KernelViolationHook.Exec, (ulong)inode)).ToArray()));
        Assert.Equal(40, many.RefusedExecInodes.Count);
        string[] shown = many.Describe(McpEgressPolicy.None).ToArray();
        Assert.Equal(LeaseRefusalProfile.MaxExecLines + 1, shown.Length);
        Assert.Equal("executable not in this lease: 24 more inode(s), listed in this run's LEASE_REFUSAL_PROFILE row", shown[^1]);

        // Past its deadline a lease is refused everything, whatever it allowed: nothing it lacked.
        var expired = LeaseRefusalProfile.From(Installed with { ViolationsByHook = new SortedDictionary<uint, ulong> { [0x101] = 1, [23] = 4 } },
            Kept(Refused(KernelViolationHook.Exec, 0, expired: true)));
        Assert.Empty(expired.RefusedExecInodes);
        Assert.Equal(0UL, expired.ExecRefusalsNotNamed);
        Assert.Equal("kernel refusals by hook: hook 23=4, Exec after the deadline=1", Assert.Single(expired.Describe(McpEgressPolicy.None)));
    }

    // ------------------------------------------------------------------ the bridge

    [Fact]
    public async Task TheBridgeCarriesBothAccountsOfWhatWasRefused()
    {
        const string lease = """{"type":"LEASE","missionId":"probe-egress-a","cgroupId":5542,"cgroupPath":"/sys/fs/cgroup/ambertheory_leases/mission_probe-egress-a","enforcing":true,"limitsReadBack":false,"jailed":true,"readOnlyFs":false,"workspace":"/tmp","workspaceCreated":false,"workloadUid":2000001}""";
        const string exit = """{"type":"EXIT","exitCode":0,"violationsDropped":0,"violationsReported":2,"violationsCounted":2,"violationsComplete":true,"violationsByHook":{"3":2},"egressHosts":["example.com:443"],"egressRefused":1,"egressRefusals":["unlisted.example.com:443: the host is not in this lease's egress policy"]}""";

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var daemon = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            return await StandInAgent.ServeAsync(stream, Token, [lease, exit]);
        });

        try
        {
            var executor = new WslLeasedExecutor("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, authToken: Token, holdGuestAwake: () => new NoGuest());
            var asked = new LeaseSpec(Guid.NewGuid(), "/tmp", true, [], [], false, [], [new(0, 0, "/usr/bin/curl")], 20, new(),
                AllowedEgressHosts: ["example.com:443"]);
            var result = await executor.ExecuteLeasedAsync(asked, "/usr/bin/curl", ["-sS", "https://unlisted.example.com/"]);
            Assert.True((await daemon).Proven);

            Assert.Equal(0, result.ExitCode);
            Assert.Equal(new[] { KeyValuePair.Create(3u, 2ul) }, result.Lease!.ViolationsByHook);
            Assert.Equal(new[] { "unlisted.example.com:443: the host is not in this lease's egress policy" }, result.Lease.EgressRefusals);
            Assert.Equal(new[] { "unlisted.example.com:443" }, LeaseRefusalProfile.From(result.Lease, Kept()).MissingHostRules);
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>
    /// Read whole or not at all. A tally with one entry this host could not read would still pass as
    /// the kernel's own, so it is unknown instead; and nothing refused is an answer, not an absence.
    /// </summary>
    [Theory]
    [InlineData("""{"violationsByHook":{}}""", true)]
    [InlineData("""{"violationsByHook":{"3":2,"257":1}}""", true)]
    [InlineData("""{}""", false)]
    [InlineData("""{"violationsByHook":[3,2]}""", false)]
    [InlineData("""{"violationsByHook":{"3":"2"}}""", false)]
    [InlineData("""{"violationsByHook":{"3":2.5}}""", false)]
    [InlineData("""{"violationsByHook":{"3":-1}}""", false)]
    [InlineData("""{"violationsByHook":{"connect":2}}""", false)]
    [InlineData("""{"violationsByHook":{"3":2,"03":1}}""", false)]
    [InlineData("""{"violationsByHook":{"3":2," 4":1}}""", false)]
    public void AHookTallyIsReadWholeOrNotAtAll(string exit, bool readable)
    {
        using var frame = JsonDocument.Parse(exit);
        Assert.Equal(readable, WslLeasedExecutor.HookTally(frame.RootElement) is not null);
    }

    [Fact]
    public void ARefusalListIsReadWholeOrNotAtAll()
    {
        static IReadOnlyList<string>? Read(object? listed)
        {
            using var frame = JsonDocument.Parse(JsonSerializer.Serialize(new { egressRefusals = listed }));
            return WslLeasedExecutor.RefusalList(frame.RootElement);
        }

        Assert.Empty(Read(Array.Empty<string>())!);
        Assert.Equal(new[] { "a.example.com:443: refused" }, Read(new[] { "a.example.com:443: refused" }));
        Assert.Null(Read(null));
        Assert.Null(Read("a.example.com:443: refused"));
        Assert.Null(Read(new object[] { "a.example.com:443: refused", 7 }));
        Assert.Null(Read(new[] { new string('a', 513) }));
        Assert.Null(Read(Enumerable.Repeat("a.example.com:443: refused", 65).ToArray()));
        using var absent = JsonDocument.Parse("{}");
        Assert.Null(WslLeasedExecutor.RefusalList(absent.RootElement));
    }

    // ------------------------------------------------------------------ the round trip

    /// <summary>
    /// The whole loop on the one path where the caller writes the request: a narrow lease is refused,
    /// its receipt says what it lacked, and a request naming exactly that, and nothing more, is not
    /// refused. A name outside the operator's policy is reported as an attempt and stays outside.
    /// </summary>
    [Fact]
    public async Task ASecondRequestBuiltFromTheFirstRunsReceiptIsNotRefused()
    {
        var policy = McpEgressPolicy.None.WithHosts("example.com,pypi.org");
        var ledger = new Rows();
        var proxy = new ProxyStandIn("example.com:443", "pypi.org:443");
        var handler = new McpServerHandler(proxy, new TemplatePolicyCompiler(), ledger, egressPolicy: policy);

        var first = await CallAsync(handler, new[] { "example.com" });
        Assert.True(first.IsError);
        Assert.Contains("[AMBERTHEORY REFUSAL PROFILE]", first.Text);
        Assert.Contains("host not in this lease: pypi.org:443 - inside this server's egress host policy", first.Text);
        Assert.Equal(new[] { "example.com:443" }, proxy.Leases[0].AllowedEgressHosts);

        // From the record alone: the row the run left, not the text the tool printed.
        string row = Assert.Single(ledger.Of("LEASE_REFUSAL_PROFILE"));
        using var recorded = JsonDocument.Parse(row);
        string[] lacked = recorded.RootElement.GetProperty("HostRulesInsideOperatorPolicy").EnumerateArray().Select(rule => rule.GetString()!).ToArray();
        Assert.Equal(new[] { "pypi.org:443" }, lacked);

        var second = await CallAsync(handler, proxy.Leases[0].AllowedEgressHosts!.Concat(lacked).ToArray());
        Assert.False(second.IsError);
        Assert.DoesNotContain("[AMBERTHEORY REFUSAL PROFILE]", second.Text);
        Assert.Single(ledger.Of("LEASE_REFUSAL_PROFILE"));
        // Exactly what was lacked was added: nothing the first run did not reach for.
        Assert.Equal(new[] { "example.com:443", "pypi.org:443" }, proxy.Leases[1].AllowedEgressHosts);

        // The same workload reaching for a name the operator never listed. It is told so, the record
        // offers nothing, and a request that names it anyway never becomes a lease.
        var hostile = new ProxyStandIn("example.com:443", "evil.example:443");
        var hostileLedger = new Rows();
        var guarded = new McpServerHandler(hostile, new TemplatePolicyCompiler(), hostileLedger, egressPolicy: policy);
        var attempt = await CallAsync(guarded, new[] { "example.com" });
        Assert.Contains("host not in this lease: evil.example:443 - outside this server's egress host policy", attempt.Text);
        using var attempted = JsonDocument.Parse(Assert.Single(hostileLedger.Of("LEASE_REFUSAL_PROFILE")));
        Assert.Empty(attempted.RootElement.GetProperty("HostRulesInsideOperatorPolicy").EnumerateArray());
        Assert.Equal("evil.example:443", attempted.RootElement.GetProperty("Profile").GetProperty("MissingHostRules")[0].GetString());

        var insisted = await CallAsync(guarded, new[] { "example.com", "evil.example" });
        Assert.True(insisted.IsError);
        Assert.Single(hostile.Leases);
        Assert.Single(hostileLedger.Of("EGRESS_REQUEST_REFUSED"));
    }

    private static async Task<(bool IsError, string Text)> CallAsync(McpServerHandler handler, string[] hosts)
    {
        var response = await handler.ProcessMessageAsync(new McpJsonRpcMessage
        {
            JsonRpc = "2.0",
            Id = JsonSerializer.SerializeToElement(1),
            Method = "tools/call",
            Params = JsonSerializer.SerializeToElement(new
            {
                name = "run_command",
                arguments = new { command = "/usr/bin/curl", args = new[] { "-sS", "--remote-name-all" }, allowNetwork = true, allowedEgressHosts = hosts },
            }),
        });
        using var result = JsonDocument.Parse(response.Result!.Value.GetRawText());
        return (result.RootElement.GetProperty("isError").GetBoolean(), result.RootElement.GetProperty("content")[0].GetProperty("text").GetString()!);
    }

    /// <summary>
    /// A template's lease is the operator's to widen, not its caller's. The same refused exec that
    /// earns run_command's caller a profile reaches an approved agent's caller as a refusal and
    /// nothing more: no block, and no row offering anything.
    /// </summary>
    [Fact]
    public async Task ATemplatesCallerIsToldWhatWasRefusedAndNotWhatToAskFor()
    {
        static async Task<string> TextAsync(McpServerHandler handler, string tool, object arguments)
        {
            var response = await handler.ProcessMessageAsync(new McpJsonRpcMessage
            {
                JsonRpc = "2.0",
                Id = JsonSerializer.SerializeToElement(1),
                Method = "tools/call",
                Params = JsonSerializer.SerializeToElement(new { name = tool, arguments }),
            });
            return response.Result!.Value.GetProperty("content")[0].GetProperty("text").GetString()!;
        }

        // The control: on the path where the caller writes the request, the refusal earns a profile.
        string own = await TextAsync(new McpServerHandler(new ExecRefused(), new TemplatePolicyCompiler(), new Rows()), "run_command", new { command = "/bin/sh" });
        Assert.Contains("[AMBERTHEORY REFUSAL PROFILE]", own);
        Assert.Contains("executable not in this lease: inode 1633 - the kernel reports the inode, not a path", own);

        string root = Directory.CreateTempSubdirectory("ambertheory-refusal-profile-").FullName;
        var context = new SqliteStorageContext(Path.Combine(root, "test.db"));
        try
        {
            var importer = new AgentManifestImporter(context);
            var compiled = await importer.ImportAsync(AgentManifestCompiler.ExampleJson);
            var approval = await importer.LoadApprovedAsync(AgentManifestApproval.AgentIdOf(compiled), AgentManifestApproval.Hash(compiled));
            var ledger = new SqliteChainedAuditLedger(context);
            var bound = new McpServerHandler(new ExecRefused(), new TemplatePolicyCompiler(), ledger, workspaceRoot: root, agent: approval);

            string templated = await TextAsync(bound, approval.Manifest.Project.Stages[0].StageId, new { });

            Assert.Contains("[KERNEL VIOLATION CONTAINMENT REPORT]", templated);
            Assert.DoesNotContain("[AMBERTHEORY REFUSAL PROFILE]", templated);
            Assert.DoesNotContain(await ledger.GetAuditLogsAsync(null, 100), row => row.Action == "LEASE_REFUSAL_PROFILE");
        }
        finally
        {
            using (var connection = context.CreateConnection()) SqliteConnection.ClearPool(connection);
            Directory.Delete(root, recursive: true);
        }
    }

    // ------------------------------------------------------------------ the daemon's words

    /// <summary>
    /// The profile reads three things the daemon writes: the reason for a name outside the lease, the
    /// "target: reason" shape of a listed refusal, and the length a target is cut to. Each is pinned
    /// to the daemon's own source, so a change there fails here rather than naming nothing in silence.
    /// </summary>
    [Fact]
    public void TheWordsTheProfileReadsAreTheOnesTheDaemonWrites()
    {
        string proxy = RepositoryFile("native", "ambertheory-agent", "src", "egress_proxy.rs");
        Assert.Contains($"\"{LeaseRefusalProfile.HostNotInLease}\"", proxy);
        Assert.Contains("format!(\"{shown}: {reason}\")", proxy);
        Assert.Contains(".take(80)", proxy);

        string daemon = RepositoryFile("native", "ambertheory-agent", "src", "main.rs");
        Assert.Contains("exit_chunk[\"violationsByHook\"]", daemon);
        Assert.Contains("exit_chunk[\"egressRefusals\"]", daemon);
    }

    // ------------------------------------------------------------------ stand-ins

    private sealed class NoGuest : IDisposable
    {
        public void Dispose() { }
    }

    /// <summary>
    /// A workload that dials a fixed list of hosts through a proxy holding the lease's rules: what a
    /// rule covers is carried, the rest is refused in the daemon's words, and one refusal fails the run.
    /// </summary>
    private sealed class ProxyStandIn(params string[] dialled) : ILeasedExecutor
    {
        public List<LeaseSpec> Leases { get; } = new();

        public Task<ProcessExecutionResult> ExecuteLeasedAsync(
            LeaseSpec lease, string command, IReadOnlyList<string> argv, IProgress<string>? stdout = null,
            IProgress<string>? stderr = null, IProgress<LeaseViolationEvent>? violations = null, CancellationToken ct = default)
        {
            Leases.Add(lease);
            var rules = (lease.AllowedEgressHosts ?? []).Select(entry => EgressHostRule.TryParse(entry, out var rule) ? rule : null).ToArray();
            bool Carried(string target) => EgressHostRule.TryParse(target, out var asked) && rules.Any(rule => rule is not null && rule.Covers(asked));
            string[] refused = dialled.Where(target => !Carried(target)).ToArray();

            return Task.FromResult(new ProcessExecutionResult(
                ExitCode: refused.Length == 0 ? 0 : 56,
                StandardOutput: string.Empty,
                StandardError: string.Empty,
                TimedOut: false,
                FinalMetrics: JobResourceMetrics.Unavailable,
                TerminalReason: "ExplicitExit",
                Lease: Installed with
                {
                    ViolationsCounted = 0,
                    ViolationsReported = 0,
                    ViolationsComplete = true,
                    ViolationsByHook = new SortedDictionary<uint, ulong>(),
                    EgressHosts = dialled.Where(Carried).Order(StringComparer.Ordinal).ToArray(),
                    EgressRefused = (ulong)refused.Length,
                    EgressRefusals = refused.Select(target => target + NotInLease).ToArray(),
                }));
        }
    }

    /// <summary>A tool whose second exec the kernel refused, with the record the kernel makes of it.</summary>
    private sealed class ExecRefused : ILeasedExecutor
    {
        public Task<ProcessExecutionResult> ExecuteLeasedAsync(
            LeaseSpec lease, string command, IReadOnlyList<string> argv, IProgress<string>? stdout = null,
            IProgress<string>? stderr = null, IProgress<LeaseViolationEvent>? violations = null, CancellationToken ct = default)
        {
            violations?.Report(Refused(KernelViolationHook.Exec, 1633));
            return Task.FromResult(new ProcessExecutionResult(126, string.Empty, string.Empty, false, JobResourceMetrics.Unavailable,
                TerminalReason: "ExplicitExit",
                Lease: Installed with
                {
                    ViolationsCounted = 1,
                    ViolationsReported = 1,
                    ViolationsComplete = true,
                    ViolationsByHook = new SortedDictionary<uint, ulong> { [1] = 1 },
                }));
        }
    }

    private sealed class Rows : IAuditLedger
    {
        private readonly List<(string Action, string Details)> _rows = new();

        public string[] Of(string action)
        {
            lock (_rows) return _rows.Where(row => row.Action == action).Select(row => row.Details).ToArray();
        }

        public Task AppendLogAsync(Guid missionId, string templateId, string action, string details, string operatorIdentity, CancellationToken cancellationToken = default)
        {
            lock (_rows) _rows.Add((action, details));
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogsAsync(Guid? missionId = null, int limit = 100, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<bool> VerifyLedgerIntegrityAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
    }
}
