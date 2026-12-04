using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Host;

namespace AmberTheory.Tests;

/// <summary>
/// Stand-ins for the two things a lease test cannot have without a root daemon: the lease's egress
/// proxy and the ledger it reports into. They speak the daemon's words - the reason text is
/// <see cref="LeaseRefusalProfile.HostNotInLease"/>, which LeaseRefusalProfileTests pins to the
/// daemon's own source - and decide nothing a real proxy would not: a host a rule covers is carried,
/// and any other is refused.
/// </summary>
internal static class LeaseStandIns
{
    /// <summary>A lease the daemon reports as installed, enforcing and jailed, before anything ran in it.</summary>
    public static readonly LeaseOutcome Installed = new(
        CgroupId: 5542,
        CgroupPath: "/sys/fs/cgroup/ambertheory_leases/mission_probe-egress-a",
        Enforcing: true,
        Jailed: true,
        ReadOnlyFs: false,
        Workspace: "/var/lib/ambertheory/missions/probe-egress-a",
        WorkspaceCreated: true,
        WorkspaceRemoved: true,
        WorkloadUid: 2000001);
}

/// <summary>
/// A workload that dials a fixed list of hosts through a proxy holding the lease's rules: what a rule
/// covers is carried, the rest is refused in the daemon's words, and one refusal fails the run unless
/// the workload is one that swallows it.
///
/// A lease that names no host has no proxy, as in the daemon. What the workload dials is then refused
/// in the kernel: counted on the connect hook, named by nobody, and absent from the outcome's proxy
/// fields, which only a lease with a proxy carries.
/// </summary>
internal sealed class ProxyStandIn(params string[] dialled) : ILeasedExecutor
{
    public List<LeaseSpec> Leases { get; } = new();

    /// <summary>A tool that is refused a host and reports success anyway.</summary>
    public bool SwallowsRefusals { get; init; }

    /// <summary>A daemon that ran the lease without enforcing it.</summary>
    public bool Enforcing { get; init; } = true;

    public Task<ProcessExecutionResult> ExecuteLeasedAsync(
        LeaseSpec lease, string command, IReadOnlyList<string> argv, IProgress<string>? stdout = null,
        IProgress<string>? stderr = null, IProgress<LeaseViolationEvent>? violations = null, CancellationToken ct = default)
    {
        Leases.Add(lease);
        var rules = (lease.AllowedEgressHosts ?? []).Select(entry => EgressHostRule.TryParse(entry, out var rule) ? rule : null).ToArray();
        bool Carried(string target) => EgressHostRule.TryParse(target, out var asked) && rules.Any(rule => rule is not null && rule.Covers(asked));
        string[] refused = dialled.Where(target => !Carried(target)).ToArray();
        bool proxied = rules.Length > 0;
        ulong inKernel = proxied ? 0 : (ulong)refused.Length;
        var byHook = new SortedDictionary<uint, ulong>();
        if (inKernel > 0)
        {
            byHook[(uint)KernelViolationHook.Connect] = inKernel;
        }

        return Task.FromResult(new ProcessExecutionResult(
            ExitCode: refused.Length == 0 || SwallowsRefusals ? 0 : 56,
            StandardOutput: string.Empty,
            StandardError: string.Empty,
            TimedOut: false,
            FinalMetrics: JobResourceMetrics.Unavailable,
            TerminalReason: "ExplicitExit",
            Lease: LeaseStandIns.Installed with
            {
                Enforcing = Enforcing,
                ViolationsCounted = inKernel,
                ViolationsReported = inKernel,
                ViolationsComplete = true,
                ViolationsByHook = byHook,
                EgressHosts = proxied ? dialled.Where(Carried).Order(StringComparer.Ordinal).ToArray() : null,
                EgressRefused = proxied ? (ulong)refused.Length : null,
                EgressRefusals = proxied ? refused.Select(target => $"{target}: {LeaseRefusalProfile.HostNotInLease}").ToArray() : null,
            }));
    }
}

/// <summary>A ledger that keeps its rows in order, so a test can read what was recorded and when.</summary>
internal sealed class LedgerRows : IAuditLedger
{
    private readonly List<(string Action, string Details)> _rows = new();

    public string[] Actions
    {
        get { lock (_rows) return _rows.Select(row => row.Action).ToArray(); }
    }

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
