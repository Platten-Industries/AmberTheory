using System;
using System.Collections.Generic;
using System.Linq;
using AmberTheory.Core;
using AmberTheory.Core.Interfaces;

namespace AmberTheory.Host;

/// <summary>
/// What one lease was refused, reduced to the words a wider lease would have to be written in.
///
/// A lease that is too narrow says so only as refusals: the proxy's list of the names it turned away,
/// and the kernel's records of what it denied. This turns those into the two things a refusal can
/// name - a host rule the lease lacked, and the inode of an executable it lacked - and counts
/// whatever it could not name, so "nothing more was lacked" and "more was refused than is named
/// here" stay different answers.
///
/// It authorizes nothing. Every name in it was chosen by the leased process, so it records an attempt
/// and not a need, and a request built from it passes the operator's policy and the guest's ceiling
/// exactly as any other request does. What a refusal cannot name is left out on purpose: a refused
/// connect carries an address without its port, a refused open is an attempt on a protected file, and
/// the socket kinds, namespaces and inbound connections no lease may have are not a lease's to ask for.
/// </summary>
/// <param name="MissingHostRules">Each <c>name:port</c> the proxy refused for being outside the lease's rules, once, in the order first refused.</param>
/// <param name="RefusedExecInodes">The inode of each executable the kernel refused to run, once, ascending. The kernel reports no path.</param>
/// <param name="ProxyRefusalsNotNamed">Proxy refusals the daemon counted and did not list, or listed with a target that is not one plain host name.</param>
/// <param name="ProxyRefusalsForOtherReasons">Listed proxy refusals that no wider lease changes: an address that is not public, a TLS name that differs, a full host list.</param>
/// <param name="ExecRefusalsNotNamed">Refused execs with no inode among the records this host kept. Null when the kernel's count of them is not known.</param>
/// <param name="KernelRefusalsByHook">The kernel's own tally per hook word, as <see cref="LeaseOutcome.ViolationsByHook"/> carries it.</param>
public sealed record LeaseRefusalProfile(
    IReadOnlyList<string> MissingHostRules,
    IReadOnlyList<ulong> RefusedExecInodes,
    ulong ProxyRefusalsNotNamed,
    ulong ProxyRefusalsForOtherReasons,
    ulong? ExecRefusalsNotNamed,
    IReadOnlyDictionary<uint, ulong>? KernelRefusalsByHook)
{
    /// <summary>
    /// The proxy's reason for a name outside the lease's rules, exactly as egress_proxy.rs writes it.
    /// LeaseRefusalProfileTests reads the daemon's source for this text, so a reworded reason fails the
    /// build instead of leaving every refused host silently unnamed.
    /// </summary>
    public const string HostNotInLease = "the host is not in this lease's egress policy";

    /// <summary>The daemon cuts a refused target to this many characters, so one this long may be a cut name.</summary>
    private const int ShownTargetLimit = 80;

    /// <summary>HOOK_EXPIRED_FLAG in the kernel program: the deadline made the refusal, whatever the lease allowed.</summary>
    private const uint ExpiredFlag = 0x100;

    /// <summary>The most refused executables <see cref="Describe"/> lists one by one.</summary>
    public const int MaxExecLines = 16;

    /// <summary>Nothing was refused that this host knows of: nothing to report and nothing to record.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsEmpty => MissingHostRules.Count == 0 && RefusedExecInodes.Count == 0 && ProxyRefusalsNotNamed == 0
        && ProxyRefusalsForOtherReasons == 0 && ExecRefusalsNotNamed is null or 0
        && KernelRefusalsByHook is null or { Count: 0 };

    public static LeaseRefusalProfile From(LeaseOutcome? outcome, BoundedViolationLog violations)
    {
        ArgumentNullException.ThrowIfNull(violations);

        var hosts = new List<string>();
        ulong named = 0, unreadable = 0, otherReasons = 0;
        foreach (string refusal in outcome?.EgressRefusals ?? Array.Empty<string>())
        {
            if (!refusal.EndsWith(": " + HostNotInLease, StringComparison.Ordinal))
            {
                otherReasons++;
                continue;
            }

            // The target is the leased process's own text, so it becomes a rule only as one exact
            // name with its port: never a wildcard, which would be wider than anything it dialled,
            // never a name with the port left to default, and never one long enough to have been cut.
            string target = refusal[..^(HostNotInLease.Length + 2)];
            if (target.Length < ShownTargetLimit && target.Contains(':')
                && EgressHostRule.TryParse(target, out EgressHostRule rule) && !rule.Wildcard)
            {
                named++;
                if (!hosts.Contains(rule.ToString()))
                {
                    hosts.Add(rule.ToString());
                }
            }
            else
            {
                unreadable++;
            }
        }

        ulong listed = named + unreadable + otherReasons;
        ulong unlisted = outcome?.EgressRefused is { } refused && refused > listed ? refused - listed : 0;

        var kept = violations.Retained;
        var execs = kept.Where(v => v.Hook == KernelViolationHook.Exec && !v.LeaseExpired).ToArray();
        ulong execsWithInode = (ulong)execs.LongCount(v => v.Detail != 0);

        // How many execs the kernel refused: its own tally when the daemon sent one. Without it the
        // records stand in, but only when the receipt says they are all of them and this host kept
        // every one; otherwise the count is unknown, which is not the same as none.
        ulong? execsCounted = outcome?.ViolationsByHook is { } tally
            ? tally.GetValueOrDefault((uint)KernelViolationHook.Exec)
            : outcome?.ViolationsComplete == true && violations.Total == kept.Count ? (ulong)execs.Length : null;

        return new LeaseRefusalProfile(
            hosts,
            execs.Where(v => v.Detail != 0).Select(v => v.Detail).Distinct().Order().ToArray(),
            unreadable + unlisted,
            otherReasons,
            execsCounted is { } counted ? (counted > execsWithInode ? counted - execsWithInode : 0) : null,
            outcome?.ViolationsByHook);
    }

    /// <summary>What bounds a run_command request's hosts: the list the operator started this server with.</summary>
    public const string OperatorPolicy = "this server's egress host policy";

    /// <summary>
    /// The run reached for no host and no executable its lease did not hold, and the account of that
    /// is whole. Refusals on hooks no lease can lift do not count against it: a resolver's netlink
    /// probe is refused in every lease and says nothing about this one. Unknown is not nothing.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool LacksNothing => MissingHostRules.Count == 0 && RefusedExecInodes.Count == 0 && ProxyRefusalsNotNamed == 0
        && ExecRefusalsNotNamed == 0;

    /// <summary>
    /// Connections and datagrams the kernel refused while the lease was live, or null when its tally
    /// is not known. A lease that names no host has no proxy, so nothing names what it dialled: this
    /// count is then the only account that the run reached for a network it did not have.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public ulong? KernelNetworkRefusals => KernelRefusalsByHook is { } tally
        ? tally.GetValueOrDefault((uint)KernelViolationHook.Connect) + tally.GetValueOrDefault((uint)KernelViolationHook.SendDatagram)
        : null;

    /// <summary>
    /// The missing host rules a caller could name today: those <paramref name="mayName"/> admits. The
    /// rest were refused by a lease and would be refused again before one was asked for.
    /// </summary>
    public IReadOnlyList<string> HostRulesInside(Func<string, bool> mayName)
    {
        ArgumentNullException.ThrowIfNull(mayName);
        return MissingHostRules.Where(mayName).ToArray();
    }

    /// <summary>The same against the operator's own host policy, which is what bounds run_command.</summary>
    public IReadOnlyList<string> HostRulesInside(McpEgressPolicy policy) => HostRulesInside(InPolicy(policy));

    public IEnumerable<string> Describe(McpEgressPolicy policy) => Describe(OperatorPolicy, InPolicy(policy));

    /// <summary>A rule the operator's host policy contains, asked of it the way a request is.</summary>
    public static Func<string, bool> InPolicy(McpEgressPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return rule => policy.AuthorizeHosts(new[] { rule }).Refusal is null;
    }

    /// <summary>
    /// The profile as lines for a person or an agent to read, in the order a lease is written.
    /// <paramref name="scope"/> names what bounds the caller's next request, and <paramref name="mayName"/> is it.
    /// </summary>
    public IEnumerable<string> Describe(string scope, Func<string, bool> mayName)
    {
        if (KernelRefusalsByHook is { Count: > 0 } tally)
        {
            yield return "kernel refusals by hook: " + string.Join(", ", tally.Select(entry => $"{HookName(entry.Key)}={entry.Value}"));
        }

        var inside = HostRulesInside(mayName);
        foreach (string rule in MissingHostRules)
        {
            yield return inside.Contains(rule)
                ? $"host not in this lease: {rule} - inside {scope}, so a request may name it in allowedEgressHosts"
                : $"host not in this lease: {rule} - outside {scope}, so a request naming it is refused before any lease";
        }

        // Bounded, like the list of refusals above it: these lines go into the calling agent's context,
        // and a workload decides how many executables it reaches for. The ledger row holds them all.
        foreach (ulong inode in RefusedExecInodes.Take(MaxExecLines))
        {
            yield return $"executable not in this lease: inode {inode} - the kernel reports the inode, not a path";
        }

        if (RefusedExecInodes.Count > MaxExecLines)
        {
            yield return $"executable not in this lease: {RefusedExecInodes.Count - MaxExecLines} more inode(s), listed in this run's LEASE_REFUSAL_PROFILE row";
        }

        if (ProxyRefusalsNotNamed > 0)
        {
            yield return $"not named: {ProxyRefusalsNotNamed} proxy refusal(s) the daemon did not list, or whose target is not one plain host name";
        }

        if (ExecRefusalsNotNamed is > 0)
        {
            yield return $"not named: {ExecRefusalsNotNamed} refused exec(s) whose record did not reach this server";
        }
        else if (ExecRefusalsNotNamed is null && RefusedExecInodes.Count > 0)
        {
            yield return "not counted: the kernel's own tally of refused execs did not reach this server, so there may be more than are named";
        }

        if (ProxyRefusalsForOtherReasons > 0)
        {
            yield return $"refused for a reason no wider lease changes: {ProxyRefusalsForOtherReasons} proxy refusal(s)";
        }
    }

    private static string HookName(uint word)
    {
        uint hook = word & ~ExpiredFlag;
        string name = Enum.IsDefined(typeof(KernelViolationHook), (int)hook) && hook != 0
            ? ((KernelViolationHook)hook).ToString()
            : $"hook {hook}";
        return (word & ExpiredFlag) != 0 ? name + " after the deadline" : name;
    }
}
