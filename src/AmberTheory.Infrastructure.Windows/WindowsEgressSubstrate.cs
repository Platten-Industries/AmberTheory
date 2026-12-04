using System;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;

namespace AmberTheory.Infrastructure.Windows;

/// <summary>
/// Chooses, for one mission, whether its tool is launched with no sockets of its own.
///
/// It wraps whatever selector the host already has: that one is asked first, so a template that runs
/// under the Linux lease still does. For a Windows template it answers in three ways:
/// <list type="bullet">
/// <item>the template makes no claim (<see cref="WindowsEgressPolicy.MayDenySockets"/>), or the
/// filter was never installed on this machine: null, and the engine launches the tool as it always
/// has. Socket denial is an administrator's choice; a machine without it loses nothing;</item>
/// <item>the filter is there: a launcher whose token carries this mission's SID and the egress SID;</item>
/// <item>the filter is half there, or the filter engine cannot say: the same launcher, which asks the
/// engine again itself and refuses to launch. Only "never installed" means "not asked for".</item>
/// </list>
/// The launcher does not take this class's word for anything: it confirms all twelve filters by key
/// before every launch that carries the egress SID.
///
/// Missions only. A workflow step, a remediation and a Copilot tool call use the host's own launcher
/// and are not tagged.
/// </summary>
public sealed class WindowsEgressSubstrate : IExecutionSubstrateSelector
{
    /// <summary>The engine's own name for its Windows sandbox; a tagged launch is still that sandbox.</summary>
    public const string SubstrateName = "Windows";

    private readonly IJailManager _jails;
    private readonly Func<string, IJobSandbox> _jobs;
    private readonly IExecutionSubstrateSelector? _inner;
    private readonly Func<EgressFilterReadback> _readBack;

    public WindowsEgressSubstrate(
        IJailManager jails,
        Func<string, IJobSandbox> jobs,
        IExecutionSubstrateSelector? inner = null,
        Func<EgressFilterReadback>? readBack = null)
    {
        _jails = jails ?? throw new ArgumentNullException(nameof(jails));
        _jobs = jobs ?? throw new ArgumentNullException(nameof(jobs));
        _inner = inner;
        _readBack = readBack ?? WindowsEgressFilter.ReadBack;
    }

    public ExecutionSubstrate? For(SingleToolTemplate template, Guid missionId)
    {
        if (_inner?.For(template, missionId) is { } chosen)
        {
            return chosen;
        }

        if (!WindowsEgressPolicy.MayDenySockets(template) || _readBack().State == EgressFilterPresence.Absent)
        {
            return null;
        }

        var token = new RestrictedTokenProvider(new WorkloadIdentity(missionId, WorkloadEgress.None));
        return new ExecutionSubstrate(SubstrateName, _jails, _jobs, new SuspendedProcessLauncher(token));
    }
}
