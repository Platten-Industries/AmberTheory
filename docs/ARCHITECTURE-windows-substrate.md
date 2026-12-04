<!-- Companion to ARCHITECTURE.md. Covers AmberTheory.Infrastructure.Windows: what a Windows
     sensor tool process experiences, in the order it experiences it. Read out of the tree at
     f5ed4a3 on 2026-09-12, after the interop surface moved to source-generated P/Invoke.
     Where this disagrees with the code, the code wins and this is the bug. -->

# Windows substrate — what a sensor tool process experiences

Every tool AmberTheory launches on Windows — a mission's sensor, a remediation, a Copilot tool call —
goes through the same launcher and the same four primitives. They are standard defense in depth,
close to the Chromium sandbox recipe, and the [README](../README.md) says plainly that this half is
not the moat. What is worth knowing precisely is **which of them apply to a given tool**, because
not all of them always do.

| Primitive | Class | Seam |
| --- | --- | --- |
| Per-mission directory with a protected ACL | [`NtAclJailManager`](../src/AmberTheory.Infrastructure.Windows/NtAclJailManager.cs) | `IJailManager` |
| CPU, memory and process-count clamps | [`Win32JobSandbox`](../src/AmberTheory.Infrastructure.Windows/Win32JobSandbox.cs) | `IJobSandbox` |
| Reduced authority | [`RestrictedTokenProvider`](../src/AmberTheory.Infrastructure.Windows/RestrictedTokenProvider.cs) | `IRestrictedTokenProvider` |
| No network stack | [`SensorAppContainer`](../src/AmberTheory.Infrastructure.Windows/SensorAppContainer.cs) | applied by the launcher |
| Socket denial by SID, where an administrator installed the filter | [`WindowsEgressFilter`](../src/AmberTheory.Infrastructure.Windows/WindowsEgressFilter.cs), [`WorkloadSids`](../src/AmberTheory.Infrastructure.Windows/WorkloadSids.cs) | confirmed by the launcher when the token asks |
| The suspended launch that ties them together | [`SuspendedProcessLauncher`](../src/AmberTheory.Infrastructure.Windows/SuspendedProcessLauncher.cs) | `IProcessLauncher` |

Every P/Invoke declaration lives in
[`Win32Interop.cs`](../src/AmberTheory.Infrastructure.Windows/Win32Interop.cs). All 47 are
`[LibraryImport]` — marshalling code generated at compile time, no runtime IL stubs — which imposes
two rules on anyone adding to that file:

- **Spell the entry point.** `[LibraryImport]` is always exact-spelling. `[DllImport]` with
  `CharSet.Unicode` probed for the `W`-suffixed export; the generator never does. `CreateJobObject`
  is declared with `EntryPoint = "CreateJobObjectW"` for exactly this reason — without it the
  declaration compiles with zero diagnostics and throws `EntryPointNotFoundException` the first time
  a sandbox is built. It is the one mistake in this file the compiler will not catch, so
  [`Win32InteropMigrationTests`](../tests/AmberTheory.Tests/Win32InteropMigrationTests.cs)
  constructs a real job object to catch it instead.
- **Keep the structs blittable.** A struct carrying a managed reference is rejected outright
  (`SYSLIB1051`), which is why `STARTUPINFO`'s three reserved `LPWSTR` fields are `nint` rather than
  `string` — nothing here assigns them. That rewrite had to leave the native layout untouched,
  because `STARTUPINFOEX`'s size *is* the `cb` that tells the kernel to read the extended form: get
  it wrong and step 3 below silently stops applying. Size and offsets are asserted, not assumed.

## The launch, in order

`LeaseExecutionEngine` drives `SuspendedProcessLauncher.LaunchSuspendedInJobAsync`:

1. **Jail.** `ProvisionJailAsync` creates `<data root>\Jails\{missionId}`
   with a protected DACL — inheritance from the parent severed — granting full control to the
   operator and to SYSTEM, and `Modify` to AmberTheory's AppContainer SID. It becomes the tool's working
   directory.
2. **Job object.** The constructor arms `KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION` and an
   active-process ceiling before any caller can touch it, so a job is never briefly escapable. The
   breakaway flags are absent on purpose: `SILENT_BREAKAWAY_OK` once let
   `powershell -c "Start-Process x"` walk out of the sandbox unclamped. `ConfigureExtendedLimits`
   then applies the template's memory and CPU clamps.
3. **Network isolation, if the template qualifies** — see [who gets it](#who-gets-the-appcontainer).
   The launcher builds a proc-thread attribute list carrying `SECURITY_CAPABILITIES` with the
   container SID and a capability count of zero, and sets `EXTENDED_STARTUPINFO_PRESENT`. If no
   container can be furnished the launch throws `SecurityException`; it never falls back to an
   unconfined process.
4. **Restricted token, if the tool requires one** (`SingleToolDefinition.RequiresRestrictedToken`,
   default true). A token that cannot be built also throws. A provider handed a `WorkloadIdentity`
   tags that token ([socket denial by SID](#socket-denial-by-sid)); where the identity asks for no
   sockets, the launcher first asks the filter engine for the twelve filters by key, and throws
   unless every one is there.
5. **Create suspended.** `CreateProcessAsUserW` with the restricted token, or `CreateProcessW`
   without one — each through its `…ExtendedW` form when the attribute list is present — with
   `CREATE_SUSPENDED | CREATE_NO_WINDOW` and the jail as working directory.
6. **Assign, then resume.** The process joins the job *before* `ResumeThread`, so every clamp is
   in force before its first instruction.
7. **Wait.** stdout and stderr drain from anonymous pipes. A timeout terminates everything in the
   job with exit code 99; a cancellation does the same with 130 and rethrows.
8. **Read back** the exit code, and the CPU and peak-memory figures from the job object itself.
9. **Drain.** The engine drains and deletes the jail on every exit path, retrying while handles
   close. `SweepOrphanJailsAsync` removes what a crash left behind.

A launch that throws becomes a `MISSION_FAILED` ledger row and a readable failure in the stream; it
never reaches the operator as a dead stream.

## What each primitive does not do

The [non-enforcement table](#what-this-substrate-does-not-do) is the consolidated boundary: each
gap names its consequence and the source or measurement that establishes its scope. Source review
and a live negative probe are different evidence, and the table identifies where a probe is absent.

## Who gets the AppContainer

One expression in `LeaseExecutionEngine` decides it:

~~~csharp
denyNetworkAccess: !template.EgressRule.ToolProcessNeedsNetwork && !template.ToolNeedsLocalSubsystems
~~~

| Template | Contained | Why |
| --- | --- | --- |
| Egress scope `ModelGateway`, with `NetworkDenialMeasuredHarmless` declared | **Yes** | The sensor needs no network, and its catalog entry opts in after a comparison inside and outside containment |
| `ModelGateway`, without that measured opt-in | No | Denial could blind the sensor to local services. `Containment_AlsoBlocksWmi_WhichIsWhyWmiTemplatesAreExempt` measures one such failure; per-template comparisons decide the opt-in |
| Egress scope `ToolProcess` | No | An AppContainer is network-or-none, so it cannot admit the one host this sensor needs. The declared FQDN stays an audited claim until a broker or WFP filter exists |

`SingleToolTemplate.ToolNeedsLocalSubsystems` in [`Models.cs`](../src/AmberTheory.Core/Models.cs)
is the inverse of `NetworkDenialMeasuredHarmless`. The earlier command-text scan was retired;
[NetworkToolsUnderDenialTests](../tests/AmberTheory.Tests/NetworkToolsUnderDenialTests.cs)
checks the catalog's opt-ins by running both paths. Linux-leased templates use the guest's policy.

## Socket denial by SID

Built and first measured on 2026-11-28, and measured again on 2026-12-04 after the rename gave the filters new names. 34 of the 38 templates the AppContainer is not applied to claim socket denial.
Both hosts hand the engine [`WindowsEgressSubstrate`](../src/AmberTheory.Infrastructure.Windows/WindowsEgressSubstrate.cs), wrapped
around their lease selector. Where an administrator installed the filter, a mission from one of
those 34 is launched without sockets of its own; on a machine with no filter every launch is what
it was. `ambertheory-egress` installs, removes, reports and measures the filter.

**What it is.** [`RestrictedTokenProvider`](../src/AmberTheory.Infrastructure.Windows/RestrictedTokenProvider.cs) handed a
`WorkloadIdentity` builds the same reduced token with restricting SIDs on it: the user and every
enabled group, so that the second access check grants what the first does; then a class SID, the
mission's SID and, where asked, an egress SID ([`WorkloadSids`](../src/AmberTheory.Infrastructure.Windows/WorkloadSids.cs)). An
administrator runs `ambertheory-egress install` once. It adds twelve persistent Windows Filtering Platform
filters, a permit above a block in each of six layers: connect, accept and listen, over IPv4 and
IPv6 ([`WindowsEgressFilter`](../src/AmberTheory.Infrastructure.Windows/WindowsEgressFilter.cs)). A filter's condition on the user is an
access check against a security descriptor, and a restricting SID can only subtract from one, so
the permit matches every token that does *not* carry the egress SID and the block takes what is
left. Launching needs no administrator, and neither does asking whether the filters are there: the
launcher asks for each by key before a launch that needs them, and throws unless all twelve answer.

**What it is not: network denial.** Measured 2026-11-28 with filters of this shape held in the
filter engine ([record](../src/ambertheory-egress/evidence/2026-11-28-staging-measurements.json)): a tool carrying the egress SID lost TCP, UDP, loopback and
`listen`, the untagged token lost nothing, and the engine reported each drop with the program and
the destination. The same tool still resolved a fresh name through the DNS Client service, still
got an answer from `ping`, and still reached out through WMI. The service sends the DNS query, and
the RPC runtime does not consult the filter engine for a local call; the kernel sends the echo, as
SYSTEM and with nothing of the caller on it (a block keyed on the user or on `ping.exe` let an echo
out, and one keyed on SYSTEM stopped it).
Leaving groups out of the restricting set closes neither, and stops the tool starting first. So
this never replaces the AppContainer where the container can be used, and a template that takes a
host name is not confined by it.

**What the tag costs the work.** With no filter, a tagged token changed 0 of 46 templates' answers
on two days and 1 on a third (one section of `sysops-time-sync`, while the time service was
running). The same record has the comparison: the AppContainer changes 39.

**What socket denial costs the work.** With filters of this shape held, three of the 38 templates
the AppContainer is not applied to changed their answer: `network-proxy-config` and
`sysops-ad-dc-health`, whose `nslookup` timed out where it had answered, and `sysops-time-sync`,
whose every live sample became a timeout. The other 35 answered as before; `ping` and `tracert`
were among them, for the reason above. That is one run, read by a rule and then by eye, and
`ambertheory-egress prove` repeats it with the two tokens alternating.

**The shipped filters, measured.** [`packaging/prove-windows-egress.ps1`](../packaging/prove-windows-egress.ps1)
installed these filters on 2026-12-04, measured them with `ambertheory-egress prove` and removed them
([evidence](../src/ambertheory-egress/evidence/windows-egress-filter.json)). An ordinary process saw all twelve by key. The tagged tool was refused on
every socket probe and the untagged tool on none; the three things that are not sockets stayed
open, as above. Each of the 38 templates ran four times, the two tokens alternating, and a
template changed if a kind of line was in both runs of one token and in neither run of the other.
Thirty-five answered the same, and three did not: the three named above. Thirty-four of the
thirty-five are the claims
([`WindowsEgressPolicy`](../src/AmberTheory.Infrastructure.Windows/WindowsEgressPolicy.cs)), each tied to the hash of the command that
was measured: change a claimed template's command and it is launched as it always was until it is
measured again. The thirty-fifth is `net-dns-audit`. It is left unclaimed because its answer is a
picture of the machine and moves with it.
[`WindowsEgressClaimsTests`](../tests/AmberTheory.Tests/WindowsEgressClaimsTests.cs) refuses a claim the evidence
does not carry, and evidence of filters this build would no longer install.

That was the second measurement. The same script first measured these filters on 2026-11-28, under
the names they had before the rename (that evidence is the same file as of commit `9f676d0`). A
filter's SID and keys are derived from its names, so the renamed filters are other filters, and
every claim waited on the second measurement. On 2026-11-28 thirty-four answered the same. The
same three changed, and `net-dns-audit` was flagged because its `netstat` listed another process's
connection attempts during both tagged runs, not because the tag changed it.

**Which accounts it reaches.** The block is denied a match on SYSTEM, LOCAL SERVICE and NETWORK
SERVICE, so that a persistent filter of AmberTheory's can never take the operating system's own services
off the network. A host running as one of those accounts would therefore start a tool that keeps
its sockets under filters that read back as present. The launcher does not rely on the read-back
for this: before it starts a tool that is to have no sockets, it asks Windows whether the two
descriptors block the token it is about to use (`WindowsEgressFilter.WouldBlock`), and refuses the
launch if they do not. `WouldBlock_AnswersForTheToolsOwnToken_AndIsFalseForAnAccountTheBlockExempts`
gives the same exemption to the test's own account and sees the answer change. Nothing here has
been run as one of the three accounts. The console runs as the operator, the account the
measurement above was made under. The managed service runs under the credential it was installed
with; that account has not been measured, and the check at launch is what answers for it.

**Wired, and what has not been run.** `BothHosts_GiveTheEngineThisSelector_WithTheLeaseSelectorInsideIt`
reads both composition roots and fails if either stops handing the engine the selector. The tagged
launcher itself was measured under the installed filters (the evidence above). So, on 2026-12-04,
were the two things added after the first measurement: the selector choosing that launcher, and
the token check in the paragraph before this one. `ambertheory-egress prove` composed the selector as
each host does, and it tagged the 33 templates whose claims stood at that moment. The
thirty-fourth, `web-autonomous-site-deploy`, was waiting on this measurement, because the rename
had changed its command. One tool was then started through the launcher the selector handed back.
The launch passed the token check, the tool's TCP connection out was blocked, and the launch read
back the egress SID from the tool's own token and all twelve filters (the evidence's `selector`
section). That is one launch of a probe, under the operator's account. No template has been run
through the console or `ambertheory-mcp` with the filter installed.

## The run record

- When a mission ends, [`LeaseExecutionEngine`](../src/AmberTheory.Core/LeaseExecutionEngine.cs)
  seals what it observed into one `MISSION_RUN_FACTS` ledger row: the template's hash, the bound
  command line (scrubbed like the tool's output), the workspace, the job object's limits **as queried
  back from the kernel**, the tool's token **as read from the process before it ran**, the exit code
  against the template's contract, the redaction count, the model, the quality gate's verdict, and the
  teardown order with what was still running at it.
- [`LeaseRunRecordAssembler`](../src/AmberTheory.Infrastructure.Data/Compliance/LeaseRunRecordAssembler.cs)
  builds the six-group record from that row and the mission's other rows, and from nothing else. A
  mission with no facts row is refused rather than described from what is left.
- [`ComplianceArchiveExporter`](../src/AmberTheory.Infrastructure.Data/Compliance/ComplianceArchiveExporter.cs)
  writes the bundle: the record, the entries, a Merkle proof for each, the two verification scripts,
  and `signature.json` when a signing key is configured. An unsigned bundle says so, and its scripts
  exit 2 rather than 0.

## Remediation, secrets and identity

- [`SandboxedRemediationEngine`](../src/AmberTheory.Infrastructure.Windows/Remediation/SandboxedRemediationEngine.cs)
  runs a template's declared fix — and its rollback, where the action declares one — through the
  same jail, job object and launcher, with a ledger row for each. Wired in the console only.
  Each step runs only if it declares a postcondition, a probe and the output it expects, and its
  verdict is that measurement, never the exit code; a step that declares none is refused unrun.
  The shipped catalog defines no fixes yet.
- [`DpapiCredentialVault`](../src/AmberTheory.Infrastructure.Windows/DpapiCredentialVault.cs)
  keeps one file per secret under `<data root>\Vault`, protected with DPAPI
  `CurrentUser` scope and fixed application entropy. That protects against other accounts and
  offline copies; any process running as the operator can decrypt it.
- [`WindowsOperatorIdentityProvider`](../src/AmberTheory.Infrastructure.Windows/WindowsOperatorIdentityProvider.cs)
  names the Windows logon session as the operator for ledger attribution.

The Copilot / Semantic Kernel adapter under
[`Copilot/`](../src/AmberTheory.Infrastructure.Windows/Copilot) drives these same primitives;
it is covered with the other entry points in
[ARCHITECTURE-agent-surface.md](ARCHITECTURE-agent-surface.md#the-copilot--semantic-kernel-adapter).

## Measured, and how

| What | Where |
| --- | --- |
| The overhead of each launch path against the same tool run bare | [`src/ambertheory-bench`](../src/ambertheory-bench), evidence in [`src/ambertheory-bench/evidence`](../src/ambertheory-bench/evidence). The 2026-11-28 run on build 26300 ([evidence](../src/ambertheory-bench/evidence/bench-windows-10.0.26300.0.json)) measured all three paths, each as its median over the bare tool's: production's token 3.56 ms, the AppContainer 4.24 ms, the token tagged for socket denial 4.18 ms. The filter read-back a socket-denied launch makes first took 1.00 ms on its own, with no filter installed. The 95th-percentile differences ran from -0.91 ms to 4.21 ms, which at 50 launches is noise. `DocumentationDriftTests` refuses a latency promise the recorded run does not support |
| Network denial, and the WMI wall that comes with it | `SensorNetworkContainmentTests` — needs a PowerShell host |
| Token reduction | `EgressAndPrivilegeHardeningTests` |
| Socket denial by SID: what the token carries, how the descriptors sort tokens, the filter structures' layout, and the refusal when the filter is absent | `WindowsEgressFilterTests`, `WindowsEgressClaimsTests`. The filter engine's own refusal needs an administrator once: `ambertheory-egress prove`, whose [evidence](../src/ambertheory-egress/evidence/windows-egress-filter.json) the second of those reads |
| Job clamps and the launcher | `HardeningSubsystemTests`, `ProcessLauncherTests` |
| Fixes and rollbacks | `RemediationEngineTests` |

## What this substrate does not do

This table is the Windows counterpart to the Linux [supported-policy contract](../native/ambertheory-agent/SUPPORTED_POLICY.md#not-policed-and-not-claimed-to-be).
It describes the operator-account Windows sensor path, not the in-progress managed WSL bridge.
Source references establish implementation limits; named tests establish only the behavior their
assertions exercise. None of these rows claims an independent security assessment.

The catalog census is **61 templates: 8 Windows network-denied, 38 Windows network-capable,
15 Linux-leased**. The 38 comprise 0 that need network access and 38 that need local Windows
subsystems. That counts what a template declares, not what its tool does: six of the 38 send traffic
to a host named in a parameter, and the [threat model](THREAT-MODEL.md#tier-a--catalog-sensor-missions)
names them. These figures are checked against `CapabilityManifest.CensusOf` by
`DocumentationDriftTests.TheWindowsNonEnforcementTable_MatchesTheCatalogAndOpenUiGap`.

| Gap | Consequence | Evidence and limits of that evidence |
| --- | --- | --- |
| **Destination pinning on Windows** | A network-capable tool is not restricted to its declared FQDN or port by AmberTheory. `IEgressFirewall` guards the control plane's model requests, not a child tool's sockets. | [LeaseExecutionEngine](../src/AmberTheory.Core/LeaseExecutionEngine.cs) passes a network-denial boolean to [SuspendedProcessLauncher](../src/AmberTheory.Infrastructure.Windows/SuspendedProcessLauncher.cs); neither installs a destination filter. [CapabilityManifestTests](../tests/AmberTheory.Tests/CapabilityManifestTests.cs) binds the census. Source-confirmed gap; no WFP/broker enforcement is claimed. [WindowsEgressFilter](../src/AmberTheory.Infrastructure.Windows/WindowsEgressFilter.cs) pins nothing either: it permits a tagged tool no socket at all. A pin was measured once, with a filter kept outside this repository: a second SID whose sublayer permitted one address reached that address over TCP and nothing else ([record](../src/ambertheory-egress/evidence/2026-11-28-staging-measurements.json)). |
| **Network denial for local-subsystem templates** | The AppContainer is omitted where it prevents the sensor reading Windows services. Those tools retain a network stack even when their task needs no external connection. A socket filter keyed on the tool's SID is built, and 34 of them claim it. Where an administrator installed it, both hosts select it for those 34: it closes the tool's own sockets and leaves the DNS Client service, `ping` and WMI open. It is never matched by SYSTEM, LOCAL SERVICE or NETWORK SERVICE, and a launch that asks for it under one of them is refused. | [SensorNetworkContainmentTests](../tests/AmberTheory.Tests/SensorNetworkContainmentTests.cs), `Containment_AlsoBlocksWmi_WhichIsWhyWmiTemplatesAreExempt`, measures the WMI wall; [NetworkToolsUnderDenialTests](../tests/AmberTheory.Tests/NetworkToolsUnderDenialTests.cs) compares declared-denied templates inside and outside the container. A passing network test establishes only the endpoints and controls it actually exercised. What a filter of that shape closed and did not close on 2026-11-28 is in [the record](../src/ambertheory-egress/evidence/2026-11-28-staging-measurements.json); [WindowsEgressFilterTests](../tests/AmberTheory.Tests/WindowsEgressFilterTests.cs) holds what needs no administrator. The shipped filter was measured the same day: [evidence](../src/ambertheory-egress/evidence/windows-egress-filter.json). |
| **Filesystem confinement outside AppContainer** | The jail protects its scratch directory from other principals; it does not prevent the tool accessing other files allowed to its token. The restricted token retains the operator's user SID. | [NtAclJailManager](../src/AmberTheory.Infrastructure.Windows/NtAclJailManager.cs) grants the operator full control. [HardeningSubsystemTests](../tests/AmberTheory.Tests/HardeningSubsystemTests.cs) measures ACL inheritance removal, not read confinement. [RestrictedTokenProvider](../src/AmberTheory.Infrastructure.Windows/RestrictedTokenProvider.cs) reduces privileges, admin membership and integrity without creating a new user. |
| **AppContainer filesystem proof** | The container's filesystem access depends on Windows ACLs and its shared `AmberTheory.Sensor.Contained` SID; AmberTheory does not claim a separately measured per-mission filesystem boundary for this path. | [SensorAppContainer](../src/AmberTheory.Infrastructure.Windows/SensorAppContainer.cs) reuses one profile; [NtAclJailManager](../src/AmberTheory.Infrastructure.Windows/NtAclJailManager.cs) grants that SID access to jails. Network-denial measurements do not prove filesystem isolation; a dedicated filesystem/cross-mission negative probe is absent. |
| **Job-object UI limits** | AmberTheory sets no clipboard or window-messaging restrictions for the operator's desktop. A job's resource limits do not establish those UI restrictions; other Windows access checks may still apply. | [Win32JobSandbox](../src/AmberTheory.Infrastructure.Windows/Win32JobSandbox.cs) sets extended and CPU limits, not `JobObjectBasicUIRestrictions`; [WindowStationAccess](../src/AmberTheory.Infrastructure.Windows/WindowStationAccess.cs) grants launch access to the current desktop. The [roadmap](ROADMAP.md#open-not-scheduled) leaves UI limits open. Source review only: no clipboard/window-message negative probe or UI-limit run-record readback is claimed. |
| **Job objects as file/socket policy** | CPU, memory, process-count and lifetime clamps do not select files, executable identities or network destinations. Those require separate controls. | [Win32JobSandbox](../src/AmberTheory.Infrastructure.Windows/Win32JobSandbox.cs) shows the information classes applied and queried. [EgressAndPrivilegeHardeningTests](../tests/AmberTheory.Tests/EgressAndPrivilegeHardeningTests.cs), `JobSandbox_NeverPermitsBreakaway_SoChildrenCannotLeaveContainment`, checks job membership flags, not file/socket mediation. |
| **Resistance to the operator** | A same-account process can access the operator's own files and user-scoped secrets; a local administrator is outside the containment boundary. Token reduction of a child does not isolate AmberTheory from its host operator. | [DpapiCredentialVault](../src/AmberTheory.Infrastructure.Windows/DpapiCredentialVault.cs) uses `CurrentUser` protection; [EgressAndPrivilegeHardeningTests](../tests/AmberTheory.Tests/EgressAndPrivilegeHardeningTests.cs) checks the child's reduced token. The [threat model](THREAT-MODEL.md#who-may-drive-the-lease-daemon) separately records the owner-root WSL limit. These controls do not establish protection from a malicious operator. |

The documentation test keeps this table and its evidence links present, derives the census from
the current catalog, and requires the UI-limits row while that roadmap item remains open. Closing
a row requires the implementation and a measurement that earns the narrower gap.
