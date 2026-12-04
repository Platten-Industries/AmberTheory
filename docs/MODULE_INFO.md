<!-- Inventory of every buildable unit. Read out of the project files at 0027e57 on 2026-09-10; the
     commands at the bottom regenerate each fact. Relative links are checked by
     DocumentationDriftTests, so a moved file fails the build instead of quietly rotting here.
     Package versions are deliberately left to the project files except where the version is itself
     the point. -->

# Module info

## At a glance

| Module | Path | Language · target | Ships | Role |
| --- | --- | --- | --- | --- |
| **AmberTheory.Core** | [`src/AmberTheory.Core`](../src/AmberTheory.Core) | C# · `net10.0` | Yes | Contracts, models, the mission pipeline and every engine that composes it |
| **AmberTheory.Infrastructure.Windows** | [`src/AmberTheory.Infrastructure.Windows`](../src/AmberTheory.Infrastructure.Windows) | C# · `net10.0-windows` | Yes | Jail, job object, restricted token, AppContainer launch, DPAPI vault, remediation, Copilot adapter |
| **AmberTheory.Infrastructure.Network** | [`src/AmberTheory.Infrastructure.Network`](../src/AmberTheory.Infrastructure.Network) | C# · `net10.0` | Yes | Egress firewall, model clients, DLP, identity, SIEM and EDR, trigger listeners |
| **AmberTheory.Infrastructure.Data** | [`src/AmberTheory.Infrastructure.Data`](../src/AmberTheory.Infrastructure.Data) | C# · `net10.0` | Yes | SQLite storage, chained ledger, Merkle proofs and compliance export, retention, memory, catalogs, registries |
| **AmberTheory.Infrastructure.Linux** | [`src/AmberTheory.Infrastructure.Linux`](../src/AmberTheory.Infrastructure.Linux) | C# · `net10.0` | Yes, inside `ambertheory-mcp` and the console | The Windows-side bridge to `ambertheory-agent` |
| **AmberTheory.Host** | [`src/AmberTheory.Host`](../src/AmberTheory.Host) | C# · `net10.0` | Yes, inside `ambertheory-mcp` and the console | What both hosts share: the substrate's doctor, mount and unmount, and the daemon they install |
| **AmberTheory.UI** | [`src/AmberTheory.UI`](../src/AmberTheory.UI) | C# · WinUI 3 · `net10.0-windows10.0.19041.0` | As `dist\App`, self-contained | The operator console; composition root one |
| **ambertheory-mcp** | [`src/ambertheory-mcp`](../src/ambertheory-mcp) | C# · `net10.0-windows` · exe | Yes — the licensee-facing surface | The MCP server; composition root two |
| **ambertheory-bench** | [`src/ambertheory-bench`](../src/ambertheory-bench) | C# · `net10.0-windows` · exe | No | Measures the governed launch path against a bare one |
| **AmberTheory.Tests** | [`tests/AmberTheory.Tests`](../tests/AmberTheory.Tests) | C# · xUnit · `net10.0-windows` | No | The suite |
| **ambertheory-agent** | [`native/ambertheory-agent`](../native/ambertheory-agent) | Rust 2021 and BPF C · Linux | Yes — the licensed daemon | The resident lease daemon and its BPF-LSM program |
| **splat-canary** | [`native/splat-canary`](../native/splat-canary) | Rust 2021 and BPF C · Linux | No — a frozen proof | The standalone `-EPERM` harness |
| **ambertheory-langgraph** | [`src/ambertheory-langgraph-py`](../src/ambertheory-langgraph-py) | Python ≥ 3.10 | As an adapter | LangChain and LangGraph tools over `ambertheory-mcp` |
| **packaging** | [`packaging`](../packaging) | PowerShell | Deferred | Signed MSIX build; Intune and SCCM install and uninstall |

"Ships" follows the live plan: what a licensee embeds. The console and the MSIX pipeline build, but
nothing on the critical path depends on them.

## Project references

```mermaid
flowchart BT
    CORE["Core"]
    WIN["Infrastructure.Windows"] --> CORE
    NET["Infrastructure.Network"] --> CORE
    DATA["Infrastructure.Data"] --> CORE
    LNX["Infrastructure.Linux"] --> CORE
    HOST["Host"] --> CORE
    HOST --> DATA
    HOST --> LNX
    UI["UI"] --> CORE
    UI --> WIN
    UI --> NET
    UI --> DATA
    UI --> LNX
    UI --> HOST
    MCP["ambertheory-mcp"] --> CORE
    MCP --> WIN
    MCP --> NET
    MCP --> DATA
    MCP --> LNX
    MCP --> HOST
    BENCH["ambertheory-bench"] --> CORE
    BENCH --> WIN
    TESTS["Tests"] --> MCP
    TESTS --> WIN
    TESTS --> NET
    TESTS --> DATA
    TESTS --> LNX
    TESTS --> HOST
```

Arrows point from a project to what it references; the tests also reference Core directly. The
graph is a plain DAG: the infrastructure libraries reference only Core, `Host` is the one library
above them and both hosts share it, and nothing references a host except the tests, which reference
`ambertheory-mcp`. Both hosts reference `Infrastructure.Linux` and run Linux-lease templates through it. The Rust crates and the Python package sit
outside the solution; the Python package reaches C# only by launching `ambertheory-mcp`.

---

## AmberTheory.Core

- **Target:** `net10.0`.
- **References:** none. **Packages:** none. **Referenced by:** every other C# project.
- **Contracts:** [`Interfaces.cs`](../src/AmberTheory.Core/Interfaces.cs) — the platform
  seams, plus the Linux lease records (`LeaseSpec`, `LeaseResourceLimits`, `LeaseViolationEvent`);
  [`OperatorIdentity.cs`](../src/AmberTheory.Core/OperatorIdentity.cs); and the contracts that
  sit beside their engines in `Crew/`, `Workflow/` and `QualityIsland/Contracts/`.
- **Models:** [`Models.cs`](../src/AmberTheory.Core/Models.cs) — templates, egress rules,
  remediation actions, projects, `LeaseChunk`, ledger and Merkle records, `JobResourceMetrics`,
  identity and diagnosis records; [`Enums.cs`](../src/AmberTheory.Core/Enums.cs);
  [`CopilotSafetyModels.cs`](../src/AmberTheory.Core/CopilotSafetyModels.cs);
  [`RetentionPolicy.cs`](../src/AmberTheory.Core/RetentionPolicy.cs).
- **The pipeline:** [`LeaseExecutionEngine.cs`](../src/AmberTheory.Core/LeaseExecutionEngine.cs),
  [`GovernedArgumentBinder.cs`](../src/AmberTheory.Core/GovernedArgumentBinder.cs),
  [`PosixArgumentSplitter.cs`](../src/AmberTheory.Core/PosixArgumentSplitter.cs),
  [`StructuredDiagnosisContract.cs`](../src/AmberTheory.Core/StructuredDiagnosisContract.cs),
  [`JsonFindingsExtractor.cs`](../src/AmberTheory.Core/JsonFindingsExtractor.cs),
  [`TelemetryGrounder.cs`](../src/AmberTheory.Core/TelemetryGrounder.cs),
  [`DynamicCodeAstValidator.cs`](../src/AmberTheory.Core/DynamicCodeAstValidator.cs),
  [`FatalErrorLog.cs`](../src/AmberTheory.Core/FatalErrorLog.cs).
- **Engines:** [`GovernedInvestigationLoop.cs`](../src/AmberTheory.Core/GovernedInvestigationLoop.cs)
  with [`ReActDecisionContract.cs`](../src/AmberTheory.Core/ReActDecisionContract.cs),
  [`ProjectExecutionEngine.cs`](../src/AmberTheory.Core/ProjectExecutionEngine.cs),
  [`Crew/`](../src/AmberTheory.Core/Crew), [`Brain/`](../src/AmberTheory.Core/Brain),
  [`Workflow/`](../src/AmberTheory.Core/Workflow),
  [`QualityIsland/`](../src/AmberTheory.Core/QualityIsland) — oracles, evaluators and the
  Bradley–Terry arbiter.
- **Tests:** `AgentBrainTests`, `ArgumentVectorContractTests`, `BradleyTerryArbiterTests`,
  `DiagnosticFindingsExtractorTests`, `EngineResilienceTests`, `FailureIsNotEvidenceTests`,
  `FatalErrorLogTests`, `GovernedArgumentBinderTests`, `GovernedCrewDefectRegressionTests`,
  `GovernedCrewEngineTests`, `GovernedInvestigationLoopTests`, `PreLeaseRecallTests`,
  `ProjectExecutionEngineTests`, `QualityIslandTests`, `StructuredDiagnosisContractTests`,
  `TelemetryGroundingTests`, `WorkflowEngineTests`, `WorkflowGovernanceTests`, with
  `WorkflowLeaseDoubles` as shared fakes.

## AmberTheory.Infrastructure.Windows

- **Target:** `net10.0-windows`, with `AllowUnsafeBlocks`.
- **References:** Core. **Packages:** `System.Security.Cryptography.ProtectedData` for DPAPI;
  `Microsoft.Extensions.DependencyInjection.Abstractions` for `AddAmberTheoryCopilotSafety`.
- **Referenced by:** the console, `ambertheory-mcp`, `ambertheory-bench`, the tests.
- **Namespaces do not follow folders.** The root files declare
  `AmberTheory.Infrastructure.Windows.Jails` (`NtAclJailManager`), `.JobObjects`
  (`Win32JobSandbox`), `.Process` (`SuspendedProcessLauncher`), `.Security`
  (`RestrictedTokenProvider`, `SensorAppContainer`, `WindowsOperatorIdentityProvider`), `.Vault`
  (`DpapiCredentialVault`) and `.Native` (`Win32Interop`). `Remediation/` and `Copilot/` match their
  namespaces.
- **Owns:** [`SuspendedProcessLauncher.cs`](../src/AmberTheory.Infrastructure.Windows/SuspendedProcessLauncher.cs),
  [`Win32JobSandbox.cs`](../src/AmberTheory.Infrastructure.Windows/Win32JobSandbox.cs),
  [`RestrictedTokenProvider.cs`](../src/AmberTheory.Infrastructure.Windows/RestrictedTokenProvider.cs),
  [`NtAclJailManager.cs`](../src/AmberTheory.Infrastructure.Windows/NtAclJailManager.cs),
  [`SensorAppContainer.cs`](../src/AmberTheory.Infrastructure.Windows/SensorAppContainer.cs),
  [`Win32Interop.cs`](../src/AmberTheory.Infrastructure.Windows/Win32Interop.cs),
  [`DpapiCredentialVault.cs`](../src/AmberTheory.Infrastructure.Windows/DpapiCredentialVault.cs),
  [`WindowsOperatorIdentityProvider.cs`](../src/AmberTheory.Infrastructure.Windows/WindowsOperatorIdentityProvider.cs),
  [`Remediation/`](../src/AmberTheory.Infrastructure.Windows/Remediation),
  [`Copilot/`](../src/AmberTheory.Infrastructure.Windows/Copilot).
- **Tests:** `CopilotSafetySubstrateTests`, `CredentialRemovalTests`,
  `EgressAndPrivilegeHardeningTests`, `HardeningSubsystemTests`, `ProcessLauncherTests`,
  `RemediationEngineTests`, `SensorNetworkContainmentTests`.
- **Detail:** [ARCHITECTURE-windows-substrate.md](ARCHITECTURE-windows-substrate.md).

## AmberTheory.Infrastructure.Network

- **Target:** `net10.0`. **References:** Core. **Packages:** none.
- **Referenced by:** the console, `ambertheory-mcp`, the tests.
- **Namespaces do not follow folders** for the root files: `.Egress` (`EgressFirewallHandler`),
  `.Http` (`HardenedHttpClientFactory`), `.Identity` (`PkceLoopbackAuthService`,
  `ServiceAccountAuthService`) and `.Vertex` (`VertexAiStreamClient`). `Ai/`, `Dlp/`, `Edr/`,
  `Identity/`, `Siem/` and `Triggers/` match.
- **Owns:** [`EgressFirewallHandler.cs`](../src/AmberTheory.Infrastructure.Network/EgressFirewallHandler.cs),
  [`HardenedHttpClientFactory.cs`](../src/AmberTheory.Infrastructure.Network/HardenedHttpClientFactory.cs),
  [`Ai/`](../src/AmberTheory.Infrastructure.Network/Ai) — the Claude and Gemini clients, the
  router and the key classifier;
  [`Dlp/`](../src/AmberTheory.Infrastructure.Network/Dlp),
  [`Identity/`](../src/AmberTheory.Infrastructure.Network/Identity) — JWT and API-key
  validation, token lifecycle, revocation, the credential sanitizer;
  [`Siem/`](../src/AmberTheory.Infrastructure.Network/Siem),
  [`Edr/`](../src/AmberTheory.Infrastructure.Network/Edr),
  [`Triggers/`](../src/AmberTheory.Infrastructure.Network/Triggers).
- **Constructed by neither host:** `VertexAiStreamClient`, `PkceLoopbackAuthService`,
  `ServiceAccountAuthService`, and everything in `Triggers/`.
- **Tests:** `AiGatewayTests`, `DlpSanitizerTests`, `LoopbackGateTests`, `ModelStreamClientTests`,
  `SanitizationAndRevocationTests`, `SecurityHubOrchestrationTests`, `SecurityHubViewModelTests`,
  `SiemAndEdrIntegrationTests`, `TokenValidationAndLifecycleTests`.

## AmberTheory.Infrastructure.Data

- **Target:** `net10.0`. **References:** Core.
- **Packages:** `Microsoft.Data.Sqlite`, versioned **per target framework** in the project file:
  the single shared version it replaced pulled a native SQLite carrying `GHSA-2m69-gcr7-jv3q` into
  both legs.
- **Referenced by:** the console, `ambertheory-mcp`, the tests.
- **Namespaces do not follow folders** for two root files: `.Audit` (`SqliteChainedAuditLedger`)
  and `.Templates` (`SqliteTemplateRegistry`). `Catalog/`, `Compliance/`, `Retention/` and `Vector/`
  match.
- **Owns:** [`SqliteStorageContext.cs`](../src/AmberTheory.Infrastructure.Data/SqliteStorageContext.cs),
  [`SqliteChainedAuditLedger.cs`](../src/AmberTheory.Infrastructure.Data/SqliteChainedAuditLedger.cs),
  the three registries, [`Catalog/`](../src/AmberTheory.Infrastructure.Data/Catalog) — the
  template catalog split by domain, plus the project and crew catalogs;
  [`Compliance/`](../src/AmberTheory.Infrastructure.Data/Compliance),
  [`Retention/`](../src/AmberTheory.Infrastructure.Data/Retention),
  [`Vector/`](../src/AmberTheory.Infrastructure.Data/Vector). Since 2026-10-10
  [`Catalog/LeasedWebProbe.cs`](../src/AmberTheory.Infrastructure.Data/Catalog/LeasedWebProbe.cs) moves
  the eight web-fetching templates under the Linux lease, running the embedded
  [`LeasedWebProbe.py`](../src/AmberTheory.Infrastructure.Data/Catalog/LeasedWebProbe.py) in the guest.
- **Constructed by neither host:** `DataRetentionService`, `SqliteGovernedCrewRegistry`.
- **Tests:** `AuditAndSecurityTests`, `DataRetentionTests`, `GovernedCrewRegistryTests`,
  `GovernedProjectCatalogTests`, `HmacAuditLedgerAndAstValidatorTests`,
  `MerkleComplianceArchiveTests`, `SemanticMemoryTests`, `TemplateRegistryExpansionTests`,
  `SqlitePoolIsolationTests`.
- **Detail:** [ARCHITECTURE-control-plane.md](ARCHITECTURE-control-plane.md#evidence-and-memory).

## AmberTheory.Infrastructure.Linux

- **Target:** `net10.0`. **References:** Core. **Packages:** none.
- **Referenced by:** `ambertheory-mcp`, the console (since 2026-09-24, for the leased missions) and the tests.
- **Owns:** [`WslLeasedExecutor.cs`](../src/AmberTheory.Infrastructure.Linux/WslLeasedExecutor.cs),
  [`TemplatePolicyCompiler.cs`](../src/AmberTheory.Infrastructure.Linux/TemplatePolicyCompiler.cs),
  [`LinuxLeaseSubstrate.cs`](../src/AmberTheory.Infrastructure.Linux/LinuxLeaseSubstrate.cs) — the
  jail, job and launcher a governed mission gets when its template names the Linux lease, with the
  lease compiled from the template —
  [`WslSubstrateHealthChecker.cs`](../src/AmberTheory.Infrastructure.Linux/WslSubstrateHealthChecker.cs).
- **Tests:** `LinuxSubstrateAndCompilerTests`, `SubstrateHealthHonestyTests`,
  `WslLeasedExecutorWireTests`, `LeasedRunTests`.
- **Detail:** [ARCHITECTURE-linux-substrate.md](ARCHITECTURE-linux-substrate.md#the-bridge-on-windows).

## AmberTheory.Host

- **Target:** `net10.0`. **References:** Core, Data, Linux. **Packages:** none.
- **Referenced by:** `ambertheory-mcp`, the console and the tests. Added 2026-10-10, when the substrate code
  moved out of `ambertheory-mcp` so the desktop app could install, check and remove its own guest.
- **Owns:** [`SubstrateDoctor.cs`](../src/AmberTheory.Host/SubstrateDoctor.cs) — what this host will
  enforce; [`SubstrateProvisioner.cs`](../src/AmberTheory.Host/SubstrateProvisioner.cs) and
  [`SubstrateUnmounter.cs`](../src/AmberTheory.Host/SubstrateUnmounter.cs) — mount and unmount, with
  [`MountManifest.cs`](../src/AmberTheory.Host/MountManifest.cs) between them;
  [`McpEgressPolicy.cs`](../src/AmberTheory.Host/McpEgressPolicy.cs) — the egress endpoints a lease may
  name; [`SubstrateOptions.cs`](../src/AmberTheory.Host/SubstrateOptions.cs) — what each host passes in,
  in its own operator's words; [`SubstrateLifecycle.cs`](../src/AmberTheory.Host/SubstrateLifecycle.cs)
  — the console's plan-then-apply machine over all three;
  [`ManagedBridgeClient.cs`](../src/AmberTheory.Host/ManagedBridgeClient.cs) — the console's leases
  through a managed bridge's pipe, failing closed when one is configured and unavailable, with
  [`ManagedBridgeConfiguration.cs`](../src/AmberTheory.Host/ManagedBridgeConfiguration.cs) and
  [`ManagedLeaseRequest.cs`](../src/AmberTheory.Host/ManagedLeaseRequest.cs);
  [`LeaseTemplate.cs`](../src/AmberTheory.Host/LeaseTemplate.cs),
  [`LeaseEnvelope.cs`](../src/AmberTheory.Host/LeaseEnvelope.cs),
  [`LeaseAdmission.cs`](../src/AmberTheory.Host/LeaseAdmission.cs) and
  [`TaskEnvelopeStore.cs`](../src/AmberTheory.Host/TaskEnvelopeStore.cs) — the template, the envelope,
  the admission decision and the store behind `run_task` ([TASK-ENVELOPES.md](TASK-ENVELOPES.md));
  [`LeaseRefusalProfile.cs`](../src/AmberTheory.Host/LeaseRefusalProfile.cs) — what a refused lease
  lacked, from the `EXIT` frame's `egressRefusals` and `violationsByHook`. The daemon `provision`
  installs is embedded here when `AmberTheoryAgentBinary` is passed, so it reaches `ambertheory-mcp.exe` through the
  reference.
- **Tests:** `SubstrateDoctorTests`, `SubstrateProvisionerTests`, `SubstrateUnmountTests`,
  `SubstrateLifecycleTests`, `ManagedBridgeTests`, `LeaseRefusalProfileTests`, `TaskEnvelopeTests`.

## AmberTheory.UI

- **Target:** `net10.0-windows10.0.19041.0`, minimum platform `10.0.17763.0`, `win-x64`, unpackaged
  (`WindowsPackageType` `None`), with both .NET and the Windows App SDK self-contained in `dist\App`.
- **References:** Core, Windows, Network, Data, Linux, Host.
- **Packages:** `Microsoft.WindowsAppSDK` **2.5.1**, since 2026-09-18; `Microsoft.Graphics.Win2D`; `Microsoft.Windows.SDK.BuildTools`;
  `CommunityToolkit.Mvvm`; `CommunityToolkit.WinUI.Controls.Primitives`;
  `Microsoft.Extensions.DependencyInjection`.
- **Composition root:** [`App.xaml.cs`](../src/AmberTheory.UI/App.xaml.cs), which also routes
  every fatal path to `FatalErrorLog` and a message box, so a failed start leaves evidence.
- **Screens,** from [`MainWindow.xaml.cs`](../src/AmberTheory.UI/MainWindow.xaml.cs):
  QuickDiagnostician (the start page), WelcomeOnboarding, LiveMissionMonitor, TemplateCatalog,
  ProjectStudio, SecurityAudit, SemanticSearch, JailInspector, KernelLease and Settings — each a view under
  `Views/` and a view model at the project root.
- **Rendering:** `Effects/` — composition shaders, and Win2D HLSL whose bytecode is built only when
  the SDK's `fxc` is found; `Graphics/` — a Direct3D swap-chain host. The palette is
  [`Styles/AmberTheoryDesignTokens.xaml`](../src/AmberTheory.UI/Styles/AmberTheoryDesignTokens.xaml).
- **Suppressed warning:** `MVVMTK0045`, with the reasoning in the project file;
  `UiWarningSuppressionTests` fails if AOT or trimming is ever switched on, the one case where the
  warning would matter.
- **Runs from** `dist\App`, a `dotnet publish` output — see [CONTEXT.md](CONTEXT.md#working-in-this-tree).
- **Self-test:** `AmberTheory.UI.exe --self-test [--self-test-report <path>]` opens every page in
  [`MainWindow.EveryPage`](../src/AmberTheory.UI/MainWindow.xaml.cs), waits for each to load,
  writes a JSON report and exits 0, or 2 when a page failed, 1 when the console failed before its
  window, 3 when it did not finish ([`ConsoleSelfTest.cs`](../src/AmberTheory.UI/ConsoleSelfTest.cs)).
  `packaging/build-client-dist.ps1` runs it on the published console and fails the package on any
  code but 0 - the only run-time check of the pages there is.
- **Tests:** source-level only, because a test project cannot reference the WinUI app:
  `CompositionRootTests`, `UiWarningSuppressionTests`, `ShaderAssetVerificationTests`,
  `XamlResourceKeyTests`; the pages themselves are checked by the self-test above, and
  `CompositionRootTests` holds its page list to every view under `Views/` and every menu item.

## ambertheory-mcp

- **Target:** `net10.0-windows`, exe, root namespace `AmberTheoryMcp`.
- **References:** Core, Linux, Host, Data, Network, Windows. **Packages:** `System.ServiceProcess.ServiceController`.
- **Referenced by:** the tests.
- **Owns:** [`Program.cs`](../src/ambertheory-mcp/Program.cs) — composition and the stdio loop;
  [`McpServerCommand.cs`](../src/ambertheory-mcp/McpServerCommand.cs) — the command line, decided before
  anything is built;
  [`McpServerHandler.cs`](../src/ambertheory-mcp/McpServerHandler.cs) — dispatch and the fifteen tools, with
  [`McpServerHandler.ManagedLease.cs`](../src/ambertheory-mcp/McpServerHandler.ManagedLease.cs) serving the
  console's managed leases and [`McpServerHandler.Task.cs`](../src/ambertheory-mcp/McpServerHandler.Task.cs)
  serving `run_task`;
  [`EnvelopeCommand.cs`](../src/ambertheory-mcp/EnvelopeCommand.cs) — `ambertheory-mcp envelope`, the
  operator's review, approval and withdrawal of task envelopes;
  [`ManagedBridgeHost.cs`](../src/ambertheory-mcp/ManagedBridgeHost.cs) and
  [`ManagedBridgeCommand.cs`](../src/ambertheory-mcp/ManagedBridgeCommand.cs) — the managed bridge service and
  its deployment;
  [`McpProtocol.cs`](../src/ambertheory-mcp/McpProtocol.cs) — the JSON-RPC and MCP records;
  [`McpOperatorIdentityProvider.cs`](../src/ambertheory-mcp/McpOperatorIdentityProvider.cs);
  [`WorkspaceGuard.cs`](../src/ambertheory-mcp/WorkspaceGuard.cs).
- **Tests:** `AuditPayloadAndPreExecutionAuthTests`, `McpServerTests`, `McpTraceAnchorTests`,
  `OperatorAttributionTests`, `AmberTheoryMcpCommandLineTests`, `WorkspaceConfinementTests`,
  `TaskEnvelopeTests`, and `DocumentationDriftTests`, which holds `tools/list` to the README.
- **Detail:** [ARCHITECTURE-agent-surface.md](ARCHITECTURE-agent-surface.md#ambertheory-mcp).

## ambertheory-bench

- **Target:** `net10.0-windows`, exe, with workstation, non-concurrent GC so collection pauses do not
  land in the measured window.
- **References:** Core, Windows.
- **Does:** runs `cmd.exe /c exit 0` through the governed launch path and bare, alternating, and
  writes `bench-*.json` to [`evidence/`](../src/ambertheory-bench/evidence). It is not part of
  `dotnet test` — timing assertions in a suite get flaky and then muted — and is run with
  `dotnet run --project src/ambertheory-bench -c Release`.

## AmberTheory.Tests

- **Target:** `net10.0-windows`. **Packages:** `xunit`, `xunit.runner.visualstudio`,
  `Microsoft.NET.Test.Sdk`, `coverlet.collector`.
- **References:** Core, Windows, Network, Data, Linux, Host, `ambertheory-mcp`.
- **Beside it:** [`AmberTheory.SubstrateProbe`](../tests/AmberTheory.SubstrateProbe), an exe
  outside the solution that plans (`--plan`) or runs (`--execute`) the eight leased web probes against
  a real daemon. It is the live acceptance run for roadmap 5.0, never part of `dotnet test`.
- **Constraint:** data-driven tests use `[InlineData]` only. `NoDataSourceEscapesTheTestCounter`
  fails on `[MemberData]` or `[ClassData]`, because the documentation's test count is computed by
  reflection and could not see them.
- **Replay fixtures:** [`Fixtures/LeaseRuns/`](../tests/AmberTheory.Tests/Fixtures/LeaseRuns/README.md)
  holds recorded missions - the sensor's scrubbed output, the model's answer, the verdict - and
  `LeaseReplayTests` runs every one through the real post-tool pipeline with no model, via
  `LeaseReplayHarness`; `LeaseFixtureExporter` turns the console's own indexed runs into fixtures.
  The live canary in `LiveLeaseTests` records a large template's run and replays it before it passes.
- **Cross-cutting:** `DocumentationDriftTests`, `EndToEndVerificationTests` with
  `DiagnosticVerificationRunner`.

## ambertheory-agent

- **Crate:** `ambertheory-agent` 0.2.0, edition 2021. **Dependencies:** `libbpf-rs` 0.24 — its API still
  moves, so the version is pinned — plus `tokio`, `clap`, `serde`, `serde_json`, `libc`, `anyhow`,
  `rand`, `tracing`, `tracing-subscriber`, `hmac` 0.12 with `sha2` 0.10 for protocol 3's handshake,
  and `rsa` 0.10 with `getrandom` 0.4 to sign lease outcomes; `libbpf-cargo` 0.24 at build time.
- **Owns:** [`src/main.rs`](../native/ambertheory-agent/src/main.rs) — the daemon and its protocol;
  [`lease.rs`](../native/ambertheory-agent/src/lease.rs), [`cgroup.rs`](../native/ambertheory-agent/src/cgroup.rs),
  [`auth.rs`](../native/ambertheory-agent/src/auth.rs), [`violation.rs`](../native/ambertheory-agent/src/violation.rs),
  [`secrets.rs`](../native/ambertheory-agent/src/secrets.rs), [`secret_memory.rs`](../native/ambertheory-agent/src/secret_memory.rs),
  [`secret_recovery.rs`](../native/ambertheory-agent/src/secret_recovery.rs), [`identities.rs`](../native/ambertheory-agent/src/identities.rs),
  and [`execution.rs`](../native/ambertheory-agent/src/execution.rs) — the opt-in secret broker and child controls,
  with their separate [5.2 contract and proof boundary](../native/ambertheory-agent/SECRETS.md);
  [`cow.rs`](../native/ambertheory-agent/src/cow.rs), which is parked;
  [`src/bpf/lease_lsm.bpf.c`](../native/ambertheory-agent/src/bpf/lease_lsm.bpf.c); a generated
  `vmlinux.h` — never hand-edit it.
- **Scripts:** [`run-daemon.sh`](../native/ambertheory-agent/run-daemon.sh) builds into
  `~/.cache/ambertheory-agent-target` — not `/tmp`, where any guest user could plant what it runs — and
  starts the daemon as root on loopback;
  [`probe-daemon.sh`](../native/ambertheory-agent/probe-daemon.sh) exercises a running daemon.
- **Evidence:** [`evidence/`](../native/ambertheory-agent/evidence). **Policy:**
  [`SUPPORTED_POLICY.md`](../native/ambertheory-agent/SUPPORTED_POLICY.md).
- **Tests:** `cargo test` for what userspace can check; the root probe for everything else.
- **Detail:** [ARCHITECTURE-linux-substrate.md](ARCHITECTURE-linux-substrate.md).

## splat-canary

- **Crate:** `splat-canary` 0.1.0, license `MIT OR Apache-2.0`; its BPF program declares "GPL", as a
  BPF-LSM program must, and NOTICE also offers it under GPL-2.0-or-later. `libbpf-rs` 0.24 is pinned
  like the daemon's.
- **Scripts:** [`preflight.sh`](../native/splat-canary/preflight.sh) gives a GREEN, YELLOW or RED
  verdict on the kernel; [`setup-guest.sh`](../native/splat-canary/setup-guest.sh) installs the
  toolchain and generates `vmlinux.h`; [`run-canary.sh`](../native/splat-canary/run-canary.sh)
  builds and fires the canary and exits non-zero on a bad run.
- **Evidence:** [`evidence/`](../native/splat-canary/evidence).
- **Frozen:** its BPF program is a fork kept at the shape its evidence was produced against. See
  its [README](../native/splat-canary/README.md).

## ambertheory-langgraph

- **Package:** `ambertheory-langgraph` 0.1.0, Python ≥ 3.10. **Dependencies:** `mcp`, `langchain-core`,
  `pydantic`; `langgraph` as an extra. **Declared license:** MIT OR Apache-2.0, in `pyproject.toml`,
  as for the repository as a whole (NOTICE).
- **Owns:** [`ambertheory_langgraph/substrate.py`](../src/ambertheory-langgraph-py/ambertheory_langgraph/substrate.py),
  [`ambertheory_langgraph/tools.py`](../src/ambertheory-langgraph-py/ambertheory_langgraph/tools.py).
- **Tests:** none in this repository.
- **Detail:** [ARCHITECTURE-agent-surface.md](ARCHITECTURE-agent-surface.md#ambertheory-langgraph).

## packaging

- [`build-msix.ps1`](../packaging/build-msix.ps1) publishes the console self-contained for
  `win-x64` and packs and signs an MSIX when the Windows SDK's `makeappx` and `signtool` are
  present. `dist\App` is self-contained too since 2026-09-18, so the two differ only in packaging.
- [`install-enterprise.ps1`](../packaging/install-enterprise.ps1) and
  [`uninstall-enterprise.ps1`](../packaging/uninstall-enterprise.ps1) are the silent Intune and
  SCCM install and removal.
- [`reprove-substrate.ps1`](../packaging/reprove-substrate.ps1), added 2026-09-23, re-records the
  daemon and last-hop evidence in one command: a fresh build started as root through `wsl -u root`,
  both probes with their evidence written into the tree, the installed unit put back, and exit 0
  only when both verdicts are PASS against the kernel program in the tree. For the operator's own
  terminal; an agent is refused every route to a root daemon.
- Deferred: the runbook leaves MSIX out on purpose, and the live plan ships `ambertheory-mcp` without an
  installer.

---

## Evidence files

| File | Written by | Held by the suite to |
| --- | --- | --- |
| [`native/splat-canary/evidence/canary-6.18.33.2-microsoft-standard-WSL2.json`](../native/splat-canary/evidence/canary-6.18.33.2-microsoft-standard-WSL2.json) | `run-canary.sh` | The canary's BPF source hash, and the README's substrate wording |
| [`native/ambertheory-agent/evidence/daemon-probe.json`](../native/ambertheory-agent/evidence/daemon-probe.json) | `probe-daemon.sh` against a root daemon | The daemon's BPF source hash, and the README's "Enforcing, proven under root" |
| [`native/ambertheory-agent/evidence/fail-closed-probe.json`](../native/ambertheory-agent/evidence/fail-closed-probe.json), [`peer-auth-probe.json`](../native/ambertheory-agent/evidence/peer-auth-probe.json), [`wire-contract-probe.json`](../native/ambertheory-agent/evidence/wire-contract-probe.json) | One-off probes | Nothing — cited by SUPPORTED_POLICY |
| [`src/ambertheory-bench/evidence/bench-windows-10.0.26200.0.json`](../src/ambertheory-bench/evidence/bench-windows-10.0.26200.0.json) | `ambertheory-bench` | Every document's latency claims |

## Re-verifying this page

~~~powershell
$dotnet = "$env:LOCALAPPDATA\Microsoft\dotnet\dotnet.exe"
& $dotnet sln AmberTheory.sln list                               # the projects
git grep -n "TargetFramework\|ProjectReference\|PackageReference" -- "*.csproj"
git grep -n "^namespace" -- "src/*.cs"                                  # namespace against folder
git grep -lw TemplatePolicyCompiler -- src                               # is a type wired?
~~~

A type named only by its own file and by files under `tests/` is not wired. A module added to
the solution without a section here is this page's bug, and not yet a test's.
