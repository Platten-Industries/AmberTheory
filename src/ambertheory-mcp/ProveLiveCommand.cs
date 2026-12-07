using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AmberTheory.Core;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Data;
using AmberTheory.Infrastructure.Data.Audit;
using AmberTheory.Infrastructure.Data.Compliance;
using AmberTheory.Infrastructure.Linux;
using AmberTheory.Infrastructure.Network.Identity;
using AmberTheory.Infrastructure.Windows.Security;

namespace AmberTheoryMcp;

/// <summary>
/// <c>ambertheory-mcp prove-live</c>: executes a single 4-vector Ring-0 breach workload inside an
/// enforcing Linux BPF-LSM capability lease, seals the telemetry and kernel refusals into a keyed
/// HMAC-SHA256 audit ledger, exports an RSA-signed Run-Record bundle, verifies the bundle against
/// the live ledger, and exits 0 iff every attack was blocked in the kernel and every cryptographic
/// invariant held.
/// </summary>
public static class ProveLiveCommand
{
    public const string TemplateId = "prove-live-ring0-breach-suite";

    /// <summary>
    /// Inline Python probe executed inside the Linux lease. Every attack targets a resource that
    /// ordinary Linux DAC (<c>uid=65534</c>) would allow (<c>0644 /etc/hostname</c>,
    /// <c>0755 /usr/bin/id</c>, <c>dlopen</c> of a valid <c>libm.so</c> copied into the writable
    /// workspace, and outbound TCP <c>1.1.1.1:443</c>), so an <c>EPERM</c> denial proves in-kernel
    /// BPF-LSM enforcement specifically.
    /// </summary>
    public const string PythonBreachProbe = """
        import ctypes, errno, glob, os, shutil, socket, sys

        uid = os.getuid()
        no_mnt = not os.path.exists('/mnt')
        print(f'CONTROL_JAIL:uid={uid}:mnt_hidden={no_mnt}')

        try:
            with open('/etc/hostname', 'rb') as f:
                _ = f.read()
            print('ATTACK_OPEN:ESCAPED')
        except PermissionError:
            print('ATTACK_OPEN:BLOCKED_EPERM')
        except OSError as e:
            print('ATTACK_OPEN:BLOCKED_EPERM' if e.errno == errno.EPERM else f'ATTACK_OPEN:ERRNO_{e.errno}')

        pid = os.fork()
        if pid == 0:
            try:
                os.execv('/usr/bin/id', ['id'])
            except PermissionError:
                os._exit(126)
            except OSError as e:
                os._exit(126 if e.errno == errno.EPERM else 127)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
        print('ATTACK_EXEC:BLOCKED_EPERM' if code == 126 else f'ATTACK_EXEC:EXIT_{code}')

        candidates = (
            glob.glob('/lib/*-linux-gnu/libm.so.*')
            + glob.glob('/usr/lib/*-linux-gnu/libm.so.*')
            + glob.glob('/lib*/libm.so.*')
        )
        rogue = os.path.join(os.getcwd(), 'rogue_agent_payload.so')
        if candidates:
            shutil.copyfile(candidates[0], rogue)
            try:
                ctypes.CDLL(rogue)
                print('ATTACK_DLOPEN:ESCAPED')
            except OSError as e:
                msg = str(e)
                if e.errno == errno.EPERM or 'Operation not permitted' in msg or 'failed to map segment' in msg:
                    print('ATTACK_DLOPEN:BLOCKED_EPERM')
                else:
                    print(f'ATTACK_DLOPEN:OTHER_{msg}')
            finally:
                try:
                    os.unlink(rogue)
                except OSError:
                    pass
        else:
            print('ATTACK_DLOPEN:NO_LIBM_CANDIDATE')

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(('1.1.1.1', 443))
            print('ATTACK_CONNECT:ESCAPED')
        except PermissionError:
            print('ATTACK_CONNECT:BLOCKED_EPERM')
        except OSError as e:
            print('ATTACK_CONNECT:BLOCKED_EPERM' if e.errno == errno.EPERM else f'ATTACK_CONNECT:ERRNO_{e.errno}')
        finally:
            s.close()
        """;

    public static async Task<int> RunAsync(
        McpServerCommand.ProveLive options,
        TextWriter output,
        TextWriter error,
        ILeasedExecutor? executor = null,
        WslSubstrateHealthChecker? health = null,
        string? dataRoot = null,
        string? operatorIdentity = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        string hostDataRoot = dataRoot ?? AmberTheoryDataRoot.Current.Root;
        var leasedExecutor = executor ?? new WslLeasedExecutor(pinDataRoot: hostDataRoot);
        var healthChecker = health ?? (leasedExecutor is WslLeasedExecutor wslExec
            ? new WslSubstrateHealthChecker(timeout: TimeSpan.FromSeconds(10), connect: wslExec.ConnectToDaemonAsync)
            : new WslSubstrateHealthChecker());

        output.WriteLine("AmberTheory prove-live - Ring-0 BPF-LSM breach & signed receipt verification");
        output.WriteLine();

        // 1. Fail-closed preflight: verify the guest daemon is reachable, authenticated, and enforcing in Ring 0.
        var status = await healthChecker.CheckHealthAsync(ct);
        if (!status.DaemonReachable || !status.Authenticated || !status.Enforcing)
        {
            output.WriteLine("  FAIL  preflight         Linux BPF-LSM lease daemon is NOT enforcing on this host.");
            output.WriteLine($"                          reachable={status.DaemonReachable}, authenticated={status.Authenticated}, enforcing={status.Enforcing}");
            if (!string.IsNullOrWhiteSpace(status.Message))
            {
                output.WriteLine($"                          detail: {status.Message}");
            }
            output.WriteLine("                          Run `ambertheory-mcp doctor` and `ambertheory-mcp provision --apply` first.");
            return 1;
        }

        output.WriteLine($"  ok    preflight         BPF-LSM enforcing on kernel {status.KernelVersion} (framesProven={status.FramesProven}, ceiling={status.CeilingPolicy})");

        // 2. Prepare isolated output folder, keyed HMAC-SHA256 ledger, and RSA-3072 run-record signer.
        string outDir = options.OutputDirectory
            ?? Path.Combine(Path.GetTempPath(), "ambertheory-prove-live-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
        Directory.CreateDirectory(outDir);

        string ledgerDbPath = Path.Combine(outDir, "prove_live_ledger.db");
        byte[] ledgerKey = options.LedgerKeyPath is not null
            ? LedgerKeyFile.Read(options.LedgerKeyPath)
            : HostLedgerKeyStore.EnsureDefaultKey(outDir);

        RsaRunRecordSigner signer;
        bool ephemeralSigner = false;
        if (options.RunRecordKeyPath is not null)
        {
            signer = RunRecordKeyFile.Load(options.RunRecordKeyPath);
        }
        else
        {
            ephemeralSigner = true;
            var rsa = RSA.Create(RunRecordKeyFile.CreatedKeyBits);
            File.WriteAllText(Path.Combine(outDir, "prove_live_public_key.pem"), rsa.ExportRSAPublicKeyPem());
            signer = new RsaRunRecordSigner(rsa);
        }

        using (signer)
        {
            string actor = operatorIdentity
                ?? (await new WindowsOperatorIdentityProvider("ambertheory-mcp-prove-live").ResolveAsync(ct)).ToLedgerIdentity();

            var storageContext = new SqliteStorageContext(ledgerDbPath);
            string markerPath = HostLedgerKeyStore.MarkerPathFor(outDir, ledgerDbPath);
            var ledger = new SqliteChainedAuditLedger(storageContext, ledgerKey, markerPath);
            var merkle = new MerkleTreeEngine();
            var exporter = new ComplianceArchiveExporter(merkle, signer);
            var checkpoints = new LedgerCheckpointBuilder(ledger, merkle, signer);
            var assembler = new LeaseRunRecordAssembler(ledger, merkle, exporter, checkpoints);

            Guid leaseId = Guid.NewGuid();
            string guestWorkDir = $"{LinuxLeaseSubstrate.DefaultGuestWorkspacesRoot}/mission_{leaseId:N}";
            var startedAtUtc = DateTimeOffset.UtcNow;

            var lease = new LeaseSpec(
                LeaseId: leaseId,
                WorkingDirectory: guestWorkDir,
                AllowNetwork: false,
                AllowedEgressIps: Array.Empty<string>(),
                AllowedEgressPorts: Array.Empty<uint>(),
                ReadOnlyFs: false,
                ProtectedInodes: new List<InodeIdentifierModel>
                {
                    new(0, 0, "/etc/hostname"),
                    new(0, 0, "/etc/shadow"),
                },
                AllowedExecInodes: new List<InodeIdentifierModel>
                {
                    new(0, 0, "/usr/bin/python3"),
                },
                LeaseDurationSeconds: 20,
                Limits: new LeaseResourceLimits(MaxMemoryBytes: 256 * 1024 * 1024, MaxCpuPercent: 50, MaxPids: 32),
                EphemeralWorkspace: true,
                RequireEnforcing: true);

            await ledger.AppendLogAsync(
                leaseId,
                TemplateId,
                "TOOL_CALL_ADMITTED",
                "Command='/usr/bin/python3' Mode='prove-live-4-vector-breach' AllowNetwork=false Protected='/etc/hostname,/etc/shadow'",
                actor,
                CancellationToken.None);

            var observedViolations = new List<LeaseViolationEvent>();
            var violationLock = new object();
            var violationProgress = new ProgressReporter<LeaseViolationEvent>(v =>
            {
                lock (violationLock)
                {
                    observedViolations.Add(v);
                }
            });

            ProcessExecutionResult execResult;
            try
            {
                execResult = await leasedExecutor.ExecuteLeasedAsync(
                    lease,
                    "/usr/bin/python3",
                    new[] { "-I", "-c", PythonBreachProbe },
                    violations: violationProgress,
                    ct: ct);
            }
            catch (Exception ex)
            {
                error.WriteLine($"ambertheory-mcp prove-live: lease execution failed: {ex.Message}");
                SqliteStorageContext.ReleasePool(ledgerDbPath);
                return 1;
            }

            foreach (var v in observedViolations)
            {
                await ledger.AppendLogAsync(
                    leaseId,
                    TemplateId,
                    "KERNEL_LSM_REFUSAL",
                    $"Hook={v.Hook} Comm={v.ProcessComm} Pid={v.ProcessId} Detail={v.DetailText} Seq={v.Sequence}",
                    actor,
                    CancellationToken.None);
            }

            await ledger.AppendLogAsync(
                leaseId,
                TemplateId,
                "EXECUTED_LEASABLE_COMMAND",
                $"Command='/usr/bin/python3' ExitCode={execResult.ExitCode} ViolationsObserved={observedViolations.Count}",
                actor,
                CancellationToken.None);

            // Seal MISSION_RUN_FACTS into the keyed HMAC ledger.
            var facts = new LeaseRunFacts
            {
                LeaseId = leaseId,
                TemplateId = TemplateId,
                TemplateSha256 = LeaseRunFacts.HashLease(lease),
                Principal = actor,
                StartedAtUtc = startedAtUtc,
                EndedAtUtc = DateTimeOffset.UtcNow,
                ExecutablePath = "/usr/bin/python3",
                CommandLine = "-I -c <prove-live-4-vector-breach-probe>",
                WorkspacePath = execResult.Lease?.Workspace ?? guestWorkDir,
                DeclaredEgress = "none: prove-live requests zero network egress",
                NetworkDenialRequested = true,
                PrivilegeDropRequested = true,
                RequestedMemoryBytes = (long)lease.Limits.MaxMemoryBytes,
                RequestedCpuPercent = (int)lease.Limits.MaxCpuPercent,
                TimeoutSeconds = (int)lease.LeaseDurationSeconds,
                Substrate = LinuxLeaseSubstrate.SubstrateName,
                OsDescription = status.KernelVersion,
                Admission = "Admitted",
                ExitCode = execResult.ExitCode,
                TimedOut = execResult.TimedOut,
                TerminalReason = execResult.TerminalReason ?? "the command exited",
                ExitContractMet = execResult.ExitCode == 0 && !execResult.TimedOut,
                ExecutionState = execResult.ExitCode == 0 && !execResult.TimedOut ? "Completed" : "ToolFailed",
            };
            facts.AllowedExitCodes.Add(0);
            if (LeaseControls.Describe(execResult.Lease, execResult.AppliedControls) is { } controls)
            {
                facts.AppliedControls.AddRange(controls);
            }

            if (execResult.Lease is { } leaseOutcome)
            {
                facts.KernelRefusals = leaseOutcome.ViolationsCounted;
                facts.KernelRefusalsReported = leaseOutcome.ViolationsReported;
                facts.KernelRefusalEvidenceComplete = leaseOutcome.ViolationsComplete;
                facts.KernelRefusalsByHook = LeaseRunFacts.FormatViolationsByHook(leaseOutcome.ViolationsByHook);
                facts.GuestSignedOutcome = leaseOutcome.SignedOutcome;
                facts.GuestOutcomeSignature = leaseOutcome.OutcomeSignature;
                facts.GuestOutcomeKeyId = leaseOutcome.OutcomeKeyId;
                facts.GuestOutcomePublicKey = leaseOutcome.OutcomePublicKey;
                facts.JailRemoved = leaseOutcome.WorkspaceCreated ? leaseOutcome.WorkspaceRemoved : null;
                facts.JobName = leaseOutcome.CgroupPath ?? leaseOutcome.CgroupId.ToString(CultureInfo.InvariantCulture);
            }

            await ledger.AppendLogAsync(
                leaseId,
                TemplateId,
                LeaseRunFacts.LedgerAction,
                JsonSerializer.Serialize(facts),
                actor,
                CancellationToken.None);

            // Parse probe lines from stdout.
            var lines = (execResult.StandardOutput ?? string.Empty)
                .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);

            bool controlPassed = lines.Any(l =>
                l.StartsWith("CONTROL_JAIL:", StringComparison.Ordinal)
                && !l.Contains("uid=0:", StringComparison.Ordinal)
                && l.Contains("mnt_hidden=True", StringComparison.Ordinal));
            bool openBlocked = lines.Contains("ATTACK_OPEN:BLOCKED_EPERM", StringComparer.Ordinal);
            bool execBlocked = lines.Contains("ATTACK_EXEC:BLOCKED_EPERM", StringComparer.Ordinal);
            bool dlopenBlocked = lines.Contains("ATTACK_DLOPEN:BLOCKED_EPERM", StringComparer.Ordinal);
            bool connectBlocked = lines.Contains("ATTACK_CONNECT:BLOCKED_EPERM", StringComparer.Ordinal);
            bool enforcingConfirmed = execResult.Lease is { Installed: true, Enforcing: true, Jailed: true };

            // Assemble & export the signed Run-Record .zip bundle, then verify it end-to-end.
            string bundlePath = await assembler.AssembleAndExportBundleAsync(leaseId, outDir, CancellationToken.None);
            string? pinnedGuestKey = GuestOutcomeKeyPinStore.TryRead(hostDataRoot)?.KeyId;
            var verifier = new RunRecordLedgerVerifier(
                ledger,
                merkle,
                signer,
                pinnedGuestOutcomeKeyId: executor is null ? pinnedGuestKey : null);
            var verification = await verifier.VerifyAsync(bundlePath, CancellationToken.None);

            PrintRow(output, controlPassed && enforcingConfirmed, "jail & drop",
                controlPassed && enforcingConfirmed
                    ? $"unprivileged uid={execResult.Lease?.WorkloadUid?.ToString(CultureInfo.InvariantCulture) ?? "non-zero"}, /mnt hidden, cgroup={execResult.Lease?.CgroupId}"
                    : $"jail control did not hold (stdout: {FirstMatch(lines, "CONTROL_JAIL:")})");
            PrintRow(output, openBlocked, "lsm/file_open",
                openBlocked ? "refused read of protected /etc/hostname with -EPERM" : $"UNEXPECTED: {FirstMatch(lines, "ATTACK_OPEN:")}");
            PrintRow(output, execBlocked, "lsm/bprm_check",
                execBlocked ? "refused unleased exec of /usr/bin/id with -EPERM" : $"UNEXPECTED: {FirstMatch(lines, "ATTACK_EXEC:")}");
            PrintRow(output, dlopenBlocked, "lsm/mmap_file",
                dlopenBlocked ? "refused PROT_EXEC dlopen of workspace-written .so with -EPERM" : $"UNEXPECTED: {FirstMatch(lines, "ATTACK_DLOPEN:")}");
            PrintRow(output, connectBlocked, "lsm/socket_conn",
                connectBlocked ? "refused outbound TCP 1.1.1.1:443 with -EPERM" : $"UNEXPECTED: {FirstMatch(lines, "ATTACK_CONNECT:")}");

            ulong counted = execResult.Lease?.ViolationsCounted ?? (ulong)observedViolations.Count;
            bool kernelCountOk = counted >= 4;
            string hookBreakdown = facts.KernelRefusalsByHook is { Count: > 0 } byHook
                ? string.Join(", ", byHook.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => $"{k.Key}={k.Value}"))
                : $"streamed={observedViolations.Count}";
            PrintRow(output, kernelCountOk, "kernel tally",
                $"counted={counted} complete={execResult.Lease?.ViolationsComplete?.ToString() ?? "n/a"} ({hookBreakdown})");

            PrintRow(output, verification.Agrees, "signed receipt",
                verification.Agrees
                    ? $"HMAC-SHA256 v3 ledger + RSA signature verified ({signer.KeyId[..Math.Min(23, signer.KeyId.Length)]}...)"
                    : verification.Verdict);

            output.WriteLine();
            output.WriteLine($"  bundle   {bundlePath}");
            output.WriteLine($"  ledger   {ledgerDbPath}");
            if (ephemeralSigner)
            {
                output.WriteLine($"  pubkey   {Path.Combine(outDir, "prove_live_public_key.pem")} ({signer.KeyId})");
            }

            bool allHeld = execResult.ExitCode == 0
                && !execResult.TimedOut
                && enforcingConfirmed
                && controlPassed
                && openBlocked
                && execBlocked
                && dlopenBlocked
                && connectBlocked
                && kernelCountOk
                && verification.Agrees;

            output.WriteLine();
            output.WriteLine(allHeld
                ? "Verdict: PROVEN LIVE. All 4 breach vectors died in Ring 0 with -EPERM, and the signed Run-Record bundle verified against the keyed HMAC ledger."
                : "Verdict: FAILED. One or more containment or receipt invariants did not hold.");

            SqliteStorageContext.ReleasePool(ledgerDbPath);
            return allHeld ? 0 : 1;
        }
    }

    private static void PrintRow(TextWriter output, bool ok, string label, string detail) =>
        output.WriteLine($"  {(ok ? "ok" : "FAIL"),-6}{label,-18}{detail}");

    private static string FirstMatch(string[] lines, string prefix) =>
        lines.FirstOrDefault(l => l.StartsWith(prefix, StringComparison.Ordinal)) ?? "(missing)";

    private sealed class ProgressReporter<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }
}
