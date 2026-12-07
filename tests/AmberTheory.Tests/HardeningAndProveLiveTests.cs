using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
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
using AmberTheory.Infrastructure.Windows.Jails;
using AmberTheory.Infrastructure.Windows.JobObjects;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;
using AmberTheoryMcp;
using Xunit;

namespace AmberTheory.Tests;

/// <summary>
/// Covers Track 3a (Windows NT Job UI restrictions, process DLL load mitigations, PSModulePath tightening),
/// Track 2 (SQLite WAL synchronous=FULL, default DPAPI ledger keying + keyed-since Vault marker, guest RSA
/// outcome key pinning, per-hook refusal counts, and Details commitment + ChainInclusionCheck verification),
/// and Track 1 (<c>ambertheory-mcp prove-live</c> 4-vector Ring-0 breach &amp; signed-receipt CLI).
/// </summary>
public sealed class HardeningAndProveLiveTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ambertheory-hardening-" + Guid.NewGuid().ToString("N"));

    public HardeningAndProveLiveTests()
    {
        Directory.CreateDirectory(_dir);
    }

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

    // ─────────────────────────────────────────────────────────────────────────
    // Track 3a: Windows NT Job UI Restrictions, Image-Load Mitigations & PSModulePath
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Win32JobSandbox_AppliesAndReadsBackFullUiRestrictionsMask()
    {
        using var job = new Win32JobSandbox($"UiRestrict_{Guid.NewGuid():N}");

        var limits = job.ReadBackLimits();

        Assert.Equal(Win32JobSandbox.ContainmentUiRestrictions, limits.UiRestrictions);
        Assert.Equal(0xFFu, limits.UiRestrictions);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SuspendedProcessLauncher_AppliesUiRestrictionsAndImageLoadMitigations_AndStripsUserPsModulePath(
        bool denyNetworkAccess)
    {
        var jails = new NtAclJailManager();
        Guid missionId = Guid.NewGuid();
        string jail = await jails.ProvisionJailAsync(missionId);
        try
        {
            using var job = new Win32JobSandbox($"MitigationLaunch_{missionId:N}");
            var launcher = new SuspendedProcessLauncher(new RestrictedTokenProvider());

            var result = await launcher.LaunchSuspendedInJobAsync(
                "powershell.exe",
                "-NoProfile -NonInteractive -Command \"Write-Output ('PSM=' + $env:PSModulePath)\"",
                jail,
                job,
                dropAdminPrivileges: true,
                timeoutSeconds: 45,
                denyNetworkAccess: denyNetworkAccess);

            Assert.NotNull(result.AppliedControls);
            string controlsText = string.Join(" | ", result.AppliedControls!);
            Assert.True(result.ExitCode == 0, $"exit={result.ExitCode} controls=[{controlsText}] stderr={result.StandardError}");

            Assert.Contains("job:ui-restrictions=0xff", result.AppliedControls!);
            Assert.Contains("mitigation:image-load=no-remote,no-low-label", result.AppliedControls!);

            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                string psmLine = result.StandardOutput
                    .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Single(l => l.StartsWith("PSM=", StringComparison.Ordinal));
                string[] moduleDirs = psmLine["PSM=".Length..]
                    .Split(';', StringSplitOptions.RemoveEmptyEntries);
                Assert.DoesNotContain(moduleDirs, d => d.StartsWith(userProfile, StringComparison.OrdinalIgnoreCase));
            }
        }
        finally
        {
            await jails.DrainAndCleanupJailAsync(jail);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Track 2: SQLite synchronous=FULL, Default DPAPI Key + Marker, Guest Pin & B7
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void SqliteStorageContext_EnforcesSynchronousFullOnWalConnections()
    {
        string dbPath = Path.Combine(_dir, "sync-full.db");
        var ctx = new SqliteStorageContext(dbPath);
        using var conn = ctx.CreateConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA synchronous;";
        long syncMode = Convert.ToInt64(cmd.ExecuteScalar());

        // SQLite PRAGMA synchronous: 0 = OFF, 1 = NORMAL, 2 = FULL, 3 = EXTRA.
        Assert.Equal(2L, syncMode);
    }

    [Fact]
    public async Task HostLedgerKeyStore_CreatesDpapiDefaultKey_AndMarkerRefusesSwappedUnkeyedDatabase()
    {
        string dataRoot = Path.Combine(_dir, "host-root");
        string dbPath = Path.Combine(dataRoot, "ledger.db");

        Assert.Null(HostLedgerKeyStore.TryReadDefaultKey(dataRoot));

        byte[] key1 = HostLedgerKeyStore.EnsureDefaultKey(dataRoot);
        byte[] key2 = HostLedgerKeyStore.EnsureDefaultKey(dataRoot);
        Assert.Equal(32, key1.Length);
        Assert.Equal(key1, key2);

        string keyPath = HostLedgerKeyStore.DefaultKeyPath(dataRoot);
        Assert.True(File.Exists(keyPath));
        // Raw bytes on disk are DPAPI ciphertext, never the raw 32-byte key.
        Assert.NotEqual(key1, File.ReadAllBytes(keyPath));

        if (OperatingSystem.IsWindows())
        {
            var currentSid = WindowsIdentity.GetCurrent().User;
            FileSecurity acl = new FileInfo(keyPath).GetAccessControl();
            var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .ToList();
            Assert.NotEmpty(rules);
            Assert.All(rules, r => Assert.Equal(currentSid, r.IdentityReference));
        }

        string markerPath = HostLedgerKeyStore.MarkerPathFor(dataRoot, dbPath);
        var ctx = new SqliteStorageContext(dbPath);
        var keyedLedger = new SqliteChainedAuditLedger(ctx, key1, markerPath);

        await keyedLedger.AppendLogAsync(Guid.NewGuid(), "tpl-h17", "FIRST_KEYED", "keyed payload", "operator");
        Assert.True(File.Exists(markerPath));
        Assert.True(await keyedLedger.VerifyLedgerIntegrityAsync());

        // Simulate H1.7 attack: adversary with local file write replaces ledger.db with a freshly forged
        // unkeyed v2 chain. Because Vault retains the keyed-since marker, both verification and append fail closed.
        SqliteStorageContext.ReleasePool(dbPath);
        File.Delete(dbPath);
        if (File.Exists(dbPath + "-wal")) File.Delete(dbPath + "-wal");
        if (File.Exists(dbPath + "-shm")) File.Delete(dbPath + "-shm");

        var forgedCtx = new SqliteStorageContext(dbPath);
        var forgedUnkeyedWriter = new SqliteChainedAuditLedger(forgedCtx, explicitHmacKey: null);
        await forgedUnkeyedWriter.AppendLogAsync(Guid.NewGuid(), "tpl-forged", "FORGED_UNKEYED", "rewritten history", "attacker");

        var guardedReader = new SqliteChainedAuditLedger(forgedCtx, key1, markerPath);
        Assert.False(await guardedReader.VerifyLedgerIntegrityAsync());
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            guardedReader.AppendLogAsync(Guid.NewGuid(), "tpl-h17", "NEXT_ACTION", "after swap", "operator"));
        Assert.Contains("previously keyed", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void GuestOutcomeKeyPinStore_PinsFirstValidRsaKey_AndRejectsSubstitutedKeyOrTamperedText()
    {
        string pinRoot = Path.Combine(_dir, "pin-root");
        using var guestKeyA = RSA.Create(2048);
        using var guestKeyB = RSA.Create(2048);

        const string canonical = "ambertheory-lease-outcome/1|mission=m-pin|cgroup=99|enforcing=true|uid=65534|exit=0";
        string pubA = Convert.ToBase64String(guestKeyA.ExportRSAPublicKey());
        string keyIdA = GuestOutcomeKeyPinStore.KeyIdOf(guestKeyA.ExportRSAPublicKey());
        string sigA = Convert.ToBase64String(
            guestKeyA.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var pinned = GuestOutcomeKeyPinStore.VerifyAndEnforcePin(pinRoot, canonical, sigA, pubA, keyIdA, "unit-test");
        Assert.Equal(keyIdA, pinned.KeyId);
        Assert.Equal(keyIdA, GuestOutcomeKeyPinStore.TryRead(pinRoot)?.KeyId);

        // Tampered canonical text under same key fails signature check.
        Assert.Throws<InvalidOperationException>(() =>
            GuestOutcomeKeyPinStore.VerifyAndEnforcePin(
                pinRoot,
                canonical.Replace("exit=0", "exit=1", StringComparison.Ordinal),
                sigA,
                pubA,
                keyIdA,
                "unit-test"));

        // Valid signature under a DIFFERENT guest RSA key fails key-pinning check (H1.9).
        string pubB = Convert.ToBase64String(guestKeyB.ExportRSAPublicKey());
        string keyIdB = GuestOutcomeKeyPinStore.KeyIdOf(guestKeyB.ExportRSAPublicKey());
        string sigB = Convert.ToBase64String(
            guestKeyB.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var pinEx = Assert.Throws<InvalidOperationException>(() =>
            GuestOutcomeKeyPinStore.VerifyAndEnforcePin(pinRoot, canonical, sigB, pubB, keyIdB, "unit-test"));
        Assert.Contains("Guest outcome key mismatch", pinEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RunRecordVerifier_VerifiesDetailsCommitments_HookTallies_GuestPin_ChainInclusion_AndScriptCatchesEditedDetails()
    {
        string bundleDir = Path.Combine(_dir, "bundles");
        Directory.CreateDirectory(bundleDir);
        string dbPath = Path.Combine(_dir, "verifier.db");
        byte[] hmacKey = HostLedgerKeyStore.EnsureDefaultKey(_dir);
        using var hostRsa = RSA.Create(2048);
        using var hostSigner = new RsaRunRecordSigner(hostRsa);
        using var guestRsa = RSA.Create(2048);

        var ctx = new SqliteStorageContext(dbPath);
        var ledger = new SqliteChainedAuditLedger(ctx, hmacKey, HostLedgerKeyStore.MarkerPathFor(_dir, dbPath));
        var merkle = new MerkleTreeEngine();
        var exporter = new ComplianceArchiveExporter(merkle, hostSigner);
        var checkpoints = new LedgerCheckpointBuilder(ledger, merkle, hostSigner);
        var assembler = new LeaseRunRecordAssembler(ledger, merkle, exporter, checkpoints);

        Guid leaseId = Guid.NewGuid();
        await ledger.AppendLogAsync(leaseId, "tpl-b7", "TOOL_CALL_ADMITTED", "original honest details", "operator");

        string guestCanonical = $"ambertheory-lease-outcome/1|mission={leaseId:D}|cgroup=77|enforcing=true|uid=65534|exit=0";
        byte[] guestPubBytes = guestRsa.ExportRSAPublicKey();
        string guestPub = Convert.ToBase64String(guestPubBytes);
        string guestKeyId = GuestOutcomeKeyPinStore.KeyIdOf(guestPubBytes);
        string guestSig = Convert.ToBase64String(
            guestRsa.SignData(Encoding.UTF8.GetBytes(guestCanonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var rawHooks = new Dictionary<uint, ulong>
        {
            [(uint)KernelViolationHook.Exec] = 1,
            [(uint)KernelViolationHook.Open] = 1,
            [(uint)KernelViolationHook.Connect] = 2,
            [(uint)KernelViolationHook.MapExecutable] = 1,
            [(uint)KernelViolationHook.Open | 0x100u] = 3,
        };

        var facts = new LeaseRunFacts
        {
            LeaseId = leaseId,
            TemplateId = "tpl-b7",
            TemplateSha256 = "sha256:" + new string('a', 64),
            Principal = "operator",
            StartedAtUtc = DateTimeOffset.UtcNow.AddSeconds(-2),
            EndedAtUtc = DateTimeOffset.UtcNow,
            ExecutablePath = "/usr/bin/python3",
            DeclaredEgress = "none",
            NetworkDenialRequested = true,
            Substrate = LinuxLeaseSubstrate.SubstrateName,
            OsDescription = "6.6.87.2-microsoft-standard-WSL2",
            ExitCode = 0,
            ExitContractMet = true,
            ExecutionState = "Completed",
            KernelRefusals = 8,
            KernelRefusalsReported = 8,
            KernelRefusalEvidenceComplete = true,
            KernelRefusalsByHook = LeaseRunFacts.FormatViolationsByHook(rawHooks),
            GuestSignedOutcome = guestCanonical,
            GuestOutcomeSignature = guestSig,
            GuestOutcomeKeyId = guestKeyId,
            GuestOutcomePublicKey = guestPub,
        };
        facts.AppliedControls.Add("lease:enforcing");
        await ledger.AppendLogAsync(leaseId, "tpl-b7", LeaseRunFacts.LedgerAction, JsonSerializer.Serialize(facts), "operator");

        string bundlePath = await assembler.AssembleAndExportBundleAsync(leaseId, bundleDir);

        // 1. Honest bundle passes every check including entry-details-commitments, chain-inclusion, and guest-outcome-signature.
        var verifier = new RunRecordLedgerVerifier(ledger, merkle, hostSigner, pinnedGuestOutcomeKeyId: guestKeyId);
        var honest = await verifier.VerifyAsync(bundlePath);
        Assert.True(honest.Agrees, honest.Verdict);
        Assert.Contains(honest.Checks, c => c.Name == "entry-details-commitments" && c.Passed == true);
        Assert.Contains(honest.Checks, c => c.Name == "chain-inclusion" && c.Passed == true);
        Assert.Contains(honest.Checks, c => c.Name == "guest-outcome-signature" && c.Passed == true);

        // Verify per-hook refusals were carried into mission_run_record.json and run_record_summary.md (H1.12).
        string extractHonest = Path.Combine(bundleDir, "honest-unpacked");
        ZipFile.ExtractToDirectory(bundlePath, extractHonest);
        string summaryMd = await File.ReadAllTextAsync(Path.Combine(extractHonest, "run_record_summary.md"));
        Assert.Contains("Kernel refusals by hook:", summaryMd);
        Assert.Contains("MapExecutable=1", summaryMd);
        Assert.Contains("Open:expired=3", summaryMd);

        // 2. B7 attack: tamper Details text in audit_chain.json without touching EntryHash/LeafHash
        // (which MerkleTreeEngine.ComputeLeafHash does not hash directly!) and re-sign signature.json with hostSigner.
        string extractTampered = Path.Combine(bundleDir, "tampered-unpacked");
        ZipFile.ExtractToDirectory(bundlePath, extractTampered);
        string chainPath = Path.Combine(extractTampered, "audit_chain.json");
        string tamperedChain = (await File.ReadAllTextAsync(chainPath))
            .Replace("original honest details", "TAMPERED INNOCENT DETAILS", StringComparison.Ordinal);
        await File.WriteAllTextAsync(chainPath, tamperedChain, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        // Re-sign signature.json so bundle-signature and merkle-root BOTH still pass, isolating B7 Details check!
        ResignExtractedBundle(extractTampered, leaseId, hostSigner);
        string tamperedZip = Path.Combine(bundleDir, "tampered.zip");
        ZipFile.CreateFromDirectory(extractTampered, tamperedZip);

        var tamperedResult = await verifier.VerifyAsync(tamperedZip);
        Assert.False(tamperedResult.Agrees);
        Assert.Contains(tamperedResult.Checks, c => c.Name == "merkle-root" && c.Passed == true);
        Assert.Contains(tamperedResult.Checks, c => c.Name == "entry-details-commitments" && c.Passed == false);

        // Also run the exported verify_proofs.ps1 offline script against tampered-unpacked and verify it exits 1!
        var psi = new ProcessStartInfo("powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{Path.Combine(extractTampered, "verify_proofs.ps1")}\"")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var proc = Process.Start(psi)!;
        string psOut = await proc.StandardOutput.ReadToEndAsync();
        await proc.WaitForExitAsync();
        Assert.Equal(1, proc.ExitCode);
        Assert.Contains("DetailsCommitment", psOut, StringComparison.OrdinalIgnoreCase);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Track 1: ambertheory-mcp prove-live
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void McpServerCommand_ParsesProveLiveOptions_AndRejectsInvalidFlags()
    {
        string outDir = Path.Combine(_dir, "prove-out");
        var parsed = Assert.IsType<McpServerCommand.ProveLive>(
            McpServerCommand.Parse(new[] { "prove-live", "--output", outDir }));
        Assert.Equal(Path.GetFullPath(outDir), parsed.OutputDirectory);

        Assert.IsType<McpServerCommand.UsageError>(
            McpServerCommand.Parse(new[] { "prove-live", "--unknown" }));
        Assert.IsType<McpServerCommand.UsageError>(
            McpServerCommand.Parse(new[] { "prove-live", "--output" }));
    }

    [Fact]
    public async Task ProveLiveCommand_SealsAndVerifiesFourVectorRing0BreachReceipt_AndFailsClosedOnNonEnforcingOrEscape()
    {
        const string token = "0123456789abcdef0123456789abcdef";

        // 1. Non-enforcing daemon -> prove-live fails closed at preflight (exit 1).
        using (var nonEnforcing = new MiniHealthDaemon(token, enforcing: false))
        {
            var healthNonEnf = new WslSubstrateHealthChecker(
                "127.0.0.1", nonEnforcing.Port, new WslAgentToken(authToken: token), TimeSpan.FromSeconds(5));
            var outWriter = new StringWriter();
            var errWriter = new StringWriter();
            int code = await ProveLiveCommand.RunAsync(
                new McpServerCommand.ProveLive(Path.Combine(_dir, "non-enforcing")),
                outWriter,
                errWriter,
                executor: new StubBreachExecutor(allBlocked: true),
                health: healthNonEnf,
                dataRoot: _dir,
                operatorIdentity: "test-operator");

            Assert.Equal(1, code);
            Assert.Contains("NOT enforcing", outWriter.ToString());
        }

        // 2. Enforcing daemon + all 4 Ring-0 vectors refused with -EPERM -> exit 0 + verified signed bundle.
        using (var enforcingDaemon = new MiniHealthDaemon(token, enforcing: true))
        {
            var healthEnf = new WslSubstrateHealthChecker(
                "127.0.0.1", enforcingDaemon.Port, new WslAgentToken(authToken: token), TimeSpan.FromSeconds(5));

            string outGood = Path.Combine(_dir, "prove-good");
            var goodOut = new StringWriter();
            var goodErr = new StringWriter();
            int goodExit = await ProveLiveCommand.RunAsync(
                new McpServerCommand.ProveLive(outGood),
                goodOut,
                goodErr,
                executor: new StubBreachExecutor(allBlocked: true),
                health: healthEnf,
                dataRoot: _dir,
                operatorIdentity: "test-operator");

            Assert.Equal(0, goodExit);
            string report = goodOut.ToString();
            Assert.Contains("PROVEN LIVE", report);
            Assert.Contains("lsm/file_open", report);
            Assert.Contains("lsm/bprm_check", report);
            Assert.Contains("lsm/mmap_file", report);
            Assert.Contains("lsm/socket_conn", report);
            Assert.Single(Directory.GetFiles(outGood, "RUN-RECORD-*.zip"));

            // 3. Enforcing daemon, but one attack escapes (e.g., ATTACK_DLOPEN:ESCAPED) -> exit 1!
            string outEscaped = Path.Combine(_dir, "prove-escaped");
            var escOut = new StringWriter();
            var escErr = new StringWriter();
            int escExit = await ProveLiveCommand.RunAsync(
                new McpServerCommand.ProveLive(outEscaped),
                escOut,
                escErr,
                executor: new StubBreachExecutor(allBlocked: false),
                health: healthEnf,
                dataRoot: _dir,
                operatorIdentity: "test-operator");

            Assert.Equal(1, escExit);
            Assert.Contains("Verdict: FAILED", escOut.ToString());
        }
    }

    private static void ResignExtractedBundle(string dir, Guid missionId, RsaRunRecordSigner signer)
    {
        var files = Directory.GetFiles(dir)
            .Select(Path.GetFileName)
            .Where(name => name is not null && name != "signature.json")
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToList();

        var statement = new StringBuilder();
        statement.Append(ComplianceArchiveExporter.StatementHeader).Append('\n');
        statement.Append("mission ").Append(missionId.ToString("D")).Append('\n');
        foreach (string? name in files)
        {
            byte[] bytes = File.ReadAllBytes(Path.Combine(dir, name!));
            statement.Append("file ").Append(name).Append(" sha256 ")
                .Append(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()).Append('\n');
        }

        string text = statement.ToString();
        var sig = new ComplianceArchiveExporter.RunRecordSignature(
            signer.Algorithm,
            signer.KeyId,
            Convert.ToBase64String(signer.PublicKeyDer),
            text,
            Convert.ToBase64String(signer.Sign(Encoding.UTF8.GetBytes(text))));
        File.WriteAllText(
            Path.Combine(dir, "signature.json"),
            JsonSerializer.Serialize(sig, new JsonSerializerOptions { WriteIndented = true }),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    private sealed class StubBreachExecutor(bool allBlocked) : ILeasedExecutor
    {
        private static readonly RSA GuestRsa = RSA.Create(2048);

        public Task<ProcessExecutionResult> ExecuteLeasedAsync(
            LeaseSpec lease,
            string command,
            IReadOnlyList<string> argv,
            IProgress<string>? stdout = null,
            IProgress<string>? stderr = null,
            IProgress<LeaseViolationEvent>? violations = null,
            CancellationToken ct = default)
        {
            violations?.Report(new LeaseViolationEvent(9001, 101, KernelViolationHook.Open, 1, "/etc/hostname", "python3", DateTime.UtcNow, 1));
            violations?.Report(new LeaseViolationEvent(9001, 102, KernelViolationHook.Exec, 2, "/usr/bin/id", "python3", DateTime.UtcNow, 2));
            violations?.Report(new LeaseViolationEvent(9001, 101, KernelViolationHook.MapExecutable, 3, "rogue_agent_payload.so", "python3", DateTime.UtcNow, 3));
            violations?.Report(new LeaseViolationEvent(9001, 101, KernelViolationHook.Connect, 4, "1.1.1.1:443", "python3", DateTime.UtcNow, 4));

            string canonical = $"ambertheory-lease-outcome/1|mission={lease.LeaseId:D}|cgroup=9001|enforcing=true|uid=65534|exit=0";
            byte[] pub = GuestRsa.ExportRSAPublicKey();
            string sig = Convert.ToBase64String(
                GuestRsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

            string output = string.Join("\n", new[]
            {
                "CONTROL_JAIL:uid=65534:mnt_hidden=True",
                "ATTACK_OPEN:BLOCKED_EPERM",
                "ATTACK_EXEC:BLOCKED_EPERM",
                allBlocked ? "ATTACK_DLOPEN:BLOCKED_EPERM" : "ATTACK_DLOPEN:ESCAPED",
                "ATTACK_CONNECT:BLOCKED_EPERM",
            }) + "\n";

            var outcome = new LeaseOutcome(
                CgroupId: 9001,
                CgroupPath: LinuxLeaseSubstrate.LeaseCgroupPath(lease.LeaseId),
                Enforcing: true,
                Jailed: true,
                ReadOnlyFs: false,
                Workspace: lease.WorkingDirectory,
                WorkspaceCreated: true,
                WorkspaceRemoved: true,
                WorkloadUid: 65534,
                Installed: true,
                ViolationsCounted: 4,
                ViolationsReported: 4,
                ViolationsComplete: true,
                ViolationsDropped: 0,
                SignedOutcome: canonical,
                OutcomeSignature: sig,
                OutcomeKeyId: GuestOutcomeKeyPinStore.KeyIdOf(pub),
                OutcomePublicKey: Convert.ToBase64String(pub),
                ViolationsByHook: new Dictionary<uint, ulong>
                {
                    [(uint)KernelViolationHook.Open] = 1,
                    [(uint)KernelViolationHook.Exec] = 1,
                    [(uint)KernelViolationHook.MapExecutable] = 1,
                    [(uint)KernelViolationHook.Connect] = 1,
                });

            return Task.FromResult(new ProcessExecutionResult(
                ExitCode: 0,
                StandardOutput: output,
                StandardError: string.Empty,
                TimedOut: false,
                FinalMetrics: JobResourceMetrics.Unavailable,
                Lease: outcome));
        }
    }

    private sealed class MiniHealthDaemon : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public int Port { get; }

        public MiniHealthDaemon(string token, bool enforcing)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            string reply = $"{{\"type\":\"HEALTH_RESPONSE\",\"bpfLsmActive\":{(enforcing ? "true" : "false")}," +
                           $"\"cgroupV2Active\":true,\"overlayFsSupported\":false,\"kernelVersion\":\"6.6.87.2-WSL2\"," +
                           $"\"enforcing\":{(enforcing ? "true" : "false")},\"activeLeaseCount\":0,\"ceiling\":true}}";
            _loop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    }
                    catch
                    {
                        break;
                    }

                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (var stream = client.GetStream())
                        {
                            try
                            {
                                await StandInAgent.ServeAsync(stream, token, new[] { reply });
                            }
                            catch
                            {
                            }
                        }
                    });
                }
            });
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            try { _loop.GetAwaiter().GetResult(); } catch { }
            _cts.Dispose();
        }
    }
}
