using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using AmberTheory.Core.Interfaces;
using AmberTheory.Infrastructure.Windows.Jails;
using AmberTheory.Infrastructure.Windows.JobObjects;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;
using Xunit;
using Xunit.Abstractions;

namespace AmberTheory.Tests;

/// <summary>
/// Socket denial by SID, as far as it can be held without an administrator: the token carries what
/// it should, the descriptors sort tokens the way the filter needs, the structures handed to the
/// filter engine have the SDK's layout, and a launch that needs the filter refuses when the filter is
/// not there.
///
/// What only an administrator can show - that the filter engine itself refuses a tagged tool - is
/// measured by <c>ambertheory-egress prove</c> and recorded as evidence. One test here measures it too, on
/// a machine where the filter is installed; on any other machine that test asserts the refusal.
/// </summary>
public sealed class WindowsEgressFilterTests
{
    private const string CmdExe = @"C:\Windows\System32\cmd.exe";
    private const string PowerShellExe = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    private readonly ITestOutputHelper _out;

    public WindowsEgressFilterTests(ITestOutputHelper output) => _out = output;

    // ------------------------------------------------------------------------------------------
    // What is handed to the filter engine
    // ------------------------------------------------------------------------------------------

    private static Type InteropStruct(string name) =>
        typeof(Win32JobSandbox).Assembly
            .GetType("AmberTheory.Infrastructure.Windows.Native.Win32Interop", throwOnError: true)!
            .GetNestedType(name, BindingFlags.Public | BindingFlags.NonPublic)
        ?? throw new InvalidOperationException($"{name} is gone from Win32Interop.");

    /// <summary>
    /// The filter engine's structures hold pointers, so they are filled by hand, and a field in the
    /// wrong place does not fail to compile: it describes a different filter. The numbers are the
    /// Windows SDK's own (10.0.26100, x64), printed by a C program through sizeof and offsetof on
    /// 2026-11-28.
    /// </summary>
    [Fact]
    public void FilterStructures_HaveTheLayoutTheWindowsSdkGivesThem()
    {
        Assert.Equal(8, IntPtr.Size);
        var expected = new (string Struct, int Size, (string Field, int Offset)[] Fields)[]
        {
            ("FWPM_DISPLAY_DATA0", 16, new[] { ("description", 8) }),
            ("FWP_BYTE_BLOB", 16, new[] { ("data", 8) }),
            ("FWP_VALUE0", 16, new[] { ("value", 8) }),
            ("FWPM_FILTER_CONDITION0", 40, new[] { ("matchType", 16), ("conditionValue", 24) }),
            ("FWPM_ACTION0", 20, new[] { ("filterType", 4) }),
            ("FWPM_PROVIDER0", 64, new[] { ("displayData", 16), ("flags", 32), ("providerData", 40), ("serviceName", 56) }),
            ("FWPM_SUBLAYER0", 72, new[] { ("displayData", 16), ("flags", 32), ("providerKey", 40), ("providerData", 48), ("weight", 64) }),
            ("FWPM_FILTER0", 200, new[]
            {
                ("displayData", 16), ("flags", 32), ("providerKey", 40), ("providerData", 48), ("layerKey", 64),
                ("subLayerKey", 80), ("weight", 96), ("numFilterConditions", 112), ("filterCondition", 120),
                ("action", 128), ("rawContext", 152), ("reserved", 168), ("filterId", 176), ("effectiveWeight", 184),
            }),
        };

        foreach (var (name, size, fields) in expected)
        {
            Type type = InteropStruct(name);
            Assert.True(size == Marshal.SizeOf(type), $"{name} is {Marshal.SizeOf(type)} bytes; the SDK's is {size}.");
            foreach (var (field, offset) in fields)
            {
                long actual = Marshal.OffsetOf(type, field).ToInt64();
                Assert.True(offset == actual, $"{name}.{field} is at {actual}; the SDK's is at {offset}.");
            }
        }
    }

    [Fact]
    public void TheFilter_IsAPermitAboveABlock_InEachOfSixLayers()
    {
        var rules = WindowsEgressFilter.Rules;
        Assert.Equal(12, rules.Count);
        Assert.Equal(rules.Count, rules.Select(r => r.Key).Distinct().Count());

        var layers = rules.GroupBy(r => r.LayerKey).ToList();
        Assert.Equal(6, layers.Count);
        foreach (var layer in layers)
        {
            var permit = Assert.Single(layer, r => !r.Blocks);
            var block = Assert.Single(layer, r => r.Blocks);
            // Within a sublayer the heavier filter is asked first. The block matches every ordinary
            // user's token, so it is only safe underneath the permit.
            Assert.True(permit.Weight > block.Weight, $"{layer.First().Layer}: the block would be asked before the permit.");

            string egress = WorkloadSids.EgressNone.Value;
            Assert.StartsWith($"O:SYG:SYD:(D;;CC;;;{egress})", permit.Sddl);
            foreach (string account in new[] { "(D;;CC;;;SY)", "(D;;CC;;;LS)", "(D;;CC;;;NS)" })
            {
                Assert.Contains(account, block.Sddl);
            }

            // Both must be descriptors Windows accepts.
            _ = new RawSecurityDescriptor(permit.Sddl);
            _ = new RawSecurityDescriptor(block.Sddl);
        }
    }

    /// <summary>
    /// Installed filters are keyed on these, on machines this code will never see again. Deriving them
    /// differently would leave every installed filter keyed on a SID no token carries, and the tool
    /// would run with its sockets open while the read-back said the filter was present.
    /// </summary>
    [Fact]
    public void TheSidsAFilterIsKeyedOn_AreTheSameOnEveryMachine()
    {
        Assert.Equal("S-1-5-80-2500617932-3558457985-3023698469-4246975995-3543429563", WorkloadSids.EgressNone.Value);
        Assert.Equal("S-1-5-80-2650681900-923955407-411388383-4251329525-237264678", WorkloadSids.Class.Value);

        var mission = Guid.Parse("11111111-2222-3333-4444-555555555555");
        Assert.Equal(WorkloadSids.Mission(mission), WorkloadSids.Mission(mission));
        Assert.NotEqual(WorkloadSids.Mission(mission), WorkloadSids.Mission(Guid.NewGuid()));
    }

    // ------------------------------------------------------------------------------------------
    // How the descriptors sort tokens. The access check is Windows' own, made in user mode; the
    // filter engine's is what the elevated measurement covers.
    // ------------------------------------------------------------------------------------------

    [StructLayout(LayoutKind.Sequential)]
    private struct GenericMapping
    {
        public uint Read, Write, Execute, All;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AccessCheck(
        byte[] securityDescriptor, SafeAccessTokenHandle clientToken, uint desiredAccess, ref GenericMapping mapping,
        IntPtr privilegeSet, ref uint privilegeSetLength, out uint grantedAccess, [MarshalAs(UnmanagedType.Bool)] out bool status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(
        SafeAccessTokenHandle existing, uint access, IntPtr attributes, int impersonationLevel, int tokenType, out SafeAccessTokenHandle duplicate);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateRestrictedToken(
        SafeAccessTokenHandle existing, uint flags, uint disableCount, IntPtr disable, uint privilegeCount, IntPtr privileges,
        uint restrictCount, IntPtr restrict, out SafeAccessTokenHandle restricted);

    private const uint TokenAllAccess = 0xF01FF;

    /// <summary>An impersonation copy: AccessCheck takes no other kind.</summary>
    private static SafeAccessTokenHandle ForAccessCheck(SafeAccessTokenHandle primary)
    {
        using (primary)
        {
            Assert.True(DuplicateTokenEx(primary, TokenAllAccess, IntPtr.Zero, 2, 2, out var copy), $"DuplicateTokenEx failed: {Marshal.GetLastWin32Error()}");
            return copy;
        }
    }

    /// <summary>A token some other program might make for its own sandbox: one restricting SID, not ours.</summary>
    private static SafeAccessTokenHandle RestrictedTo(SecurityIdentifier only)
    {
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        const uint TokenAssignPrimary = 0x0001, TokenDuplicate = 0x0002, TokenQuery = 0x0008;
        Assert.True(OpenProcessToken(self.Handle, TokenAssignPrimary | TokenDuplicate | TokenQuery, out var current),
            $"OpenProcessToken failed: {Marshal.GetLastWin32Error()}");
        using (current)
        {
            byte[] sid = new byte[only.BinaryLength];
            only.GetBinaryForm(sid, 0);
            IntPtr native = Marshal.AllocHGlobal(sid.Length);
            IntPtr entry = Marshal.AllocHGlobal(Marshal.SizeOf<SidAndAttributes>());
            try
            {
                Marshal.Copy(sid, 0, native, sid.Length);
                Marshal.StructureToPtr(new SidAndAttributes { Sid = native }, entry, false);
                Assert.True(CreateRestrictedToken(current, 0, 0, IntPtr.Zero, 0, IntPtr.Zero, 1, entry, out var restricted),
                    $"CreateRestrictedToken failed: {Marshal.GetLastWin32Error()}");
                return ForAccessCheck(restricted);
            }
            finally
            {
                Marshal.FreeHGlobal(entry);
                Marshal.FreeHGlobal(native);
            }
        }
    }

    private static bool Granted(SafeAccessTokenHandle token, string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        byte[] descriptor = new byte[raw.BinaryLength];
        raw.GetBinaryForm(descriptor, 0);
        var mapping = new GenericMapping { Read = 0x1, Write = 0x2, Execute = 0x4, All = 0x7 };
        uint length = 256;
        IntPtr privileges = Marshal.AllocHGlobal((int)length);
        try
        {
            // 0x1 is FWP_ACTRL_MATCH_FILTER, the right the filter engine asks a descriptor for.
            Assert.True(AccessCheck(descriptor, token, 0x1, ref mapping, privileges, ref length, out _, out bool granted),
                $"AccessCheck failed: {Marshal.GetLastWin32Error()}");
            return granted;
        }
        finally
        {
            Marshal.FreeHGlobal(privileges);
        }
    }

    [Fact]
    public void TheDescriptors_BlockATokenCarryingTheEgressSid_AndNoOther()
    {
        string permit = WindowsEgressFilter.PermitSddl(WorkloadSids.EgressNone);
        string block = WindowsEgressFilter.BlockSddl(WorkloadSids.EgressNone);
        var mission = Guid.NewGuid();

        var tokens = new (string What, Func<SafeAccessTokenHandle> Make, bool Permitted, bool BlockMatches)[]
        {
            ("the untagged token every tool has today",
                () => ForAccessCheck(new RestrictedTokenProvider().CreateLowPrivilegeToken()), true, true),
            ("a tagged token with no egress SID",
                () => ForAccessCheck(new RestrictedTokenProvider(new WorkloadIdentity(mission)).CreateLowPrivilegeToken()), true, true),
            ("a tagged token carrying the egress SID",
                () => ForAccessCheck(new RestrictedTokenProvider(new WorkloadIdentity(mission, WorkloadEgress.None)).CreateLowPrivilegeToken()), false, true),
            // Other software's sandboxes. One the permit names is permitted; one it does not name is
            // matched by neither rule, so the filter leaves it exactly as it found it.
            ("another program's token restricted to RESTRICTED",
                () => RestrictedTo(new SecurityIdentifier("S-1-5-12")), true, false),
            ("another program's token restricted to a SID nothing here names",
                () => RestrictedTo(WorkloadSids.FromName("SOMEONE.ELSES.SANDBOX")), false, false),
        };

        foreach (var (what, make, permitted, blockMatches) in tokens)
        {
            using var token = make();
            bool isPermitted = Granted(token, permit);
            bool isMatchedByBlock = Granted(token, block);
            bool blocked = !isPermitted && isMatchedByBlock;
            _out.WriteLine($"{what,-62} permit {isPermitted,-5} block-rule {isMatchedByBlock,-5} => {(blocked ? "BLOCKED" : "left alone")}");

            Assert.True(permitted == isPermitted, $"{what}: the permit rule {(isPermitted ? "matched" : "did not match")}.");
            Assert.True(blockMatches == isMatchedByBlock, $"{what}: the block rule {(isMatchedByBlock ? "matched" : "did not match")}.");
        }

        // Stated once, as the property it is: exactly one of the five is blocked.
        Assert.Single(tokens, t => !t.Permitted && t.BlockMatches);
    }

    /// <summary>
    /// Filters that are installed do not block every token. The block is never matched by SYSTEM or
    /// the two built-in service accounts, so a host running as one of them would start a tool that
    /// keeps its sockets while the read-back says the filters are present. The launcher therefore asks
    /// <see cref="WindowsEgressFilter.WouldBlock(SafeAccessTokenHandle)"/> about the token it is about
    /// to use. No test can run as SYSTEM, so the same exemption is given to this process's own account
    /// and the question is asked of that.
    /// </summary>
    [Fact]
    public void WouldBlock_AnswersForTheToolsOwnToken_AndIsFalseForAnAccountTheBlockExempts()
    {
        var mission = Guid.NewGuid();
        using var tagged = new RestrictedTokenProvider(new WorkloadIdentity(mission, WorkloadEgress.None)).CreateLowPrivilegeToken();
        using var classOnly = new RestrictedTokenProvider(new WorkloadIdentity(mission)).CreateLowPrivilegeToken();
        using var untagged = new RestrictedTokenProvider().CreateLowPrivilegeToken();

        Assert.True(WindowsEgressFilter.WouldBlock(tagged), "A token carrying the egress SID, under an ordinary account, is what the filters exist to block.");
        Assert.False(WindowsEgressFilter.WouldBlock(classOnly), "A tagged token that asks for no socket denial must be left alone.");
        Assert.False(WindowsEgressFilter.WouldBlock(untagged), "The token every tool has today must be left alone.");

        string permit = WindowsEgressFilter.PermitSddl(WorkloadSids.EgressNone);
        string block = WindowsEgressFilter.BlockSddl(WorkloadSids.EgressNone);
        string me = WindowsIdentity.GetCurrent().User!.Value;
        Assert.Contains("(D;;CC;;;SY)", block);
        string exemptingThisAccount = block.Replace("(D;;CC;;;SY)", $"(D;;CC;;;{me})", StringComparison.Ordinal);

        Assert.False(WindowsEgressFilter.WouldBlock(tagged, permit, exemptingThisAccount),
            "An account the block exempts keeps its sockets even with the egress SID on its token, and the launcher has to be told so.");
    }

    // ------------------------------------------------------------------------------------------
    // The launch
    // ------------------------------------------------------------------------------------------

    private static async Task<ProcessExecutionResult> LaunchAsync(
        RestrictedTokenProvider provider, string exe, string arguments, bool dropAdminPrivileges = true, bool denyNetworkAccess = false)
    {
        var jails = new NtAclJailManager();
        var mission = provider.Identity?.LeaseId ?? Guid.NewGuid();
        string jail = await jails.ProvisionJailAsync(mission);
        try
        {
            using var job = new Win32JobSandbox($"EgressFilter_{Guid.NewGuid():N}");
            return await new SuspendedProcessLauncher(provider).LaunchSuspendedInJobAsync(
                exe, arguments, jail, job, dropAdminPrivileges, timeoutSeconds: 60, denyNetworkAccess: denyNetworkAccess);
        }
        finally
        {
            await jails.DrainAndCleanupJailAsync(jail);
        }
    }

    [Fact]
    public async Task ATaggedTool_Runs_AndItsTokenSaysWhatItCarries()
    {
        var tagged = await LaunchAsync(new RestrictedTokenProvider(new WorkloadIdentity(Guid.NewGuid())), CmdExe, "/c exit 42");
        Assert.Equal(42, tagged.ExitCode);
        Assert.Contains("token:workload-sids=class,mission", tagged.AppliedControls!);
        // The rest of what confines a tool is unchanged by the tag.
        Assert.Contains("token:integrity=Medium", tagged.AppliedControls!);
        Assert.DoesNotContain("token:administrators=enabled", tagged.AppliedControls!);

        // And the untagged token says nothing new: every run record made before the tag existed
        // still reads the way it was written.
        var untagged = await LaunchAsync(new RestrictedTokenProvider(), CmdExe, "/c exit 42");
        Assert.Equal(42, untagged.ExitCode);
        Assert.DoesNotContain(untagged.AppliedControls!, c => c.StartsWith("token:workload-sids", StringComparison.Ordinal));
    }

    private const int Connected = 7, Refused = 9;

    private static string ConnectScript(int port) =>
        "-NoProfile -NonInteractive -Command \"try { if ((New-Object Net.Sockets.TcpClient).ConnectAsync('127.0.0.1'," + port +
        ").Wait(5000)) { exit " + Connected + " } exit " + Refused + " } catch { exit " + Refused + " }\"";

    /// <summary>
    /// The launcher's promise, on any machine: a tool launched to have no sockets either has none or
    /// does not run. Where the filter is not installed this asserts the refusal. Where it is, it
    /// measures the filter: the tagged tool cannot reach a listener in this very process, and the
    /// same command untagged can.
    /// </summary>
    [Fact]
    public async Task ALaunchThatNeedsSocketDenial_HasNoSockets_OrDoesNotRun()
    {
        var needsDenial = new RestrictedTokenProvider(new WorkloadIdentity(Guid.NewGuid(), WorkloadEgress.None));
        var filter = WindowsEgressFilter.ReadBack();
        _out.WriteLine(filter.Description);

        if (filter.State != EgressFilterPresence.Present)
        {
            var refusal = await Assert.ThrowsAsync<SecurityException>(() => LaunchAsync(needsDenial, CmdExe, "/c exit 42"));
            Assert.Contains("NOT launched", refusal.Message);
            Assert.Contains(filter.Description, refusal.Message);
            return;
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var untagged = await LaunchAsync(new RestrictedTokenProvider(), PowerShellExe, ConnectScript(port));
            Assert.True(untagged.ExitCode == Connected,
                $"Control failed: the untagged tool could not reach a listener in this process (exit {untagged.ExitCode}). Nothing about the filter can be concluded.");

            var tagged = await LaunchAsync(needsDenial, PowerShellExe, ConnectScript(port));
            Assert.True(tagged.ExitCode == Refused,
                tagged.ExitCode == Connected
                    ? "BREACH: a tool carrying the egress SID connected with the filter installed."
                    : $"The tagged tool exited {tagged.ExitCode}, neither connecting nor refused. Nothing can be concluded.");
            Assert.Contains("token:workload-sids=class,mission,egress-none", tagged.AppliedControls!);
            Assert.Contains(tagged.AppliedControls!, c => c.StartsWith("egress-filter:sockets-denied", StringComparison.Ordinal));
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>
    /// Two combinations nobody measured. A tagged token inside the AppContainer has two extra checks
    /// stacked on it; a tagged identity with no restricted token has nothing to carry it. Each is
    /// refused rather than launched as something other than what was asked.
    /// </summary>
    [Fact]
    public async Task ATaggedIdentity_IsRefused_WithTheAppContainer_OrWithoutAToken()
    {
        var tagged = new RestrictedTokenProvider(new WorkloadIdentity(Guid.NewGuid()));

        var withContainer = await Assert.ThrowsAsync<SecurityException>(() => LaunchAsync(tagged, CmdExe, "/c exit 42", denyNetworkAccess: true));
        Assert.Contains("NOT launched", withContainer.Message);

        var withoutToken = await Assert.ThrowsAsync<SecurityException>(() => LaunchAsync(tagged, CmdExe, "/c exit 42", dropAdminPrivileges: false));
        Assert.Contains("NOT launched", withoutToken.Message);
    }

    [Fact]
    public void InstallingWithoutAnAdministrator_IsRefused_AndChangesNothing()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            // An elevated run could install for real, and a test must not change the machine's
            // filter engine to make a point about refusal.
            _out.WriteLine("Elevated: the refusal cannot be shown from here, and nothing was attempted.");
            return;
        }

        var before = WindowsEgressFilter.ReadBack();
        var install = Assert.Throws<EgressFilterException>(() => WindowsEgressFilter.Install());
        var remove = Assert.Throws<EgressFilterException>(() => WindowsEgressFilter.Remove());

        Assert.Equal(5u, install.Code);
        Assert.Equal(5u, remove.Code);
        Assert.Contains("administrator", install.Message);
        Assert.Equal(before, WindowsEgressFilter.ReadBack());
    }
}
