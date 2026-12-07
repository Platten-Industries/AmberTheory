using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Windows.Native;
using AmberTheory.Infrastructure.Windows.Security;

namespace AmberTheory.Infrastructure.Windows.Process;

public sealed class SuspendedProcessLauncher : IProcessLauncher
{
    private readonly IRestrictedTokenProvider _restrictedTokenProvider;

    public SuspendedProcessLauncher(IRestrictedTokenProvider restrictedTokenProvider)
    {
        _restrictedTokenProvider = restrictedTokenProvider;
    }

    public async Task<ProcessExecutionResult> LaunchSuspendedInJobAsync(
        string executable,
        string arguments,
        string workingDirectory,
        IJobSandbox jobSandbox,
        bool dropAdminPrivileges,
        int timeoutSeconds,
        IProgress<string>? stdoutProgress = null,
        IProgress<string>? stderrProgress = null,
        CancellationToken cancellationToken = default,
        bool denyNetworkAccess = false)
    {
        var sa = new Win32Interop.SECURITY_ATTRIBUTES
        {
            nLength = Marshal.SizeOf<Win32Interop.SECURITY_ATTRIBUTES>(),
            bInheritHandle = 1,
            lpSecurityDescriptor = IntPtr.Zero
        };

        IntPtr hStdOutRead = IntPtr.Zero;
        IntPtr hStdOutWrite = IntPtr.Zero;
        IntPtr hStdErrRead = IntPtr.Zero;
        IntPtr hStdErrWrite = IntPtr.Zero;
        SafeAccessTokenHandle? restrictedToken = null;
        IntPtr attributeList = IntPtr.Zero;
        IntPtr capabilitiesBlock = IntPtr.Zero;
        IntPtr mitigationPolicyBlock = IntPtr.Zero;
        IntPtr appContainerSidBuffer = IntPtr.Zero;
        IntPtr environmentBlock = IntPtr.Zero;
        WindowStationAccess.Outcome? windowStation = null;
        var pi = new Win32Interop.PROCESS_INFORMATION();

        try
        {
            // Create anonymous pipes for STDOUT and STDERR redirection
            if (!Win32Interop.CreatePipe(out hStdOutRead, out hStdOutWrite, ref sa, 0))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create stdout pipe.");
            }
            Win32Interop.SetHandleInformation(hStdOutRead, Win32Interop.HANDLE_FLAG_INHERIT, 0); // Read handle non-inheritable

            if (!Win32Interop.CreatePipe(out hStdErrRead, out hStdErrWrite, ref sa, 0))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create stderr pipe.");
            }
            Win32Interop.SetHandleInformation(hStdErrRead, Win32Interop.HANDLE_FLAG_INHERIT, 0);

            var si = new Win32Interop.STARTUPINFO
            {
                cb = Marshal.SizeOf<Win32Interop.STARTUPINFO>(),
                dwFlags = (int)Win32Interop.STARTF_USESTDHANDLES,
                hStdOutput = hStdOutWrite,
                hStdError = hStdErrWrite,
                hStdInput = IntPtr.Zero
            };

            string resolvedExecutable = ResolveExecutablePath(executable);
            string fullCommandLine = string.IsNullOrWhiteSpace(arguments)
                ? $"\"{resolvedExecutable}\""
                : $"\"{resolvedExecutable}\" {arguments}";

            uint creationFlags = Win32Interop.CREATE_SUSPENDED | Win32Interop.CREATE_NO_WINDOW | Win32Interop.CREATE_UNICODE_ENVIRONMENT;
            bool success = false;
            environmentBlock = Marshal.StringToHGlobalUni(ToolEnvironmentBlock(resolvedExecutable));

            // Network denial is applied by launching into an AppContainer holding ZERO capability
            // SIDs. Capabilities are what grant an AppContainer its reach, so an empty set leaves the
            // process with no network stack at all - DNS and a raw-IP TCP connect both fail inside it.
            // Built before the token so a machine that cannot furnish a container costs nothing.
            var siex = new Win32Interop.STARTUPINFOEX { StartupInfo = si };

            // Socket denial by SID, for a tool the AppContainer would blind. The token says what is
            // asked (it carries the egress SID); the filter engine says whether anything is keyed on
            // it. FAIL CLOSED, like the container below: a tool launched to have no sockets must never
            // run with them because the filter was missing, half there or unreadable.
            EgressFilterReadback? egressFilter = null;
            if (_restrictedTokenProvider is RestrictedTokenProvider { Identity: { } workload })
            {
                if (denyNetworkAccess || !dropAdminPrivileges)
                {
                    // Neither was measured. A tagged token inside the AppContainer adds a second pass
                    // to a token that already has the container's own check; a tagged identity with
                    // no token to carry it is a request that cannot be met.
                    throw new SecurityException(
                        "A tagged tool identity was asked for together with " +
                        (denyNetworkAccess ? "the network-denied AppContainer" : "no restricted token") +
                        ", a combination that has not been measured, so the sensor tool was NOT launched.");
                }

                if (workload.Egress == WorkloadEgress.None)
                {
                    egressFilter = WindowsEgressFilter.ReadBack();
                    if (egressFilter.State != EgressFilterPresence.Present)
                    {
                        throw new SecurityException(
                            "Socket denial required by this launch could not be confirmed, so the sensor tool was NOT launched. " +
                            egressFilter.Description);
                    }
                }
            }

            // Every Windows tool launch carries an extended attribute list: at minimum the image-load
            // mitigation policy (refusing DLL loads from remote UNC/SMB shares and from Low-integrity
            // untrusted directories), plus the zero-capability AppContainer when denyNetworkAccess is set.
            int attributeCount = denyNetworkAccess ? 2 : 1;
            IntPtr listSize = IntPtr.Zero;
            Win32Interop.InitializeProcThreadAttributeList(IntPtr.Zero, attributeCount, 0, ref listSize);
            attributeList = Marshal.AllocHGlobal(listSize);

            if (!Win32Interop.InitializeProcThreadAttributeList(attributeList, attributeCount, 0, ref listSize))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to initialize process attribute list.");
            }

            ulong mitigationMask =
                Win32Interop.PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
                Win32Interop.PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;
            mitigationPolicyBlock = Marshal.AllocHGlobal(sizeof(ulong));
            Marshal.WriteInt64(mitigationPolicyBlock, unchecked((long)mitigationMask));

            if (!Win32Interop.UpdateProcThreadAttribute(
                    attributeList,
                    0,
                    Win32Interop.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                    mitigationPolicyBlock,
                    new IntPtr(sizeof(ulong)),
                    IntPtr.Zero,
                    IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to attach image-load mitigation policy to the sensor launch.");
            }

            if (denyNetworkAccess)
            {
                // FAIL CLOSED, exactly as the privilege drop does below. A template that declares its
                // sensor needs no network must never be run WITH a network because containment was
                // unavailable - that would turn an enforced boundary back into a hopeful comment.
                if (!SensorAppContainer.TryGetSid(out var containerSid, out var isolationFailure) || containerSid is null)
                {
                    throw new SecurityException(
                        "Network isolation required by this template could not be applied, so the sensor tool was NOT launched. " +
                        isolationFailure);
                }

                // Before the container is attached, not after: the child joins its window station and
                // desktop inside user32's DLL_PROCESS_ATTACH, so a station it cannot open kills it
                // at 0xC0000142 before it runs a line. On an interactive session Windows has already
                // put an ALL APPLICATION PACKAGES ACE there and this does nothing; over a service,
                // batch or SSH logon there is no such ACE, which is the whole of the headless
                // failure recorded on 2026-09-18.
                windowStation = WindowStationAccess.EnsureAppContainerMayAttach(containerSid);

                appContainerSidBuffer = SensorAppContainer.AllocateNativeSid(containerSid);

                var capabilities = new Win32Interop.SECURITY_CAPABILITIES
                {
                    AppContainerSid = appContainerSidBuffer,
                    Capabilities = IntPtr.Zero,
                    CapabilityCount = 0,
                    Reserved = 0
                };

                capabilitiesBlock = Marshal.AllocHGlobal(Marshal.SizeOf<Win32Interop.SECURITY_CAPABILITIES>());
                Marshal.StructureToPtr(capabilities, capabilitiesBlock, false);

                if (!Win32Interop.UpdateProcThreadAttribute(
                        attributeList,
                        0,
                        Win32Interop.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                        capabilitiesBlock,
                        new IntPtr(Marshal.SizeOf<Win32Interop.SECURITY_CAPABILITIES>()),
                        IntPtr.Zero,
                        IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to attach AppContainer capabilities to the sensor launch.");
                }
            }

            // cb must describe the EXTENDED struct and the flag must be set, or the kernel reads
            // only the STARTUPINFO prefix and silently drops the attribute list.
            siex.lpAttributeList = attributeList;
            siex.StartupInfo.cb = Marshal.SizeOf<Win32Interop.STARTUPINFOEX>();
            creationFlags |= Win32Interop.EXTENDED_STARTUPINFO_PRESENT;

            if (dropAdminPrivileges)
            {
                try
                {
                    restrictedToken = _restrictedTokenProvider.CreateLowPrivilegeToken();

                    // The filters are there; whether they block THIS token is a second question. The
                    // block never matches SYSTEM or the two built-in service accounts, so a host
                    // running as one of them would start a tool that keeps its sockets under filters
                    // that read back as present. Ask Windows about the token itself. FAIL CLOSED.
                    if (egressFilter is not null && !WindowsEgressFilter.WouldBlock(restrictedToken))
                    {
                        throw new SecurityException(
                            "Socket denial required by this launch does not reach this account's tools, so the sensor tool was NOT launched. " +
                            "The filter never matches SYSTEM, LOCAL SERVICE or NETWORK SERVICE; run the host under an ordinary account.");
                    }

                    success = Win32Interop.CreateProcessAsUserExtendedW(
                        restrictedToken,
                        null,
                        fullCommandLine,
                        ref sa,
                        ref sa,
                        true,
                        creationFlags,
                        environmentBlock,
                        workingDirectory,
                        ref siex,
                        out pi);
                }
                catch (Exception ex) when (ex is not SecurityException)
                {
                    // FAIL CLOSED - see below. Token creation blowing up is not a reason to run
                    // the tool with more privilege than the template asked for. A refusal made above
                    // already says why and is not a token failure, so it passes through as it is.
                    throw new SecurityException(
                        "Privilege drop required by this template could not be applied, so the sensor tool was NOT launched. " +
                        $"Restricted token creation failed: {ex.Message}", ex);
                }

                if (!success)
                {
                    // Refuse the launch instead: the engine catches this and seals an honest MISSION_FAILED row.
                    throw new SecurityException(
                        "Privilege drop required by this template could not be applied, so the sensor tool was NOT launched. " +
                        $"CreateProcessAsUserW failed with Win32 error {Marshal.GetLastWin32Error()}.");
                }
            }
            else
            {
                success = Win32Interop.CreateProcessExtendedW(
                    null,
                    fullCommandLine,
                    ref sa,
                    ref sa,
                    true,
                    creationFlags,
                    environmentBlock,
                    workingDirectory,
                    ref siex,
                    out pi);
            }

            if (!success)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"Failed to create suspended process '{resolvedExecutable}'.");
            }

            using var safeProcess = new SafeProcessHandle(pi.hProcess, ownsHandle: true);
            pi.hProcess = IntPtr.Zero;
            using var safeThread = new SafeThreadHandle(pi.hThread);
            pi.hThread = IntPtr.Zero;

            // Assign process to Job Object BEFORE resuming thread
            jobSandbox.AssignProcess(safeProcess);

            // Read back what confines the process before it runs a single instruction; the run record
            // reports this, not the flags this method was called with.
            var appliedControls = ProcessContainmentInspector.Describe(safeProcess, jobSandbox);
            if (egressFilter is not null)
            {
                // What the filter engine answered before the launch, beside what the token itself says.
                appliedControls = [.. appliedControls, egressFilter.Description];
            }

            if (windowStation is { } station)
            {
                // Read back like every other control: which station the child is on, and whether the
                // container may open it. A record that lists containment and cannot say whether the
                // tool could start under it is missing the half that explains the exit code.
                appliedControls = [.. appliedControls, station.Description];
            }

            // Close write ends in parent process so EOF can be detected on read
            Win32Interop.CloseHandle(hStdOutWrite);
            hStdOutWrite = IntPtr.Zero;
            Win32Interop.CloseHandle(hStdErrWrite);
            hStdErrWrite = IntPtr.Zero;

            // Resume the primary thread now that the process is bound to the Job Object
            uint resumeResult = Win32Interop.ResumeThread(safeThread);
            if (resumeResult == unchecked((uint)-1))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to resume process thread.");
            }

            // Transfer handle ownership to SafeFileHandle
            using var safeStdOut = new SafeFileHandle(hStdOutRead, ownsHandle: true);
            hStdOutRead = IntPtr.Zero;
            using var safeStdErr = new SafeFileHandle(hStdErrRead, ownsHandle: true);
            hStdErrRead = IntPtr.Zero;

            // Setup stream readers for synchronous pipes
            using var stdoutStream = new FileStream(safeStdOut, FileAccess.Read, 4096, isAsync: false);
            using var stderrStream = new FileStream(safeStdErr, FileAccess.Read, 4096, isAsync: false);

            var stdoutTask = ReadStreamAsync(stdoutStream, stdoutProgress, cancellationToken);
            var stderrTask = ReadStreamAsync(stderrStream, stderrProgress, cancellationToken);

            // Wait for process with timeout and cancellation
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

            bool timedOut = false;
            try
            {
                await Task.Run(() =>
                {
                    while (true)
                    {
                        cts.Token.ThrowIfCancellationRequested();
                        uint wait = Win32Interop.WaitForSingleObject(safeProcess, 100);
                        if (wait == 0) // WAIT_OBJECT_0
                            break;
                    }
                }, cts.Token);
            }
            catch (OperationCanceledException)
            {
                if (!cancellationToken.IsCancellationRequested)
                {
                    timedOut = true;
                    jobSandbox.TerminateAllProcesses(99);
                }
                else
                {
                    jobSandbox.TerminateAllProcesses(130);
                    throw;
                }
            }

            string stdout = await stdoutTask;
            string stderr = await stderrTask;

            Win32Interop.GetExitCodeProcess(safeProcess, out uint exitCode);
            var metrics = jobSandbox.GetResourceMetrics();

            // 0xC0000142 is STATUS_DLL_INIT_FAILED, and it reaches here as an exit code with no
            // output at all - the process died before main. For a tool in an AppContainer on a
            // station the container cannot open, that is the expected death, and naming it here is
            // the difference between a diagnosable failure and the "cause unknown" this spent
            // eleven days as.
            const uint DllInitFailed = 0xC0000142;
            string? terminalReason = exitCode == DllInitFailed && windowStation is { ContainerCanAttach: false } denied
                ? $"the tool died in DLL initialisation (0xC0000142) before running: {denied.Description}. " +
                  "A process in an AppContainer joins its window station and desktop while user32 loads, " +
                  "and this host could not open them to the container."
                : null;

            return new ProcessExecutionResult((int)exitCode, stdout, stderr, timedOut, metrics, terminalReason, AppliedControls: appliedControls);
        }
        finally
        {
            if (hStdOutRead != IntPtr.Zero) Win32Interop.CloseHandle(hStdOutRead);
            if (hStdOutWrite != IntPtr.Zero) Win32Interop.CloseHandle(hStdOutWrite);
            if (hStdErrRead != IntPtr.Zero) Win32Interop.CloseHandle(hStdErrRead);
            if (hStdErrWrite != IntPtr.Zero) Win32Interop.CloseHandle(hStdErrWrite);
            // Non-zero only when CreateProcess succeeded but something between it and the adoption
            // above threw; past that point the two using declarations own them.
            if (pi.hThread != IntPtr.Zero) Win32Interop.CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) Win32Interop.CloseHandle(pi.hProcess);
            restrictedToken?.Dispose();

            // The attribute list holds a pointer INTO capabilitiesBlock, which in turn points at
            // appContainerSidBuffer, so the list is deleted before either block is released.
            if (attributeList != IntPtr.Zero)
            {
                Win32Interop.DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
            }
            if (capabilitiesBlock != IntPtr.Zero) Marshal.FreeHGlobal(capabilitiesBlock);
            if (mitigationPolicyBlock != IntPtr.Zero) Marshal.FreeHGlobal(mitigationPolicyBlock);
            if (appContainerSidBuffer != IntPtr.Zero) Marshal.FreeHGlobal(appContainerSidBuffer);
            if (environmentBlock != IntPtr.Zero) Marshal.FreeHGlobal(environmentBlock);
        }
    }

    /// <summary>
    /// The environment a tool starts with: the operator's own, except for how a bare command name
    /// is resolved. Templates name <c>klist</c>, <c>netsh</c> or <c>w32tm</c> without a directory,
    /// and cmd.exe and PowerShell look those up on PATH, so an inherited PATH made the evidence
    /// depend on install order. It already did: on the machine this was found on, a JDK installer
    /// had put its bin directory ahead of System32, and identity-kerberos-spn ran Java's klist
    /// and got back its usage text.
    ///
    /// So the Windows directories go first, and a name that ships with Windows always means the
    /// Windows file. First rather than only: that was measured too, and it cost
    /// web-autonomous-site-deploy its node, npm and git, which live wherever the operator installed
    /// them. What stays shadowable is a name Windows does not ship, and only from a directory already
    /// on the operator's PATH. NoDefaultCurrentDirectoryInExePath stops cmd.exe trying the working
    /// directory before any of it: that is the jail, and a file a tool wrote there must not become
    /// the next command. Everything else is inherited: a template reads %COMPUTERNAME%, and the
    /// tools themselves read SystemRoot, TEMP and the profile paths.
    /// </summary>
    private static string ToolEnvironmentBlock(string executable)
    {
        string system = Environment.SystemDirectory;
        var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            variables[(string)entry.Key] = entry.Value as string ?? string.Empty;
        }

        string[] windowsDirectories =
        {
            system,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Path.Combine(system, "Wbem"),
            Path.Combine(system, "WindowsPowerShell", "v1.0"),
        };
        var operatorDirectories = (variables.TryGetValue("PATH", out var inherited) ? inherited : string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(dir => !windowsDirectories.Contains(dir.TrimEnd('\\'), StringComparer.OrdinalIgnoreCase));
        variables["PATH"] = string.Join(';', windowsDirectories.Concat(operatorDirectories));
        variables["NoDefaultCurrentDirectoryInExePath"] = "1";

        // A .NET parent launched by pwsh inherits its module path. Windows PowerShell 5.1
        // can then load PS7's same-named built-ins and lose Get-FileHash/Get-ExecutionPolicy.
        // Drop user-writable profile/Documents module folders as well so a module planted under
        // %USERPROFILE%\Documents\WindowsPowerShell\Modules cannot auto-import inside a sensor launch.
        if (Path.GetFileName(executable).Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(executable).Equals("cmd.exe", StringComparison.OrdinalIgnoreCase))
        {
            string windowsModules = Path.Combine(system, "WindowsPowerShell", "v1.0", "Modules");
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\');
            string userDocs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments).TrimEnd('\\');
            var inheritedModules = (variables.TryGetValue("PSModulePath", out var modules) ? modules : string.Empty)
                .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(path =>
                {
                    string trimmed = path.TrimEnd('\\');
                    if (trimmed.Equals(windowsModules, StringComparison.OrdinalIgnoreCase)) return false;
                    if (!string.IsNullOrEmpty(userDocs) &&
                        (trimmed.Equals(userDocs, StringComparison.OrdinalIgnoreCase) ||
                         trimmed.StartsWith(userDocs + "\\", StringComparison.OrdinalIgnoreCase))) return false;
                    if (!string.IsNullOrEmpty(userProfile) &&
                        trimmed.StartsWith(userProfile + "\\", StringComparison.OrdinalIgnoreCase)) return false;
                    return true;
                });
            variables["PSModulePath"] = string.Join(';', new[] { windowsModules }.Concat(inheritedModules));
        }

        // CreateProcess wants the block sorted without regard to case: name=value\0 per variable,
        // then one more \0 to end it.
        var block = new StringBuilder();
        foreach (var (name, value) in variables)
        {
            block.Append(name).Append('=').Append(value).Append('\0');
        }
        return block.Append('\0').ToString();
    }

    private static async Task<string> ReadStreamAsync(
        Stream stream,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var sb = new StringBuilder();
        char[] buffer = new char[1024];
        int read;

        while ((read = await reader.ReadAsync(buffer, 0, buffer.Length)) > 0)
        {
            string chunk = new string(buffer, 0, read);
            sb.Append(chunk);
            progress?.Report(chunk);
            if (cancellationToken.IsCancellationRequested)
                break;
        }

        return sb.ToString();
    }

    private static string ResolveExecutablePath(string executable)
    {
        if (Path.IsPathRooted(executable) && File.Exists(executable))
            return executable;

        string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string systemCandidate = Path.Combine(systemDir, executable);
        if (File.Exists(systemCandidate))
            return systemCandidate;

        string wbemCandidate = Path.Combine(systemDir, "wbem", executable);
        if (File.Exists(wbemCandidate))
            return wbemCandidate;

        string psCandidate = Path.Combine(systemDir, "WindowsPowerShell", "v1.0", executable);
        if (File.Exists(psCandidate))
            return psCandidate;

        return executable;
    }
}
