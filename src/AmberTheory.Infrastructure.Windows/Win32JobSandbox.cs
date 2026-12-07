using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Windows.Native;

namespace AmberTheory.Infrastructure.Windows.JobObjects;

public sealed class Win32JobSandbox : IJobSandbox
{
    /// <summary>
    /// The containment flag set applied to every job, with or without explicit resource limits.
    ///
    /// BREAKAWAY_OK and SILENT_BREAKAWAY_OK were previously included here and are deliberately
    /// absent: SILENT_BREAKAWAY_OK detaches a job member's children from the job automatically, with
    /// no opt-in from the child, so `powershell.exe -c "Start-Process x"` left the sandbox entirely -
    /// unclamped, and surviving TerminateJobObject. A job a process can walk out of is not a
    /// boundary. DIE_ON_UNHANDLED_EXCEPTION suppresses the hard-error dialog that would otherwise
    /// leave a crashed sensor tool parked forever waiting for a click nobody is there to give.
    /// </summary>
    private const uint ContainmentLimitFlags =
        Win32Interop.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        Win32Interop.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
        Win32Interop.JOB_OBJECT_LIMIT_ACTIVE_PROCESS;

    /// <summary>
    /// Ceiling on live processes inside one mission's job. Governed sensor templates are shell
    /// pipelines (cmd → ping → netstat, powershell → helpers), which sit comfortably under this;
    /// the cap exists so a fork bomb inside the sandbox is refused by the kernel at CreateProcess
    /// rather than absorbed by the host.
    /// </summary>
    private const uint MaxActiveProcesses = 32;

    /// <summary>
    /// UI isolation flags applied to every job via <c>JobObjectBasicUIRestrictions</c>. Prevents a
    /// contained tool on the operator's interactive window station from reading or writing the
    /// clipboard, sending window messages to outside handles, mutating display/system parameters,
    /// sharing the global atom table, switching desktops or calling <c>ExitWindowsEx</c>.
    /// </summary>
    public const uint ContainmentUiRestrictions =
        Win32Interop.JOB_OBJECT_UILIMIT_HANDLES |
        Win32Interop.JOB_OBJECT_UILIMIT_READCLIPBOARD |
        Win32Interop.JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
        Win32Interop.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
        Win32Interop.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
        Win32Interop.JOB_OBJECT_UILIMIT_GLOBALATOMS |
        Win32Interop.JOB_OBJECT_UILIMIT_DESKTOP |
        Win32Interop.JOB_OBJECT_UILIMIT_EXITWINDOWS;

    private readonly SafeJobObjectHandle _jobHandle;
    private bool _disposed;
    public string JobName { get; }

    public Win32JobSandbox(string? jobName = null)
    {
        JobName = jobName ?? $"MissionJob_{Guid.NewGuid():N}";
        _jobHandle = Win32Interop.CreateJobObject(IntPtr.Zero, JobName);
        if (_jobHandle.IsInvalid)
        {
            // The SafeHandle already owns whatever came back, so the throw cannot strand a handle.
            _jobHandle.Dispose();
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"Failed to create Win32 Job Object '{JobName}'");
        }

        // Containment is armed at construction so a job is never briefly escapable between
        // CreateJobObject and the caller's first ConfigureExtendedLimits.
        ConfigureDefaultHardenedLimits();
    }

    private void ConfigureDefaultHardenedLimits()
    {
        var extendedLimits = new Win32Interop.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        extendedLimits.BasicLimitInformation.LimitFlags = ContainmentLimitFlags;
        extendedLimits.BasicLimitInformation.ActiveProcessLimit = MaxActiveProcesses;

        int length = Marshal.SizeOf<Win32Interop.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr pLimits = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(extendedLimits, pLimits, false);
            if (!Win32Interop.SetInformationJobObject(
                _jobHandle,
                Win32Interop.JobObjectInfoClass.JobObjectExtendedLimitInformation,
                pLimits,
                (uint)length))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to configure default Job Object limits.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pLimits);
        }

        var uiRestrictions = new Win32Interop.JOBOBJECT_BASIC_UI_RESTRICTIONS
        {
            UIRestrictionsClass = ContainmentUiRestrictions
        };
        int uiLength = Marshal.SizeOf<Win32Interop.JOBOBJECT_BASIC_UI_RESTRICTIONS>();
        IntPtr pUi = Marshal.AllocHGlobal(uiLength);
        try
        {
            Marshal.StructureToPtr(uiRestrictions, pUi, false);
            if (!Win32Interop.SetInformationJobObject(
                _jobHandle,
                Win32Interop.JobObjectInfoClass.JobObjectBasicUIRestrictions,
                pUi,
                (uint)uiLength))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to configure Job Object UI restrictions.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pUi);
        }
    }

    public void ConfigureExtendedLimits(long maxMemoryBytes, int maxCpuPercent)
    {
        ThrowIfDisposed();

        // SetInformationJobObject REPLACES LimitFlags rather than merging, so the containment set
        // must be re-stated here or applying a memory cap would silently disarm the boundary.
        var extendedLimits = new Win32Interop.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        extendedLimits.BasicLimitInformation.LimitFlags = ContainmentLimitFlags;
        extendedLimits.BasicLimitInformation.ActiveProcessLimit = MaxActiveProcesses;

        if (maxMemoryBytes > 0)
        {
            extendedLimits.BasicLimitInformation.LimitFlags |=
                Win32Interop.JOB_OBJECT_LIMIT_JOB_MEMORY |
                Win32Interop.JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            extendedLimits.JobMemoryLimit = new UIntPtr((ulong)maxMemoryBytes);
            extendedLimits.ProcessMemoryLimit = new UIntPtr((ulong)maxMemoryBytes);
        }

        int length = Marshal.SizeOf<Win32Interop.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr pLimits = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(extendedLimits, pLimits, false);
            if (!Win32Interop.SetInformationJobObject(
                _jobHandle,
                Win32Interop.JobObjectInfoClass.JobObjectExtendedLimitInformation,
                pLimits,
                (uint)length))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to apply extended Job Object limits.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pLimits);
        }

        // Apply CPU Rate Control if requested
        if (maxCpuPercent is > 0 and <= 100)
        {
            var cpuLimits = new Win32Interop.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION
            {
                ControlFlags = Win32Interop.JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | Win32Interop.JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                CpuRate = (uint)(maxCpuPercent * 100) // 100 = 1% in Win32
            };

            int cpuLength = Marshal.SizeOf<Win32Interop.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>();
            IntPtr pCpu = Marshal.AllocHGlobal(cpuLength);
            try
            {
                Marshal.StructureToPtr(cpuLimits, pCpu, false);
                Win32Interop.SetInformationJobObject(
                    _jobHandle,
                    Win32Interop.JobObjectInfoClass.JobObjectCpuRateControlInformation,
                    pCpu,
                    (uint)cpuLength);
            }
            finally
            {
                Marshal.FreeHGlobal(pCpu);
            }
        }
    }

    public void AssignProcess(SafeProcessHandle processHandle)
    {
        ThrowIfDisposed();
        if (!Win32Interop.AssignProcessToJobObject(_jobHandle, processHandle))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"Failed to assign process to Job Object '{JobName}'.");
        }
    }

    public JobResourceMetrics GetResourceMetrics()
    {
        ThrowIfDisposed();

        int length = Marshal.SizeOf<Win32Interop.JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>();
        IntPtr pInfo = Marshal.AllocHGlobal(length);
        try
        {
            if (Win32Interop.QueryInformationJobObject(
                _jobHandle,
                Win32Interop.JobObjectInfoClass.JobObjectBasicAndIoAccountingInformation,
                pInfo,
                (uint)length,
                out _))
            {
                var accounting = Marshal.PtrToStructure<Win32Interop.JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>(pInfo);

                // Named arguments are mandatory here. The previous positional call was misaligned
                // against the record: ActiveProcesses was landing in PeakMemoryBytes, kernel time in
                // CurrentMemoryBytes, user time in TotalCpuKernelTimeMs, and the two real tail fields
                // were hardcoded 0 - so every Windows mission reported a process count as its peak
                // memory figure. Memory is left null because BasicAndIoAccounting does not carry it;
                // reading it needs a separate JobObjectExtendedLimitInformation query.
                return new JobResourceMetrics(
                    PeakMemoryBytes: null,
                    CurrentMemoryBytes: null,
                    TotalCpuKernelTimeMs: accounting.BasicInfo.TotalKernelTime / 10000, // 100-ns ticks to ms
                    TotalCpuUserTimeMs: accounting.BasicInfo.TotalUserTime / 10000,
                    ActiveProcessCount: accounting.BasicInfo.ActiveProcesses);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pInfo);
        }

        // The query failed. Reporting zeros here would claim the job burned no CPU and ran no
        // processes, which is a measurement the caller never made.
        return JobResourceMetrics.Unavailable;
    }

    public JobLimitsReadback ReadBackLimits()
    {
        ThrowIfDisposed();

        // Queried, not remembered. ConfigureExtendedLimits ignores the result of its CPU-rate call, so
        // a cap the kernel refused would otherwise be reported as applied.
        long? processMemory = null, jobMemory = null;
        uint? activeProcessLimit = null;
        bool? killOnJobClose = null;
        int? cpuRatePercent = null;

        int length = Marshal.SizeOf<Win32Interop.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr pLimits = Marshal.AllocHGlobal(length);
        try
        {
            if (Win32Interop.QueryInformationJobObject(
                _jobHandle, Win32Interop.JobObjectInfoClass.JobObjectExtendedLimitInformation, pLimits, (uint)length, out _))
            {
                var limits = Marshal.PtrToStructure<Win32Interop.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(pLimits);
                uint flags = limits.BasicLimitInformation.LimitFlags;
                killOnJobClose = (flags & Win32Interop.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0;
                if ((flags & Win32Interop.JOB_OBJECT_LIMIT_PROCESS_MEMORY) != 0) processMemory = (long)limits.ProcessMemoryLimit.ToUInt64();
                if ((flags & Win32Interop.JOB_OBJECT_LIMIT_JOB_MEMORY) != 0) jobMemory = (long)limits.JobMemoryLimit.ToUInt64();
                if ((flags & Win32Interop.JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0) activeProcessLimit = limits.BasicLimitInformation.ActiveProcessLimit;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pLimits);
        }

        int cpuLength = Marshal.SizeOf<Win32Interop.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>();
        IntPtr pCpu = Marshal.AllocHGlobal(cpuLength);
        try
        {
            const uint hardCap = Win32Interop.JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | Win32Interop.JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            if (Win32Interop.QueryInformationJobObject(
                    _jobHandle, Win32Interop.JobObjectInfoClass.JobObjectCpuRateControlInformation, pCpu, (uint)cpuLength, out _)
                && Marshal.PtrToStructure<Win32Interop.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>(pCpu) is var cpu
                && (cpu.ControlFlags & hardCap) == hardCap)
            {
                cpuRatePercent = (int)(cpu.CpuRate / 100); // the kernel counts in hundredths of a percent
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pCpu);
        }

        uint? uiRestrictions = null;
        int uiLength = Marshal.SizeOf<Win32Interop.JOBOBJECT_BASIC_UI_RESTRICTIONS>();
        IntPtr pUi = Marshal.AllocHGlobal(uiLength);
        try
        {
            if (Win32Interop.QueryInformationJobObject(
                    _jobHandle, Win32Interop.JobObjectInfoClass.JobObjectBasicUIRestrictions, pUi, (uint)uiLength, out _))
            {
                uiRestrictions = Marshal.PtrToStructure<Win32Interop.JOBOBJECT_BASIC_UI_RESTRICTIONS>(pUi).UIRestrictionsClass;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pUi);
        }

        return new JobLimitsReadback(processMemory, jobMemory, cpuRatePercent, activeProcessLimit, killOnJobClose, uiRestrictions);
    }

    public bool? ContainsProcess(SafeProcessHandle process)
    {
        ThrowIfDisposed();
        return Win32Interop.IsProcessInJob(process, _jobHandle, out bool inJob) ? inJob : null;
    }

    public void TerminateAllProcesses(uint exitCode = 1)
    {
        if (!_jobHandle.IsInvalid && !_jobHandle.IsClosed)
        {
            Win32Interop.TerminateJobObject(_jobHandle, exitCode);
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed || _jobHandle.IsInvalid || _jobHandle.IsClosed)
        {
            throw new ObjectDisposedException(nameof(Win32JobSandbox));
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;

            // Closing the last handle is what fires KILL_ON_JOB_CLOSE, so this is the containment
            // kill, not just a resource release. SafeHandle carries a finalizer, so a sandbox that
            // is dropped without ever reaching here still gets collected and still kills its
            // contents - late, but it happens. The old raw IntPtr had no such backstop.
            _jobHandle.Dispose();
        }
    }
}
