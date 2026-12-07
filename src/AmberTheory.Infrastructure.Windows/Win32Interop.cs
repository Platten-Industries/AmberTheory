using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace AmberTheory.Infrastructure.Windows.Native;

internal static partial class Win32Interop
{
    // Process Creation Flags
    public const uint CREATE_SUSPENDED = 0x00000004;
    public const uint CREATE_NO_WINDOW = 0x08000000;
    public const uint CREATE_NEW_CONSOLE = 0x00000010;

    // lpEnvironment is read as ANSI unless this is set, and the block the launcher builds is UTF-16.
    public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    public const uint STARTF_USESTDHANDLES = 0x00000100;
    public const uint HANDLE_FLAG_INHERIT = 0x00000001;

    // Required for the STARTUPINFOEX form of CreateProcess. Without this flag the kernel reads only
    // the STARTUPINFO prefix and the attribute list carrying the AppContainer SID is ignored - the
    // process then launches successfully with FULL network access, which is the dangerous silent
    // failure this whole path exists to prevent.
    public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;

    // PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: attaches process image-load / exploit mitigations at spawn.
    public static readonly IntPtr PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = new(0x00020007);

    // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: attaches a SECURITY_CAPABILITIES to the child.
    public static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = new(0x00020009);

    // Process Creation Mitigation Policy Flags (winbase.h)
    public const ulong PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON = 0x00000001UL << 52;
    public const ulong PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON = 0x00000001UL << 56;
    public const int ProcessImageLoadPolicy = 10; // PROCESS_MITIGATION_POLICY.ProcessImageLoadPolicy

    // Job Object Basic UI Restriction Flags (winnt.h)
    public const uint JOB_OBJECT_UILIMIT_HANDLES = 0x00000001;
    public const uint JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002;
    public const uint JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004;
    public const uint JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008;
    public const uint JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010;
    public const uint JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020;
    public const uint JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040;
    public const uint JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080;

    // Job Object Limit Flags
    public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    public const uint JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200;
    public const uint JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100;
    // Retained as named constants for documentation value only. Neither may be set on a containment
    // job: SILENT_BREAKAWAY_OK detaches every child a job member creates WITHOUT the child asking,
    // so the memory cap, the CPU hard cap and TerminateJobObject all stop at the first process.
    public const uint JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800;
    public const uint JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000;
    public const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;
    public const uint JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400;

    // CPU Rate Control Flags
    public const uint JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x1;
    public const uint JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x4;

    // Token Restriction Flags
    public const uint DISABLE_MAX_PRIVILEGE = 0x1;
    public const uint SANDBOX_INERT = 0x2;
    public const uint LUA_TOKEN = 0x4;
    public const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    public const uint TOKEN_DUPLICATE = 0x0002;
    public const uint TOKEN_IMPERSONATE = 0x0004;
    public const uint TOKEN_QUERY = 0x0008;
    public const uint TOKEN_QUERY_SOURCE = 0x0010;
    public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    public const uint TOKEN_ADJUST_GROUPS = 0x0040;
    public const uint TOKEN_ADJUST_DEFAULT = 0x0080;
    public const uint TOKEN_ALL_ACCESS = 0xF01FF;

    // Mandatory-integrity control. CreateRestrictedToken strips privileges but NEVER lowers the
    // integrity level or neuters group SIDs on its own, so the drop to Medium is applied
    // separately via SetTokenInformation(TokenIntegrityLevel).
    public const int TokenIntegrityLevel = 25;         // TOKEN_INFORMATION_CLASS.TokenIntegrityLevel
    public const uint SE_GROUP_INTEGRITY = 0x00000020; // marks a SID_AND_ATTRIBUTES as a mandatory label

    // What a token gives the objects its process creates: their owner and their DACL. Each is set
    // through a structure holding a single pointer.
    public const int TokenOwner = 4;                   // TOKEN_INFORMATION_CLASS.TokenOwner
    public const int TokenDefaultDacl = 6;             // TOKEN_INFORMATION_CLASS.TokenDefaultDacl

    // Read back from a launched process's token, to record what confined it rather than what was
    // asked for.
    public const int TokenGroups = 2;                  // TOKEN_INFORMATION_CLASS.TokenGroups
    public const int TokenPrivileges = 3;              // TOKEN_INFORMATION_CLASS.TokenPrivileges
    public const int TokenIsAppContainer = 29;         // TOKEN_INFORMATION_CLASS.TokenIsAppContainer
    public const int TokenCapabilities = 30;           // TOKEN_INFORMATION_CLASS.TokenCapabilities
    public const uint SE_GROUP_ENABLED = 0x00000004;
    public const uint SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010;

    // Job Object Info Classes
    public enum JobObjectInfoClass
    {
        JobObjectBasicAccountingInformation = 1,
        JobObjectBasicLimitInformation = 2,
        JobObjectBasicProcessIdList = 3,
        JobObjectBasicUIRestrictions = 4,
        JobObjectSecurityLimitInformation = 5,
        JobObjectEndOfJobTimeInformation = 6,
        JobObjectAssociateCompletionPortInformation = 7,
        JobObjectBasicAndIoAccountingInformation = 8,
        JobObjectExtendedLimitInformation = 9,
        JobObjectGroupInformation = 11,
        JobObjectNotificationLimitInformation = 12,
        JobObjectCpuRateControlInformation = 15
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryLimit;
        public UIntPtr PeakJobMemoryLimit;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION
    {
        public JOBOBJECT_BASIC_ACCOUNTING_INFORMATION BasicInfo;
        public IO_COUNTERS IoInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    {
        public long TotalUserTime;
        public long TotalKernelTime;
        public long ThisPeriodTotalUserTime;
        public long ThisPeriodTotalKernelTime;
        public uint TotalPageFaultCount;
        public uint TotalProcesses;
        public uint ActiveProcesses;
        public uint TotalTerminatedProcesses;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_CPU_RATE_CONTROL_INFORMATION
    {
        public uint ControlFlags;
        public uint CpuRate;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_UI_RESTRICTIONS
    {
        public uint UIRestrictionsClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_MITIGATION_IMAGE_LOAD_POLICY
    {
        public uint Flags;

        public readonly bool NoRemoteImages => (Flags & 0x1u) != 0;
        public readonly bool NoLowMandatoryLabelImages => (Flags & 0x2u) != 0;
    }

    // Blittable by construction. The three reserved LPWSTR fields are raw pointers rather than
    // managed strings, which is what lets the source generator marshal this struct at all - a struct
    // holding managed references is rejected outright (SYSLIB1051). Nothing in this project ever
    // assigns them, so always-null pointers preserve the existing behaviour exactly, and the native
    // size (104 on x64) and every field offset stay byte-identical to the old marshalled form. That
    // equality is load-bearing, not incidental: cb is what tells the kernel to read the EXTENDED
    // struct, and a short cb silently restores full network access to a contained sensor.
    [StructLayout(LayoutKind.Sequential)]
    public struct STARTUPINFO
    {
        public int cb;
        public nint lpReserved;
        public nint lpDesktop;
        public nint lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    // Passed to SetTokenInformation(TokenIntegrityLevel); Label.Sid points at a mandatory-level SID.
    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_MANDATORY_LABEL
    {
        public SID_AND_ATTRIBUTES Label;
    }

    // EntryPoint is spelled out because LibraryImport is always exact-spelling: unlike DllImport with
    // CharSet.Unicode it never probes for the W-suffixed export, and kernel32 exports CreateJobObjectW
    // only. Dropping this attribute compiles clean and throws EntryPointNotFoundException the first
    // time a sandbox is built - the one failure in this migration the compiler cannot catch.
    [LibraryImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial SafeJobObjectHandle CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetInformationJobObject(
        SafeJobObjectHandle hJob,
        JobObjectInfoClass JobObjectInformationClass,
        IntPtr lpJobObjectInformation,
        uint cbJobObjectInformationLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool QueryInformationJobObject(
        SafeJobObjectHandle hJob,
        JobObjectInfoClass JobObjectInformationClass,
        IntPtr lpJobObjectInformation,
        uint cbJobObjectInformationLength,
        out uint lpReturnLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool AssignProcessToJobObject(SafeJobObjectHandle hJob, SafeProcessHandle hProcess);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool TerminateJobObject(SafeJobObjectHandle hJob, uint uExitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseHandle(IntPtr hObject);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreateProcessW(
        string? lpApplicationName,
        string? lpCommandLine,
        ref SECURITY_ATTRIBUTES lpProcessAttributes,
        ref SECURITY_ATTRIBUTES lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [LibraryImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreateProcessAsUserW(
        SafeAccessTokenHandle hToken,
        string? lpApplicationName,
        string? lpCommandLine,
        ref SECURITY_ATTRIBUTES lpProcessAttributes,
        ref SECURITY_ATTRIBUTES lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint ResumeThread(SafeThreadHandle hThread);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint WaitForSingleObject(SafeProcessHandle hHandle, uint dwMilliseconds);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint lpExitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, uint nSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out SafeAccessTokenHandle TokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreateRestrictedToken(
        SafeAccessTokenHandle ExistingTokenHandle,
        uint Flags,
        uint DisableSidCount,
        IntPtr SidsToDisable,
        uint DeletePrivilegeCount,
        IntPtr PrivilegesToDelete,
        uint RestrictedSidCount,
        IntPtr SidsToRestrict,
        out SafeAccessTokenHandle NewTokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool DuplicateTokenEx(
        SafeAccessTokenHandle hExistingToken,
        uint dwDesiredAccess,
        ref SECURITY_ATTRIBUTES lpTokenAttributes,
        int ImpersonationLevel,
        int TokenType,
        out SafeAccessTokenHandle phNewToken);

    [StructLayout(LayoutKind.Sequential)]
    public struct GENERIC_MAPPING
    {
        public uint GenericRead;
        public uint GenericWrite;
        public uint GenericExecute;
        public uint GenericAll;
    }

    // ClientToken must be an IMPERSONATION token: a primary one fails with ERROR_NO_IMPERSONATION_TOKEN.
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool AccessCheck(
        byte[] pSecurityDescriptor,
        SafeAccessTokenHandle ClientToken,
        uint DesiredAccess,
        ref GENERIC_MAPPING GenericMapping,
        IntPtr PrivilegeSet,
        ref uint PrivilegeSetLength,
        out uint GrantedAccess,
        [MarshalAs(UnmanagedType.Bool)] out bool AccessStatus);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetTokenInformation(
        SafeAccessTokenHandle TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        uint TokenInformationLength);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetTokenInformation(
        SafeAccessTokenHandle TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        uint TokenInformationLength,
        out uint ReturnLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool IsProcessInJob(
        SafeProcessHandle ProcessHandle,
        SafeJobObjectHandle JobHandle,
        [MarshalAs(UnmanagedType.Bool)] out bool Result);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetProcessMitigationPolicy(
        IntPtr hProcess,
        int MitigationPolicy,
        out PROCESS_MITIGATION_IMAGE_LOAD_POLICY lpBuffer,
        nuint dwLength);

    // --- AppContainer network isolation -------------------------------------------------------
    // A job object clamps CPU, memory and PIDs but has no concept of a socket. An AppContainer does:
    // a process launched into one reaches the network ONLY through capability SIDs it was granted,
    // so handing it an empty capability array removes the network stack rather than filtering it.

    /// <summary>
    /// The trailing <c>lpAttributeList</c> is what distinguishes this from STARTUPINFO. The struct
    /// must be passed with <see cref="EXTENDED_STARTUPINFO_PRESENT"/> or the extra field is ignored.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct STARTUPINFOEX
    {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_CAPABILITIES
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList,
        int dwAttributeCount,
        int dwFlags,
        ref IntPtr lpSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList,
        uint dwFlags,
        IntPtr Attribute,
        IntPtr lpValue,
        IntPtr cbSize,
        IntPtr lpPreviousValue,
        IntPtr lpReturnSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreateProcessExtendedW(
        string? lpApplicationName,
        string? lpCommandLine,
        ref SECURITY_ATTRIBUTES lpProcessAttributes,
        ref SECURITY_ATTRIBUTES lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [LibraryImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreateProcessAsUserExtendedW(
        SafeAccessTokenHandle hToken,
        string? lpApplicationName,
        string? lpCommandLine,
        ref SECURITY_ATTRIBUTES lpProcessAttributes,
        ref SECURITY_ATTRIBUTES lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    /// <summary>Returns S_OK, or HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) when the profile is reusable.</summary>
    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int CreateAppContainerProfile(
        string pszAppContainerName,
        string pszDisplayName,
        string pszDescription,
        IntPtr pCapabilities,
        uint dwCapabilityCount,
        out IntPtr ppSidAppContainerSid);

    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int DeriveAppContainerSidFromAppContainerName(
        string pszAppContainerName,
        out IntPtr ppsidAppContainerSid);

    [LibraryImport("advapi32.dll")]
    public static partial IntPtr FreeSid(IntPtr pSid);

    // The window station and desktop a process is attached to. user32 joins both during DLL_PROCESS_ATTACH,
    // so a process that may not open them dies in DLL initialisation with 0xC0000142 before running a line -
    // which is what an AppContainer sensor does over a non-interactive logon. See WindowStationAccess.
    public const int UOI_NAME = 2;
    public const int DACL_SECURITY_INFORMATION = 4;

    [LibraryImport("user32.dll", SetLastError = true)]
    public static partial IntPtr GetProcessWindowStation();

    [LibraryImport("user32.dll", SetLastError = true)]
    public static partial IntPtr GetThreadDesktop(uint dwThreadId);

    [LibraryImport("kernel32.dll")]
    public static partial uint GetCurrentThreadId();

    /// <summary>
    /// UOI_NAME comes back as UTF-16 bytes. Declared as a byte buffer rather than char[] because the
    /// source generator refuses char arrays without runtime marshalling disabled for the assembly,
    /// and one decode at the call site is cheaper than that switch.
    /// </summary>
    [LibraryImport("user32.dll", EntryPoint = "GetUserObjectInformationW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetUserObjectInformation(IntPtr hObj, int nIndex, [Out] byte[]? pvInfo, uint nLength, out uint lpnLengthNeeded);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetUserObjectSecurity(IntPtr hObj, ref int pSIRequested, [Out] byte[]? pSID, uint nLength, out uint lpnLengthNeeded);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetUserObjectSecurity(IntPtr hObj, ref int pSIRequested, byte[] pSID);

    // --- Tagged tokens ------------------------------------------------------------------------
    // Read from the launcher's own token to build a restricting set, and back from a tool's token to
    // record that it carries one.
    public const int TokenUser = 1;                    // TOKEN_INFORMATION_CLASS.TokenUser
    public const int TokenRestrictedSids = 11;         // TOKEN_INFORMATION_CLASS.TokenRestrictedSids

    // --- Socket denial by SID: the Windows Filtering Platform management API --------------------
    // A filter's condition on the calling user is an access check of the caller's token against a
    // security descriptor. A tool's token carries a restricting SID; a descriptor that DENIES that
    // SID is granted to every token that does not carry it. See WindowsEgressFilter.
    //
    // The structures hold pointers, so they are declared with nint fields and filled by hand. Their
    // sizes and offsets are asserted against the Windows SDK's in WindowsEgressFilterTests: a field
    // that moved would not fail to compile, it would hand the filter engine a different filter.

    public const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    public const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWP_ACTION_BLOCK = 0x00001001;
    public const uint FWP_ACTION_PERMIT = 0x00001002;
    public const uint FWP_MATCH_EQUAL = 0;
    public const uint FWP_UINT8 = 1;
    public const uint FWP_SECURITY_DESCRIPTOR_TYPE = 14;
    public const uint ERROR_ACCESS_DENIED = 5;
    public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    public const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    public const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        public nint name;
        public nint description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public nint data;
    }

    // A tagged union in the SDK: a type, then eight bytes that are a small integer or a pointer.
    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_VALUE0
    {
        public uint type;
        public nint value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public nint serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public nint providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public nint providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public nint filterCondition;
        public FWPM_ACTION0 action;
        // A union of a 64-bit context and a GUID in the SDK: sixteen bytes, aligned to eight.
        public ulong rawContext;
        public ulong rawContextHigh;
        public nint reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    // These return a Win32 or FWP_E_* code directly and leave the thread's last error alone.
    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmEngineOpen0(nint serverName, uint authnService, nint authIdentity, nint session, out nint engineHandle);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmEngineClose0(nint engineHandle);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmTransactionBegin0(nint engineHandle, uint flags);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmTransactionCommit0(nint engineHandle);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmTransactionAbort0(nint engineHandle);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmProviderAdd0(nint engineHandle, ref FWPM_PROVIDER0 provider, nint securityDescriptor);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmProviderDeleteByKey0(nint engineHandle, in Guid key);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmSubLayerAdd0(nint engineHandle, ref FWPM_SUBLAYER0 subLayer, nint securityDescriptor);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmSubLayerDeleteByKey0(nint engineHandle, in Guid key);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmFilterAdd0(nint engineHandle, ref FWPM_FILTER0 filter, nint securityDescriptor, out ulong id);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmFilterDeleteByKey0(nint engineHandle, in Guid key);

    [LibraryImport("fwpuclnt.dll")]
    public static partial uint FwpmFilterGetByKey0(nint engineHandle, in Guid key, out nint filter);

    [LibraryImport("fwpuclnt.dll")]
    public static partial void FwpmFreeMemory0(ref nint memory);
}
