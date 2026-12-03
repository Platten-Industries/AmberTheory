using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using AmberTheory.Core.Interfaces;
using AmberTheory.Infrastructure.Windows.Native;

namespace AmberTheory.Infrastructure.Windows.Security;

public sealed class RestrictedTokenProvider : IRestrictedTokenProvider
{
    /// <summary>The token every tool has had: reduced, and carrying no SID of AmberTheory's.</summary>
    public RestrictedTokenProvider()
    {
    }

    /// <summary>
    /// The same reduced token, tagged: it also carries the class SID, this mission's SID and, where
    /// the identity asks for it, the egress SID a filter is keyed on. See <see cref="WorkloadSids"/>.
    /// </summary>
    public RestrictedTokenProvider(WorkloadIdentity identity) => Identity = identity;

    /// <summary>Null for the untagged token.</summary>
    public WorkloadIdentity? Identity { get; }

    public SafeAccessTokenHandle CreateLowPrivilegeToken()
    {
        using var self = global::System.Diagnostics.Process.GetCurrentProcess();
        IntPtr currentProcess = self.Handle;

        // Every token below is owned by a SafeHandle from the moment the kernel returns it, so the
        // several throw sites in this method can no longer strand one. Only the primary token
        // escapes - deliberately, to the caller, which the interface now says in the type.
        if (!Win32Interop.OpenProcessToken(
            currentProcess,
            Win32Interop.TOKEN_DUPLICATE | Win32Interop.TOKEN_ASSIGN_PRIMARY | Win32Interop.TOKEN_QUERY | Win32Interop.TOKEN_ADJUST_DEFAULT,
            out SafeAccessTokenHandle currentToken))
        {
            currentToken.Dispose();
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open current process token.");
        }

        using var ownedCurrentToken = currentToken;

        // CreateRestrictedToken with DISABLE_MAX_PRIVILEGE strips every privilege except
        // SeChangeNotifyPrivilege, but it does NOT touch group SIDs or the integrity level. Two
        // further steps are therefore required to actually reduce authority, and both were missing
        // before: (1) mark the Administrators group deny-only via SidsToDisable, so an elevated
        // operator's admin membership cannot authorize the sensor tool; (2) lower the token's
        // integrity to Medium. Without these the "stripped Admin SIDs (S-1-5-32-544)" property the
        // catalog advertises is not real - the tool would keep admin group authority and High
        // integrity while only its privileges were dropped.
        IntPtr adminSid = IntPtr.Zero;
        IntPtr sidsToDisable = IntPtr.Zero;
        IntPtr sidsToRestrict = IntPtr.Zero;
        var restrictingSids = new List<IntPtr>();
        try
        {
            // Empty for the untagged token, which then has no second pass at all - as before.
            if (Identity is not null)
            {
                int entry = Marshal.SizeOf<Win32Interop.SID_AND_ATTRIBUTES>();
                var restricting = RestrictingSidsFor(currentToken, Identity);
                sidsToRestrict = Marshal.AllocHGlobal(entry * restricting.Count);
                foreach (var sid in restricting)
                {
                    IntPtr native = MarshalSid(sid);
                    Marshal.StructureToPtr(
                        new Win32Interop.SID_AND_ATTRIBUTES { Sid = native, Attributes = 0 },
                        sidsToRestrict + restrictingSids.Count * entry, false);
                    restrictingSids.Add(native);
                }
            }

            adminSid = MarshalSid(Administrators);
            sidsToDisable = Marshal.AllocHGlobal(Marshal.SizeOf<Win32Interop.SID_AND_ATTRIBUTES>());
            Marshal.StructureToPtr(
                new Win32Interop.SID_AND_ATTRIBUTES { Sid = adminSid, Attributes = 0 },
                sidsToDisable, false);

            if (!Win32Interop.CreateRestrictedToken(
                currentToken,
                Win32Interop.DISABLE_MAX_PRIVILEGE,
                1, sidsToDisable,   // Administrators -> USE_FOR_DENY_ONLY
                0, IntPtr.Zero,
                // Plain restricting SIDs, never WRITE_RESTRICTED: under that flag a read skips the
                // second pass, and the filter engine does not match the token (measured 2026-11-28).
                (uint)restrictingSids.Count, sidsToRestrict,
                out SafeAccessTokenHandle restrictedToken))
            {
                restrictedToken.Dispose();
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create restricted token.");
            }

            try
            {
                // Drop integrity on the restricted token before duplicating it, so the primary
                // token (and the process launched from it) inherits Medium integrity.
                LowerIntegrityToMedium(restrictedToken);

                // And let the child open what it creates - its own process first. From an elevated
                // console it could not, and never started: see GiveTheUserWhatItCreates.
                GiveTheUserWhatItCreates(restrictedToken);

                // bInheritHandle = 0, deliberately. CreateProcessAsUserW consumes this handle in the
                // PARENT, so nothing needs it to be inheritable - and the launcher passes
                // bInheritHandles: true, which means an inheritable token handle would be handed to
                // the sandboxed child itself. Giving a confined process a TOKEN_ALL_ACCESS handle to
                // its own token is authority the sandbox never intended to grant.
                var sa = new Win32Interop.SECURITY_ATTRIBUTES
                {
                    nLength = Marshal.SizeOf<Win32Interop.SECURITY_ATTRIBUTES>(),
                    bInheritHandle = 0
                };

                // Duplicate as a primary token for CreateProcessAsUser
                if (!Win32Interop.DuplicateTokenEx(
                    restrictedToken,
                    Win32Interop.TOKEN_ALL_ACCESS,
                    ref sa,
                    2, // SecurityImpersonation
                    1, // TokenPrimary
                    out SafeAccessTokenHandle primaryToken))
                {
                    primaryToken.Dispose();
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to duplicate restricted primary token.");
                }

                return primaryToken;
            }
            finally
            {
                restrictedToken.Dispose();
            }
        }
        finally
        {
            // adminSid backs the SID_AND_ATTRIBUTES read by CreateRestrictedToken above, so it is
            // only safe to free here, after that call has returned.
            if (sidsToDisable != IntPtr.Zero) Marshal.FreeHGlobal(sidsToDisable);
            if (adminSid != IntPtr.Zero) Marshal.FreeHGlobal(adminSid);
            if (sidsToRestrict != IntPtr.Zero) Marshal.FreeHGlobal(sidsToRestrict);
            foreach (IntPtr sid in restrictingSids) Marshal.FreeHGlobal(sid);
        }
    }

    // Medium is the standard-user integrity level (S-1-16-8192). You can lower integrity but never
    // raise it, so on an already-standard host this is a no-op rather than an error; on an elevated
    // host it removes the High integrity the operator would otherwise hand to the tool.
    private static void LowerIntegrityToMedium(SafeAccessTokenHandle token)
    {
        IntPtr integritySid = IntPtr.Zero;
        IntPtr labelPtr = IntPtr.Zero;
        try
        {
            integritySid = MarshalSid(new SecurityIdentifier("S-1-16-8192"));
            var label = new Win32Interop.TOKEN_MANDATORY_LABEL
            {
                Label = new Win32Interop.SID_AND_ATTRIBUTES
                {
                    Sid = integritySid,
                    Attributes = Win32Interop.SE_GROUP_INTEGRITY
                }
            };
            labelPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Win32Interop.TOKEN_MANDATORY_LABEL>());
            Marshal.StructureToPtr(label, labelPtr, false);

            if (!Win32Interop.SetTokenInformation(
                token,
                Win32Interop.TokenIntegrityLevel,
                labelPtr,
                (uint)Marshal.SizeOf<Win32Interop.TOKEN_MANDATORY_LABEL>()))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to lower restricted token integrity to Medium.");
            }
        }
        finally
        {
            if (labelPtr != IntPtr.Zero) Marshal.FreeHGlobal(labelPtr);
            if (integritySid != IntPtr.Zero) Marshal.FreeHGlobal(integritySid);
        }
    }

    /// <summary>
    /// The default DACL and owner a non-elevated token already hands out: the user in full, and SYSTEM.
    ///
    /// An elevated administrator's token gives everything it creates a DACL naming Administrators and
    /// SYSTEM, not the user, and makes Administrators the owner. The restricted token kept both while
    /// marking Administrators deny-only above, so a child launched from an elevated console could not
    /// open its own process and died in DLL initialisation (0xC0000142). Seven tests failed exactly that
    /// way from an elevated PowerShell on 2026-09-18 - in the configuration this privilege drop exists for.
    /// </summary>
    private static void GiveTheUserWhatItCreates(SafeAccessTokenHandle token)
    {
        SecurityIdentifier user = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("This process's token names no user to grant.");

        var dacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 2);
        dacl.AddAccess(AccessControlType.Allow, user, GenericAll, InheritanceFlags.None, PropagationFlags.None);
        dacl.AddAccess(AccessControlType.Allow, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            GenericAll, InheritanceFlags.None, PropagationFlags.None);
        byte[] acl = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(acl, 0);

        IntPtr aclBuffer = Marshal.AllocHGlobal(acl.Length);
        IntPtr owner = MarshalSid(user);
        // TOKEN_DEFAULT_DACL and TOKEN_OWNER are each a structure holding one pointer.
        IntPtr pointer = Marshal.AllocHGlobal(IntPtr.Size);
        try
        {
            Marshal.Copy(acl, 0, aclBuffer, acl.Length);
            Marshal.WriteIntPtr(pointer, aclBuffer);
            if (!Win32Interop.SetTokenInformation(token, Win32Interop.TokenDefaultDacl, pointer, (uint)IntPtr.Size))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to give the restricted token a default DACL naming its user.");
            }

            Marshal.WriteIntPtr(pointer, owner);
            if (!Win32Interop.SetTokenInformation(token, Win32Interop.TokenOwner, pointer, (uint)IntPtr.Size))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to make the restricted token's user the owner of what it creates.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pointer);
            Marshal.FreeHGlobal(owner);
            Marshal.FreeHGlobal(aclBuffer);
        }
    }

    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>
    /// The restricting set of a tagged token: the user and every group the token already has enabled,
    /// then AmberTheory's own SIDs.
    ///
    /// The first part is what keeps the tool's work unchanged. A token with any restricting SID is
    /// checked twice, and the second pass grants only through that set; with the token's own user and
    /// groups in it, the second pass grants exactly what the first does. Leaving the user out closed
    /// the operator's profile and cost 18 of 46 templates their answer (WMI refuses the caller);
    /// leaving out Users or Everyone stopped the tool starting at all. Measured 2026-11-28.
    ///
    /// Administrators is not copied across: it is deny-only in the token, and a deny-only group has
    /// no business granting in the second pass what it cannot grant in the first.
    /// </summary>
    private static List<SecurityIdentifier> RestrictingSidsFor(SafeAccessTokenHandle current, WorkloadIdentity identity)
    {
        var set = new List<SecurityIdentifier> { ReadSidAt(current, Win32Interop.TokenUser, offset: 0) };

        IntPtr groups = ReadTokenInformation(current, Win32Interop.TokenGroups);
        try
        {
            // TOKEN_GROUPS: a DWORD count, then SID_AND_ATTRIBUTES entries aligned to a pointer.
            int count = Marshal.ReadInt32(groups);
            int size = Marshal.SizeOf<Win32Interop.SID_AND_ATTRIBUTES>();
            for (int i = 0; i < count; i++)
            {
                var group = Marshal.PtrToStructure<Win32Interop.SID_AND_ATTRIBUTES>(groups + IntPtr.Size + i * size);
                bool grants = (group.Attributes & Win32Interop.SE_GROUP_ENABLED) != 0
                              && (group.Attributes & (Win32Interop.SE_GROUP_USE_FOR_DENY_ONLY | Win32Interop.SE_GROUP_INTEGRITY)) == 0;
                var sid = new SecurityIdentifier(group.Sid);
                if (grants && sid != Administrators && !set.Contains(sid))
                {
                    set.Add(sid);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(groups);
        }

        set.Add(WorkloadSids.Class);
        set.Add(WorkloadSids.Mission(identity.LeaseId));
        if (identity.Egress == WorkloadEgress.None)
        {
            set.Add(WorkloadSids.EgressNone);
        }

        return set;
    }

    private static SecurityIdentifier ReadSidAt(SafeAccessTokenHandle token, int infoClass, int offset)
    {
        IntPtr buffer = ReadTokenInformation(token, infoClass);
        try
        {
            return new SecurityIdentifier(Marshal.ReadIntPtr(buffer, offset));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // GetTokenInformation reports the size it needs when handed none, then fills a buffer of that size.
    private static IntPtr ReadTokenInformation(SafeAccessTokenHandle token, int infoClass)
    {
        Win32Interop.GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out uint needed);
        if (needed == 0)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"Failed to size token information class {infoClass}.");
        }

        IntPtr buffer = Marshal.AllocHGlobal((int)needed);
        if (!Win32Interop.GetTokenInformation(token, infoClass, buffer, needed, out _))
        {
            int error = Marshal.GetLastWin32Error();
            Marshal.FreeHGlobal(buffer);
            throw new Win32Exception(error, $"Failed to read token information class {infoClass}.");
        }

        return buffer;
    }

    private const int GenericAll = 0x10000000;

    private static IntPtr MarshalSid(SecurityIdentifier sid)
    {
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return ptr;
    }
}
