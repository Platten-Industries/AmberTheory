using System;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace AmberTheory.Infrastructure.Windows.Security;

/// <summary>What a tool's own sockets are allowed, as the SID its token carries.</summary>
public enum WorkloadEgress
{
    /// <summary>No egress SID: nothing is keyed on this token's sockets.</summary>
    Unfiltered = 0,

    /// <summary>
    /// The token carries <see cref="WorkloadSids.EgressNone"/>. Where <see cref="WindowsEgressFilter"/>
    /// is installed, the filter engine refuses this tool every connect, listen and accept.
    /// </summary>
    None = 1,
}

/// <summary>Whose tool this is and what its sockets are allowed: the two things a tagged token says.</summary>
public sealed record WorkloadIdentity(Guid LeaseId, WorkloadEgress Egress = WorkloadEgress.Unfiltered);

/// <summary>
/// The SIDs AmberTheory puts on a tool's token so that something other than AmberTheory can tell the tool apart
/// from everything else the operator runs.
///
/// An unprivileged launcher cannot add a group to a token. What it can add is a restricting SID
/// (<c>CreateRestrictedToken</c>), which the kernel checks in a second pass over every access
/// decision. A restricting SID never grants anything on its own, so nothing here is written as "allow
/// this SID": a rule keyed on one is a deny entry, which the second pass does honour. A filter that
/// must block the tool permits every token that does not carry the SID, and blocks what is left; a
/// directory closed to tools carries a deny entry for the class SID.
///
/// Each SID is derived the way Windows derives a service's (<c>S-1-5-80</c>, SHA-1 of the upper-cased
/// UTF-16 name), so it is the same on every machine and needs no registration. Measured 2026-11-19 to
/// 2026-11-28 on build 26300: with the user and every enabled group also in the restricting set, all
/// 46 Windows templates answered as they do under the untagged token, bar one section of one template
/// on one of three days. <c>WRITE_RESTRICTED</c> must not be used: a read then skips the second pass,
/// and the filter engine does not match such a token at all.
/// </summary>
public static class WorkloadSids
{
    /// <summary>Every tool AmberTheory launches with a tagged token.</summary>
    public static readonly SecurityIdentifier Class = FromName("AmberTheory.WORKLOAD");

    /// <summary>A tool whose own sockets are denied. <see cref="WindowsEgressFilter"/> is keyed on it.</summary>
    public static readonly SecurityIdentifier EgressNone = FromName("AmberTheory.EGRESS.NONE");

    /// <summary>One mission's tools, and no other mission's.</summary>
    public static SecurityIdentifier Mission(Guid missionId) => FromName($"AmberTheory.MISSION.{missionId:N}");

    /// <summary>The SID Windows would give a service of this name.</summary>
    public static SecurityIdentifier FromName(string name)
    {
        byte[] hash = SHA1.HashData(Encoding.Unicode.GetBytes(name.ToUpperInvariant()));
        Span<uint> parts = stackalloc uint[5];
        for (int i = 0; i < 5; i++)
        {
            parts[i] = BitConverter.ToUInt32(hash, i * 4);
        }

        return new SecurityIdentifier($"S-1-5-80-{parts[0]}-{parts[1]}-{parts[2]}-{parts[3]}-{parts[4]}");
    }
}
