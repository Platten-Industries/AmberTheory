using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using AmberTheory.Core.Models;

namespace AmberTheory.Infrastructure.Windows.Security;

/// <summary>
/// Which templates may be launched with no sockets of their own, and on what measurement.
///
/// Socket denial is a claim a template makes about itself, like network denial before it: the
/// default is the working sensor, and a template is listed here only after it was run both ways and
/// answered the same. The measurement is <c>ambertheory-egress prove</c>, with the shipped filters in the
/// filter engine: each template four times, the untagged token and the tagged one alternating, and a
/// change is a kind of line in both runs of one token and in neither run of the other.
///
/// Each entry carries the SHA-256 of the command that was measured (the executable, a newline, the
/// arguments template). A template whose command has changed since then no longer matches and is
/// launched as it always was, until it is measured again: a proof must not outlive the command it
/// was a proof of. <c>ambertheory-egress claims</c> prints this table from an evidence file.
///
/// Measured 2026-12-04 on build 26300 (<c>src/ambertheory-egress/evidence/windows-egress-filter.json</c>):
/// 38 templates, 35 unchanged, 34 listed. The first measurement, on 2026-11-28, was of these filters
/// under their earlier names. A filter's SID and keys come from its names, so the rename made them
/// other filters and every claim waited on a second measurement. Not listed, and why:
/// <list type="bullet">
/// <item><c>network-proxy-config</c> and <c>sysops-ad-dc-health</c>: changed both times. Read on
/// 2026-11-28, their <c>nslookup</c> sends its own datagram, and answered with a timeout where it had
/// answered "Non-existent domain";</item>
/// <item><c>sysops-time-sync</c>: changed both times. Read on 2026-11-28, <c>w32tm</c> sends its own,
/// and every live sample became a timeout;</item>
/// <item><c>net-dns-audit</c>: unchanged on 2026-12-04 and flagged on 2026-11-28, when its
/// <c>netstat</c> listed another process's connection attempts that happened to be in flight during
/// both tagged runs. Its answer is a picture of the machine's connections and moves with them, so a
/// claim for it could not be held steady by a test. Left out for that reason, not because the tag
/// changed it: which verdict it gets depends on what else the machine was doing during the four
/// runs.</item>
/// </list>
/// What a listed template still has is everything a filter cannot see: a name resolved through the
/// DNS Client service, an echo the kernel sends, a request WMI makes. See
/// <see cref="WindowsEgressFilter"/>.
/// </summary>
public static class WindowsEgressPolicy
{
    /// <summary>Template id, and the SHA-256 of the command that was measured.</summary>
    public static IReadOnlyDictionary<string, string> SocketDenialMeasuredHarmless { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["campus-dns-cache-hygiene"] = "bea61a77bc92dd5851dd69fd15b7a2334e5f1f588ac64120b3e0d17a39bcecdc",
            ["campus-lab-image-drift"] = "86f81f3e8fe379fda934b4dfa3e8d401cc18471ec39ead428c2b4daed05d7101",
            ["campus-print-queue-triage"] = "f978b6cc2170c7676adcb0a747686e5087034d0e03ec13a86b5c5107cb132a3e",
            ["campus-subnet-latency-sweep"] = "b7a006c15099eb6bfc9211264fa2eedb7e12891740daeeeeed5ee03d175dde0b",
            ["campus-switchport-neighbor"] = "2255661a54b690105039f5f80c6aad481df6ab0a23e2e8a4c06b5f6d50e9ca1e",
            ["campus-user-profile-health"] = "3a71db31df2fb6e301581cd1263e70e68d8d2c7eeda170033b96c0a839117eab",
            ["compliance-audit-policy"] = "f4a7d2a175b7c3049b9c2e9a6bfbc0fd3bb746d212a7a679d9f523b2d5099a3a",
            ["compliance-powershell-logging"] = "2d79d8936716671c0820e6ef112e310f9809edadb577e27e55eb11f8f450d73a",
            ["endpoint-applocker-wdac"] = "e48c8e51542f6546f4a70bd6993bf833ce5833927a9ebbbbfe8d97498f997ed7",
            ["endpoint-credential-guard"] = "83b83a57579536b8a03a95014828fab0df71ac62745b87ba2a1f69b939ea9c4b",
            ["endpoint-firewall-audit"] = "fbdd555c021df3bd206f3ef5def7f8c1ddc5ca560cc2f9ecce853e0b07286067",
            ["endpoint-persistence-audit"] = "9344fb393a5e2f38bcef9705187b1c59ea1ea3f08fb63a57ba18a10dad9e9ca2",
            ["endpoint-usb-device-control"] = "d6138258867be87418f3b5ece5a973c97fffccf9497c164bdc8af8c8421ee2c3",
            ["identity-ad-group-hygiene"] = "914c9eb278802d53da011901795ae600dcb094e1b8f9afd72ec929d96ad44873",
            ["identity-auth-posture"] = "97c4b7e2dbe8b038ffd15a4fe591f18a5d2078fe325a1aa1153f6389d2ec04dc",
            ["identity-entra-hybrid-join"] = "8ea20fed866d9322d5acab3e862b44922428a9437d00e7b0dc418de9a42ce459",
            ["identity-kerberos-spn"] = "a2a4607e2928d7a480ab158964aa311ee31161c9bf8b832a77f8364620702001",
            ["identity-local-admin-drift"] = "fe4bffe1f49eed779ada64336b594b53484b1972ef9c775cd527b3b5b78eb027",
            ["network-adapter-dhcp"] = "5ec38274b62a383996a8904923ab3ee25a97ebff986fa52c072467db87e57f23",
            ["network-path-mtu-route"] = "ab6f2c0c35a7c6a7a8e54afcce7ad2d5814e49b3736967ddb17b679dffd16b58",
            ["network-port-exhaustion"] = "6a5afd3b98b68c523b8fe3db03d8f242dc40c8be398d8af792792571dbc839b0",
            ["network-smb-posture"] = "7be4c37440a23f8f2a6af3b005d0ff99e6331c93e17ebae9a1b1366672fdca33",
            ["network-wifi-8021x"] = "ce4ad3d0404ae499fe1d8ff64d8308f906215d769028a944375b835f95c4b5a3",
            ["secops-defender-status"] = "09f83fab44fbac80f830a430c329669ed16b27d052381239d3f2ce6b9b6d2bdf",
            ["secops-ir-triage-snapshot"] = "42ff53745f962d3300bde8a88bd4a80be122880853ed51a254d645e9467d4fa0",
            ["secops-process-scan"] = "fd299c1c0fc378cf4fada918d0811a639013ca9ffec00712e71a9038d95db191",
            ["sysops-boot-performance"] = "e503345e99b60424395e4fec66db9348ba4cccc58ffbe6f4123a23b2a3a084ef",
            ["sysops-disk-space"] = "8b40cbf6c33a2e1fb9ad6974762f9e24febbb91b9e5551a9344e132deeb61b72",
            ["sysops-event-triage"] = "008663c69646de8eea9288c9ffecaaf60e83faff4de51c9818b32efc5e786a4e",
            ["sysops-memory-pressure"] = "0581714fbba932ad0dc6d7d9380289b583c5d95c57e17b7e05ef1419d288e3cd",
            ["sysops-patch-compliance"] = "b2d4987b9cd253f984d1710dc6683483d1ca6c2b65de5fb2f0a3b8eae74fdd49",
            ["sysops-service-failures"] = "c68071b87936b3353c09c79f6501a79d90708d1ba29f9d7c1c4f793d818f0950",
            ["sysops-software-inventory"] = "d4046857cf676a191cbf75165ecbaf738c942f48305a24d82df5572c59e49c22",
            ["web-autonomous-site-deploy"] = "80b232487c5cee92c5e538fcb42d147f3528550e9023d2e18882d298483cdd55",
        };

    /// <summary>What a measurement is a measurement of: the executable and the shape of its arguments.</summary>
    public static string CommandSha256(SingleToolTemplate template) => Convert.ToHexString(SHA256.HashData(
        Encoding.UTF8.GetBytes(template.Tool.ExecutablePath + "\n" + template.Tool.ArgumentsTemplate))).ToLowerInvariant();

    /// <summary>
    /// True for a Windows template that is listed, whose command is still the one that was measured,
    /// that runs under a restricted token (the tag lives on one), and that the AppContainer is not
    /// applied to. A template whose own tool needs the network is never one of these.
    /// </summary>
    public static bool MayDenySockets(SingleToolTemplate template) =>
        template.Tool.Substrate == ToolSubstrate.Windows
        && template.Tool.RequiresRestrictedToken
        && !template.EgressRule.ToolProcessNeedsNetwork
        && template.ToolNeedsLocalSubsystems
        && SocketDenialMeasuredHarmless.TryGetValue(template.TemplateId, out string? measured)
        && string.Equals(measured, CommandSha256(template), StringComparison.Ordinal);
}
