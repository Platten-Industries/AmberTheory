using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using AmberTheory.Infrastructure.Windows.Native;

namespace AmberTheory.Infrastructure.Windows.Security;

/// <summary>Whether the filters are in the filter engine, asked of the engine by key.</summary>
public enum EgressFilterPresence
{
    /// <summary>None of them: the filter was never installed here, or an administrator removed it.</summary>
    Absent,

    /// <summary>Every one of them.</summary>
    Present,

    /// <summary>Some and not others. Nothing AmberTheory does leaves this; a launch that needs the filter refuses.</summary>
    Partial,

    /// <summary>The engine could not be asked.</summary>
    Unknown,
}

/// <summary>What the engine answered, and the one line of it a run record keeps.</summary>
public sealed record EgressFilterReadback(EgressFilterPresence State, int Found, int Expected, string Description);

/// <summary>One filter: where it sits, what it does, and the descriptor its condition checks a caller against.</summary>
public sealed record EgressFilterRule(Guid Key, string Name, string Layer, Guid LayerKey, byte Weight, bool Blocks, string Sddl);

/// <summary>The filter engine refused something, with the code it gave.</summary>
public sealed class EgressFilterException : Exception
{
    public uint Code { get; }

    public EgressFilterException(string message, uint code) : base(message) => Code = code;
}

/// <summary>
/// Socket denial for a tool that the AppContainer would blind.
///
/// It is a set of Windows Filtering Platform filters, installed once by an administrator and keyed on
/// <see cref="WorkloadSids.EgressNone"/>. A tool whose token carries that SID is refused every
/// connect, listen and accept, over IPv4 and IPv6, loopback included; nothing else on the machine is
/// touched. Measured under an administrator on 2026-11-28, build 26300, with these descriptors' shape:
/// a tagged tool lost TCP, UDP, loopback and <c>listen</c>, the untagged token lost nothing, and the
/// engine reported each drop with the program and the destination.
///
/// **It is a socket control and not network denial.** Measured the same day, with the filters in:
/// <list type="bullet">
/// <item>the tool still resolved a name, and the name was in the DNS Client service's cache. The
/// service sends the query, and the RPC runtime does not consult the filter engine for a local call;</item>
/// <item><c>ping</c> still reached its target. The kernel sends the echo, not the tool;</item>
/// <item>WMI still reached out on the tool's behalf.</item>
/// </list>
/// No filter, token shape or driver callout closes the first two, because none of them sees who
/// asked. So this never replaces the AppContainer where the container can be used.
///
/// The shape. A filter's condition on the user is an access check of the caller's token against a
/// security descriptor, and a restricting SID can only subtract from such a check. "Carries the SID"
/// therefore cannot be written as a grant. In each layer there are two filters:
/// <list type="number">
/// <item>weight 15, PERMIT, for a token that does <em>not</em> carry the SID: a descriptor that denies
/// the SID and then allows every kind of token there is;</item>
/// <item>weight 13, BLOCK, for what is left - and only if it is a token of an ordinary account that
/// has Everyone or the SID in its restricting set. SYSTEM and the two service accounts are denied a
/// match outright, so no accident with these filters can take the machine's own services offline.</item>
/// </list>
/// The pair is added and removed in one transaction. Removing the first filter of a pair alone would
/// leave a block that matches every user's token; nothing here does that, and
/// <see cref="ReadBack"/> names the state if something else did.
/// </summary>
public static class WindowsEgressFilter
{
    public const string ProviderName = "AmberTheory egress filter";

    public static readonly Guid ProviderKey = KeyFor("AmberTheory.WFP.PROVIDER");
    public static readonly Guid SubLayerKey = KeyFor("AmberTheory.WFP.SUBLAYER.EGRESS.NONE");

    // FWPM_CONDITION_ALE_USER_ID and the six authorization layers, from fwpmu.h.
    private static readonly Guid ConditionUserId = new("af043a0a-b34d-4f86-979c-c90371af6e66");

    private static readonly (string Name, Guid Key)[] Layers =
    {
        ("connect-v4", new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82")),
        ("connect-v6", new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")),
        ("accept-v4", new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650")),
        ("accept-v6", new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f")),
        ("listen-v4", new Guid("88bb5dad-76d7-4227-9c71-df0a3ed7be7e")),
        ("listen-v6", new Guid("7ac9de24-17dd-4814-b4bd-a9fbc95a321b")),
    };

    private const byte PermitWeight = 15;
    private const byte BlockWeight = 13;

    /// <summary>
    /// Granted to every token that does not carry <paramref name="sid"/>: the SID is denied first, then
    /// Everyone, the two AppContainer groups, RESTRICTED, ANONYMOUS, WRITE RESTRICTED and the null SID
    /// are allowed, which between them cover the second pass of the restricted tokens other software
    /// makes for its own sandboxes.
    /// </summary>
    public static string PermitSddl(SecurityIdentifier sid) =>
        $"O:SYG:SYD:(D;;CC;;;{sid.Value})(A;;CC;;;WD)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)(A;;CC;;;RC)(A;;CC;;;AN)(A;;CC;;;S-1-5-33)(A;;CC;;;S-1-0-0)";

    /// <summary>
    /// Granted to a token of an ordinary account whose second pass, if it has one, passes through
    /// Everyone or <paramref name="sid"/>. Never to SYSTEM, LOCAL SERVICE or NETWORK SERVICE.
    /// </summary>
    public static string BlockSddl(SecurityIdentifier sid) =>
        $"O:SYG:SYD:(D;;CC;;;SY)(D;;CC;;;LS)(D;;CC;;;NS)(A;;CC;;;WD)(A;;CC;;;{sid.Value})";

    /// <summary>
    /// Whether these filters block this very token: true only when the permit does not match it and
    /// the block does. It is Windows' own access check, made in user mode against the two descriptors
    /// every filter pair carries, for the one right the filter engine asks a descriptor for.
    ///
    /// The filters being installed does not settle it. The block is denied a match on SYSTEM, LOCAL
    /// SERVICE and NETWORK SERVICE on purpose, so that a persistent filter of ours can never take the
    /// operating system's own services off the network. A host running as one of them hands its tools
    /// a token the block does not match: they would keep their sockets under filters that read back
    /// as present. So the launcher asks about the token it is about to start the tool with, and this
    /// answers for any account or token shape rather than for a list of the ones thought of.
    /// </summary>
    public static bool WouldBlock(SafeAccessTokenHandle primaryToken) =>
        WouldBlock(primaryToken, PermitSddl(WorkloadSids.EgressNone), BlockSddl(WorkloadSids.EgressNone));

    /// <summary>The same question of any permit and block descriptor.</summary>
    public static bool WouldBlock(SafeAccessTokenHandle primaryToken, string permitSddl, string blockSddl)
    {
        var attributes = new Win32Interop.SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf<Win32Interop.SECURITY_ATTRIBUTES>() };
        // AccessCheck takes an impersonation token and no other kind.
        if (!Win32Interop.DuplicateTokenEx(primaryToken, Win32Interop.TOKEN_QUERY, ref attributes, 2, 2, out SafeAccessTokenHandle copy))
        {
            int error = Marshal.GetLastWin32Error();
            copy.Dispose();
            throw new Win32Exception(error, "Failed to copy the tool's token for the filter's access check.");
        }

        using (copy)
        {
            return !Matches(copy, permitSddl) && Matches(copy, blockSddl);
        }
    }

    private static bool Matches(SafeAccessTokenHandle impersonationToken, string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        byte[] descriptor = new byte[raw.BinaryLength];
        raw.GetBinaryForm(descriptor, 0);

        // SDDL spells FWP_ACTRL_MATCH_FILTER as CC, the first specific right; nothing generic is asked.
        var mapping = new Win32Interop.GENERIC_MAPPING { GenericRead = 0x1, GenericWrite = 0x2, GenericExecute = 0x4, GenericAll = 0x7 };
        uint length = 256;
        IntPtr privileges = Marshal.AllocHGlobal((int)length);
        try
        {
            if (!Win32Interop.AccessCheck(descriptor, impersonationToken, 0x1, ref mapping, privileges, ref length, out _, out bool granted))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "The access check against a filter's descriptor failed.");
            }

            return granted;
        }
        finally
        {
            Marshal.FreeHGlobal(privileges);
        }
    }

    /// <summary>The twelve filters: a permit and a block in each of six layers.</summary>
    public static IReadOnlyList<EgressFilterRule> Rules { get; } = Layers.SelectMany(layer => new[]
    {
        new EgressFilterRule(KeyFor($"AmberTheory.EGRESS.NONE/{layer.Name}/permit-untagged"), $"none/{layer.Name}/permit-untagged",
            layer.Name, layer.Key, PermitWeight, Blocks: false, PermitSddl(WorkloadSids.EgressNone)),
        new EgressFilterRule(KeyFor($"AmberTheory.EGRESS.NONE/{layer.Name}/block"), $"none/{layer.Name}/block",
            layer.Name, layer.Key, BlockWeight, Blocks: true, BlockSddl(WorkloadSids.EgressNone)),
    }).ToList();

    /// <summary>
    /// A hash of everything that defines the filters. A measurement names it, so a proof of one set
    /// of filters cannot be read as a proof of another.
    /// </summary>
    public static string SpecificationSha256 { get; } = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
        string.Join('\n', new[] { $"provider|{ProviderKey:D}", $"sublayer|{SubLayerKey:D}" }.Concat(
            Rules.Select(r => $"{r.Key:D}|{r.Name}|{r.LayerKey:D}|{r.Weight}|{(r.Blocks ? "block" : "permit")}|{r.Sddl}")))))).ToLowerInvariant();

    /// <summary>
    /// Asks the engine for each filter by key. No administrator is needed: a key the engine does not
    /// hold answers "not found", and one it holds answers either with the filter or with "access
    /// denied", which is still an answer about whether it is there (measured 2026-11-28, unelevated).
    /// </summary>
    public static EgressFilterReadback ReadBack()
    {
        uint opened = Win32Interop.FwpmEngineOpen0(0, Win32Interop.RPC_C_AUTHN_DEFAULT, 0, 0, out nint engine);
        if (opened != 0)
        {
            return new EgressFilterReadback(EgressFilterPresence.Unknown, 0, Rules.Count,
                $"egress-filter:unreadable (the filter engine did not open: 0x{opened:X8})");
        }

        try
        {
            int found = 0;
            foreach (var rule in Rules)
            {
                uint rc = Win32Interop.FwpmFilterGetByKey0(engine, rule.Key, out nint filter);
                if (filter != 0)
                {
                    Win32Interop.FwpmFreeMemory0(ref filter);
                }

                switch (rc)
                {
                    case 0:
                    case Win32Interop.ERROR_ACCESS_DENIED:
                        found++;
                        break;
                    case Win32Interop.FWP_E_FILTER_NOT_FOUND:
                        break;
                    default:
                        return new EgressFilterReadback(EgressFilterPresence.Unknown, found, Rules.Count,
                            $"egress-filter:unreadable ({rule.Name}: 0x{rc:X8})");
                }
            }

            string spec = SpecificationSha256[..12];
            return found == Rules.Count
                ? new EgressFilterReadback(EgressFilterPresence.Present, found, Rules.Count,
                    $"egress-filter:sockets-denied ({found} of {Rules.Count} filters present, spec {spec})")
                : found == 0
                    ? new EgressFilterReadback(EgressFilterPresence.Absent, 0, Rules.Count, "egress-filter:not-installed")
                    : new EgressFilterReadback(EgressFilterPresence.Partial, found, Rules.Count,
                        $"egress-filter:INCOMPLETE ({found} of {Rules.Count} filters present, spec {spec})");
        }
        finally
        {
            Win32Interop.FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Adds the provider, the sublayer and the twelve filters, all persistent, in one transaction;
    /// whatever of them was there before is replaced in the same transaction. Needs an administrator.
    /// </summary>
    public static EgressFilterReadback Install()
    {
        InTransaction("install", (engine, memory) =>
        {
            DeleteAll(engine);

            var provider = new Win32Interop.FWPM_PROVIDER0
            {
                providerKey = ProviderKey,
                displayData = new Win32Interop.FWPM_DISPLAY_DATA0
                {
                    name = memory.Text(ProviderName),
                    description = memory.Text("Denies sockets to a AmberTheory tool whose token carries the egress SID."),
                },
                flags = Win32Interop.FWPM_PROVIDER_FLAG_PERSISTENT,
            };
            Check(Win32Interop.FwpmProviderAdd0(engine, ref provider, 0), "add the provider");

            nint providerKey = memory.Copy(ProviderKey);
            var subLayer = new Win32Interop.FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                displayData = new Win32Interop.FWPM_DISPLAY_DATA0 { name = memory.Text("AmberTheory egress: none") },
                flags = Win32Interop.FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey = providerKey,
                weight = 0x4000,
            };
            Check(Win32Interop.FwpmSubLayerAdd0(engine, ref subLayer, 0), "add the sublayer");

            foreach (var rule in Rules)
            {
                var descriptor = new RawSecurityDescriptor(rule.Sddl);
                byte[] bytes = new byte[descriptor.BinaryLength];
                descriptor.GetBinaryForm(bytes, 0);
                nint blob = memory.Copy(new Win32Interop.FWP_BYTE_BLOB { size = (uint)bytes.Length, data = memory.Bytes(bytes) });
                nint condition = memory.Copy(new Win32Interop.FWPM_FILTER_CONDITION0
                {
                    fieldKey = ConditionUserId,
                    matchType = Win32Interop.FWP_MATCH_EQUAL,
                    conditionValue = new Win32Interop.FWP_VALUE0 { type = Win32Interop.FWP_SECURITY_DESCRIPTOR_TYPE, value = blob },
                });

                var filter = new Win32Interop.FWPM_FILTER0
                {
                    filterKey = rule.Key,
                    displayData = new Win32Interop.FWPM_DISPLAY_DATA0 { name = memory.Text("AmberTheory " + rule.Name) },
                    flags = Win32Interop.FWPM_FILTER_FLAG_PERSISTENT,
                    providerKey = providerKey,
                    layerKey = rule.LayerKey,
                    subLayerKey = SubLayerKey,
                    weight = new Win32Interop.FWP_VALUE0 { type = Win32Interop.FWP_UINT8, value = rule.Weight },
                    numFilterConditions = 1,
                    filterCondition = condition,
                    action = new Win32Interop.FWPM_ACTION0 { type = rule.Blocks ? Win32Interop.FWP_ACTION_BLOCK : Win32Interop.FWP_ACTION_PERMIT },
                };
                Check(Win32Interop.FwpmFilterAdd0(engine, ref filter, 0, out _), $"add the filter {rule.Name}");
            }
        });

        // The guard. The process that installs is an administrator's, and its token carries no SID
        // of ours: it is exactly what the permit must match. If it cannot dial a listener of its
        // own, every program on the machine is in the same position, and these filters persist
        // across a reboot - so they come out again before anything else happens.
        if (!AnUntaggedTokenStillConnects())
        {
            InTransaction("remove", (engine, _) => DeleteAll(engine));
            throw new EgressFilterException(
                "With the filters installed, this process - whose token carries no egress SID - could not open a loopback " +
                "connection, so the permit rule is not matching untagged tokens. The filters were removed again.", 0);
        }

        return ReadBack();
    }

    private static bool AnUntaggedTokenStillConnects()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            listener.Start();
            using var client = new TcpClient();
            return client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port).Wait(TimeSpan.FromSeconds(3))
                   && client.Connected;
        }
        catch (Exception ex) when (ex is SocketException or AggregateException or InvalidOperationException)
        {
            return false;
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>Removes the twelve filters, the sublayer and the provider in one transaction. Needs an administrator.</summary>
    public static EgressFilterReadback Remove()
    {
        InTransaction("remove", (engine, _) => DeleteAll(engine));
        return ReadBack();
    }

    private static void DeleteAll(nint engine)
    {
        foreach (var rule in Rules)
        {
            Check(Win32Interop.FwpmFilterDeleteByKey0(engine, rule.Key), $"remove the filter {rule.Name}", Win32Interop.FWP_E_FILTER_NOT_FOUND);
        }

        Check(Win32Interop.FwpmSubLayerDeleteByKey0(engine, SubLayerKey), "remove the sublayer", Win32Interop.FWP_E_SUBLAYER_NOT_FOUND);
        Check(Win32Interop.FwpmProviderDeleteByKey0(engine, ProviderKey), "remove the provider", Win32Interop.FWP_E_PROVIDER_NOT_FOUND);
    }

    private static void InTransaction(string what, Action<nint, NativeMemory> work)
    {
        uint opened = Win32Interop.FwpmEngineOpen0(0, Win32Interop.RPC_C_AUTHN_DEFAULT, 0, 0, out nint engine);
        if (opened != 0)
        {
            throw new EgressFilterException($"Cannot {what} the egress filter: the filter engine did not open (0x{opened:X8}).", opened);
        }

        using var memory = new NativeMemory();
        try
        {
            uint begun = Win32Interop.FwpmTransactionBegin0(engine, 0);
            if (begun == Win32Interop.ERROR_ACCESS_DENIED)
            {
                throw new EgressFilterException(
                    $"Cannot {what} the egress filter from this process: changing the filter engine needs an administrator. Nothing was changed.", begun);
            }

            Check(begun, "begin a transaction");
            try
            {
                work(engine, memory);
                Check(Win32Interop.FwpmTransactionCommit0(engine), "commit the transaction");
            }
            catch
            {
                // All of it or none of it: a block left without its permit would match every user.
                Win32Interop.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            Win32Interop.FwpmEngineClose0(engine);
        }
    }

    private static void Check(uint code, string step, uint alsoFine = 0)
    {
        if (code != 0 && code != alsoFine)
        {
            throw new EgressFilterException($"The filter engine refused to {step} (0x{code:X8}). Nothing was changed.", code);
        }
    }

    /// <summary>Stable across machines and builds: the first sixteen bytes of SHA-256 over the name.</summary>
    private static Guid KeyFor(string name) => new(SHA256.HashData(Encoding.UTF8.GetBytes(name)).AsSpan(0, 16));

    /// <summary>Unmanaged copies the engine reads during a call, all released together.</summary>
    private sealed class NativeMemory : IDisposable
    {
        private readonly List<nint> _owned = new();

        public nint Text(string value) => Keep(Marshal.StringToHGlobalUni(value));

        public nint Bytes(byte[] value)
        {
            nint buffer = Keep(Marshal.AllocHGlobal(value.Length));
            Marshal.Copy(value, 0, buffer, value.Length);
            return buffer;
        }

        public nint Copy<T>(T value) where T : struct
        {
            nint buffer = Keep(Marshal.AllocHGlobal(Marshal.SizeOf<T>()));
            Marshal.StructureToPtr(value, buffer, fDeleteOld: false);
            return buffer;
        }

        private nint Keep(nint buffer)
        {
            _owned.Add(buffer);
            return buffer;
        }

        public void Dispose()
        {
            foreach (nint buffer in _owned)
            {
                Marshal.FreeHGlobal(buffer);
            }

            _owned.Clear();
        }
    }
}
