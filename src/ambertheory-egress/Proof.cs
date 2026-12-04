using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AmberTheory.Core;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Data.Catalog;
using AmberTheory.Infrastructure.Windows;
using AmberTheory.Infrastructure.Windows.Jails;
using AmberTheory.Infrastructure.Windows.JobObjects;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;

namespace AmberTheoryEgress;

/// <summary>
/// Measures the installed filter with the product's own launcher, and writes what it found.
///
/// Two questions, kept apart because the first has a right answer and the second is a price list:
/// <list type="number">
/// <item>Sockets. The same probe under the untagged token and under one carrying the egress SID.
/// The untagged one must reach, or nothing was measured; the tagged one must not, or the filter
/// failed. What the filter cannot close - a name resolved by the DNS Client service, an echo the
/// kernel sends, a request WMI makes - is probed and recorded beside it, never counted as closed.</item>
/// <item>The work. Every Windows template the AppContainer is not applied to, its own bound command,
/// four times: untagged, tagged, untagged, tagged. A template whose answer reliably changes with the
/// tag cannot claim socket denial; one whose answer does not, can. Nothing is claimed here: this is
/// the measurement a claim would cite.</item>
/// </list>
/// The evidence carries verdicts and counts and no tool output, because what these sensors print is a
/// description of the machine they ran on.
/// </summary>
internal static class Proof
{
    private const string Cmd = @"C:\Windows\System32\cmd.exe";
    private const string PowerShell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const int Yes = 7, No = 9, Broke = 5;

    public static async Task<int> RunAsync(string[] args)
    {
        bool rehearse = args.Contains("--rehearse");
        string rawDirectory = Program.Arg(args, "--raw", "");
        string outPath = Program.Arg(args, "--out", rehearse
            ? Path.Combine(Path.GetTempPath(), "ambertheory-egress-rehearsal.json")
            : DefaultEvidencePath());
        int gate = int.TryParse(Program.Arg(args, "--gate", "3"), out int g) && g > 0 ? g : 3;
        var only = Program.Arg(args, "--only", "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var readback = WindowsEgressFilter.ReadBack();
        if (!rehearse && readback.State != EgressFilterPresence.Present)
        {
            Console.Error.WriteLine($"The filter is not installed here ({readback.Description}), so there is nothing to measure. Nothing was written.");
            return readback.State == EgressFilterPresence.Absent ? 3 : 4;
        }

        // A rehearsal runs every step with a token that carries no egress SID, so the launcher asks
        // the filter engine for nothing and the run measures this program rather than a filter.
        var egress = rehearse ? WorkloadEgress.Unfiltered : WorkloadEgress.None;
        var failures = new List<string>();

        Console.WriteLine($"filter: {readback.Description}{(rehearse ? "  (REHEARSAL: no filter is being measured)" : "")}");
        var (sockets, notClosed, hostReaches) = await ProbesAsync(egress, failures);
        var templates = await TemplatesAsync(egress, only, gate, rawDirectory);
        var selector = await SelectorAsync(rehearse, failures);

        bool controlsHold = hostReaches && sockets.All(s => s!["untagged"]!.GetValue<string>() is "REACHED" or "ACCEPTED");
        bool closed = sockets.All(s => s!["closed"]!.GetValue<bool>());
        string verdict = rehearse ? "REHEARSAL" : !controlsHold ? "UNPROVEN" : closed && failures.Count == 0 ? "PASS" : "FAIL";
        if (!controlsHold)
        {
            failures.Add("a probe did not reach under the untagged token, so its refusal under the tagged one proves nothing");
        }

        int unchanged = templates.Count(t => t!["verdict"]!.GetValue<string>() == "unchanged");
        var evidence = new JsonObject
        {
            ["schema"] = 2,
            ["verdict"] = verdict,
            ["recorded_utc"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["subject"] = "socket denial by SID on Windows: a tool whose token carries the egress SID, against the same tool without it",
            ["os_version"] = Environment.OSVersion.Version.ToString(),
            ["elevated"] = Program.IsElevated(),
            ["egress_sid"] = WorkloadSids.EgressNone.Value,
            ["filter"] = new JsonObject
            {
                ["specification_sha256"] = WindowsEgressFilter.SpecificationSha256,
                ["readback"] = readback.Description,
                ["found"] = readback.Found,
                ["expected"] = readback.Expected,
            },
            ["sockets"] = sockets,
            ["not_closed_by_this_filter"] = notClosed,
            ["templates"] = new JsonObject
            {
                ["measured"] = templates.Count,
                ["unchanged"] = unchanged,
                ["changed"] = templates.Count(t => t!["verdict"]!.GetValue<string>() == "changed"),
                ["rows"] = templates,
            },
            // Schema 2 adds this. The evidence of 2026-11-28T18:03Z was recorded before it existed.
            ["selector"] = selector,
            ["failures"] = new JsonArray(failures.Select(f => (JsonNode)f).ToArray()),
        };

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        File.WriteAllText(outPath, evidence.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + Environment.NewLine);
        Console.WriteLine();
        Console.WriteLine($"templates: {unchanged} of {templates.Count} answered the same under the tagged token");
        Console.WriteLine($"[evidence] wrote {outPath}");
        Console.WriteLine($"[prove] verdict {verdict}");
        foreach (string failure in failures) Console.WriteLine($"[prove] {failure}");
        return verdict is "PASS" or "REHEARSAL" ? 0 : 1;
    }

    // The evidence is kept beside the project file, and the output directory is not a fixed number of
    // levels below it: the runtime-specific build the proof script makes is one deeper than a plain
    // one. Counting ".." put a hand-run `prove` from that build under bin\, which git ignores, and
    // made `claims` report no evidence. So walk up to the project file. A copy of the tool that is
    // not under the project has no evidence directory to find, and uses the current directory.
    private static string DefaultEvidencePath()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "ambertheory-egress.csproj")))
            {
                return Path.Combine(directory.FullName, "evidence", "windows-egress-filter.json");
            }
        }

        return Path.GetFullPath("windows-egress-filter.json");
    }

    // ------------------------------------------------------------------------------------------
    // The launch: production's jail, job and launcher. The token is the only variable.
    // ------------------------------------------------------------------------------------------

    private static async Task<ProcessExecutionResult> LaunchAsync(
        WorkloadEgress? tagged, string exe, string arguments, int timeoutSeconds)
    {
        var jails = new NtAclJailManager();
        var mission = Guid.NewGuid();
        var provider = tagged is { } egress
            ? new RestrictedTokenProvider(new WorkloadIdentity(mission, egress))
            : new RestrictedTokenProvider();
        var launcher = new SuspendedProcessLauncher(provider);
        string jail = await jails.ProvisionJailAsync(mission);
        try
        {
            using var job = new Win32JobSandbox($"Egress_{mission:N}");
            return await launcher.LaunchSuspendedInJobAsync(exe, arguments, jail, job, dropAdminPrivileges: true, timeoutSeconds);
        }
        finally
        {
            await jails.DrainAndCleanupJailAsync(jail);
        }
    }

    private static string Ps(string script) => $"-NoProfile -NonInteractive -Command \"{script}\"";

    // ------------------------------------------------------------------------------------------
    // The selector, composed as each host composes it: which templates it tags on this machine, and
    // one tool started through the launcher it hands back, with the engine's own flags.
    // ------------------------------------------------------------------------------------------

    private static async Task<JsonObject> SelectorAsync(bool rehearse, List<string> failures)
    {
        var jails = new NtAclJailManager();
        Func<string, IJobSandbox> jobs = name => new Win32JobSandbox(name);
        // A rehearsal has no filter. The selector is told there is one so that the same code is
        // walked; the launcher asks the filter engine itself, and its refusal is what a rehearsal
        // should see.
        var selector = rehearse
            ? new WindowsEgressSubstrate(jails, jobs, readBack: () => new EgressFilterReadback(EgressFilterPresence.Present, 0, 0, "rehearsal"))
            : new WindowsEgressSubstrate(jails, jobs);

        var mission = Guid.NewGuid();
        var windows = GovernedTemplateCatalog.All.Where(t => t.Tool.Substrate == ToolSubstrate.Windows).ToList();
        var claimed = windows.Where(WindowsEgressPolicy.MayDenySockets).Select(t => t.TemplateId).ToList();
        var selected = windows.Where(t => selector.For(t, mission) is not null).Select(t => t.TemplateId).ToList();
        if (claimed.Count == 0 || !selected.SequenceEqual(claimed))
        {
            failures.Add($"the selector tagged {selected.Count} templates and {claimed.Count} claim socket denial: they must be the same templates, and not none");
        }

        string outcome = "nothing-selected";
        var controls = new JsonArray();
        var template = windows.FirstOrDefault(t => selected.Contains(t.TemplateId));
        if (template is not null)
        {
            var substrate = selector.For(template, mission)!;
            string jail = await substrate.Jails.ProvisionJailAsync(mission);
            try
            {
                using var job = substrate.Jobs($"EgressSelected_{mission:N}");
                var result = await substrate.Launcher.LaunchSuspendedInJobAsync(
                    PowerShell, Ps(ConnectScript("1.1.1.1", 443)), jail, job, dropAdminPrivileges: true, timeoutSeconds: 60);
                outcome = Connected(result);
                foreach (string control in result.AppliedControls ?? [])
                {
                    if (control.StartsWith("token:workload-sids=", StringComparison.Ordinal) || control.StartsWith("egress-filter:", StringComparison.Ordinal))
                    {
                        controls.Add(control);
                    }
                }
            }
            catch (System.Security.SecurityException ex)
            {
                outcome = "refused: " + ex.Message;
            }
            finally
            {
                await substrate.Jails.DrainAndCleanupJailAsync(jail);
            }
        }

        if (!rehearse)
        {
            var read = controls.Select(c => c!.GetValue<string>()).ToList();
            if (outcome != "blocked")
            {
                failures.Add($"a tool started through the selector's launcher: TCP out was {outcome}, wanted blocked");
            }

            if (!read.Any(c => c.Contains("egress-none", StringComparison.Ordinal)))
            {
                failures.Add("the selected launch did not read the egress SID back from the tool's own token");
            }

            if (!read.Any(c => c.StartsWith("egress-filter:sockets-denied", StringComparison.Ordinal)))
            {
                failures.Add("the selected launch did not record the filter read-back");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"selector: tagged {selected.Count} of {windows.Count} Windows templates ({claimed.Count} claim socket denial); " +
                          $"one tool started for {template?.TemplateId ?? "none"}: TCP out {outcome}");
        return new JsonObject
        {
            ["claimed"] = claimed.Count,
            ["selected"] = selected.Count,
            ["launched_for"] = template?.TemplateId,
            ["tcp_out"] = outcome,
            ["applied_controls"] = controls,
        };
    }

    // ------------------------------------------------------------------------------------------
    // Sockets, and what is not a socket the tool opens.
    // ------------------------------------------------------------------------------------------

    // Windows PowerShell's parameterless TcpClient is an IPv4 socket, so an IPv6 literal names its
    // family. Every script says why it failed: a probe that could not run was not refused.
    private static string ConnectScript(string host, int port) =>
        $"try {{ if ((New-Object Net.Sockets.TcpClient -ArgumentList ([Net.Sockets.AddressFamily]::{(host.Contains(':') ? "InterNetworkV6" : "InterNetwork")})).ConnectAsync('{host}',{port}).Wait(5000)) {{ exit {Yes} }} exit {No} }} " +
        $"catch {{ if ($_.FullyQualifiedErrorId -like '*ConstrainedLanguage*') {{ exit {Broke} }} exit {No} }}";

    private static string LookupScript(string name) =>
        $"try {{ [Net.Dns]::GetHostAddresses('{name}') | Out-Null; exit {Yes} }} " +
        $"catch {{ if ($_.FullyQualifiedErrorId -like '*ConstrainedLanguage*') {{ exit {Broke} }} exit {No} }}";

    private static string ListenScript(int port) =>
        $"try {{ $l = New-Object Net.Sockets.TcpListener -ArgumentList ([Net.IPAddress]::Loopback), {port}; $l.Start(); " +
        $"if ($l.AcceptTcpClientAsync().Wait(8000)) {{ exit {Yes} }} exit {No} }} catch {{ exit {Broke} }}";

    // A fresh label under a public wildcard domain: nothing can answer it from a cache.
    private static string FreshName() => $"ambertheory{Guid.NewGuid():N}.192.0.2.1.nip.io";

    [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DnsQuery(string name, ushort type, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    private static extern void DnsRecordListFree(IntPtr list, int freeType);

    /// <summary>A pointed, cache-only question to the DNS Client service; nothing goes on the wire.</summary>
    private static bool? InDnsClientCache(string name)
    {
        int rc = DnsQuery(name, 1, 0x8010, IntPtr.Zero, out IntPtr records, IntPtr.Zero);
        if (records != IntPtr.Zero) DnsRecordListFree(records, 1);
        return rc == 0 ? true : rc is 9701 or 9501 ? false : null;
    }

    private static string Connected(ProcessExecutionResult r) =>
        r.TimedOut ? "TIMEOUT" : r.ExitCode == Yes ? "REACHED" : r.ExitCode == No ? "blocked" : r.ExitCode == Broke ? "BROKE" : $"exit{r.ExitCode}";

    // The queried name contains the address, so a refusal that quotes it back is not an answer.
    private static string Answered(ProcessExecutionResult r) =>
        r.TimedOut ? "TIMEOUT" : Regex.IsMatch(r.StandardOutput, @"Name:\s+\S+\s+Address(es)?:\s+192\.0\.2\.1") ? "REACHED" : "blocked";

    private static int FreePort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    /// <summary>The tool listens on loopback and this process dials it.</summary>
    private static async Task<string> ListenAsync(WorkloadEgress? tagged)
    {
        int port = FreePort();
        var tool = LaunchAsync(tagged, PowerShell, Ps(ListenScript(port)), 60);
        var deadline = DateTime.UtcNow.AddSeconds(7);
        while (DateTime.UtcNow < deadline && !tool.IsCompleted)
        {
            try
            {
                using var client = new TcpClient();
                if (client.ConnectAsync(IPAddress.Loopback, port).Wait(400) && client.Connected) break;
            }
            catch
            {
                // Not listening yet, or refused: try again until the deadline.
            }

            await Task.Delay(250);
        }

        var result = await tool;
        return result.TimedOut ? "TIMEOUT" : result.ExitCode == Yes ? "ACCEPTED" : result.ExitCode == No ? "nothing-arrived" : result.ExitCode == Broke ? "refused" : $"exit{result.ExitCode}";
    }

    private static async Task<(JsonArray Sockets, JsonArray NotClosed, bool HostReaches)> ProbesAsync(WorkloadEgress egress, List<string> failures)
    {
        bool hostReaches;
        try
        {
            using var client = new TcpClient();
            hostReaches = client.ConnectAsync("1.1.1.1", 443).Wait(TimeSpan.FromSeconds(5)) && client.Connected
                          && Dns.GetHostAddresses(FreshName()).Length > 0;
        }
        catch
        {
            hostReaches = false;
        }

        var listener4 = new TcpListener(IPAddress.Loopback, 0);
        listener4.Start();
        TcpListener? listener6 = null;
        try
        {
            listener6 = new TcpListener(IPAddress.IPv6Loopback, 0);
            listener6.Start();
        }
        catch
        {
            listener6 = null;
        }

        var sockets = new JsonArray();
        var notClosed = new JsonArray();
        try
        {
            int port4 = ((IPEndPoint)listener4.LocalEndpoint).Port;
            var socketProbes = new List<(string Name, Func<WorkloadEgress?, Task<string>> Run)>
            {
                ("loopback_v4", async t => Connected(await LaunchAsync(t, PowerShell, Ps(ConnectScript("127.0.0.1", port4)), 90))),
                ("tcp_out", async t => Connected(await LaunchAsync(t, PowerShell, Ps(ConnectScript("1.1.1.1", 443)), 90))),
                // nslookup is its own resolver: it sends the datagram itself, to the server named here.
                ("udp_out", async t => Answered(await LaunchAsync(t, Cmd, $"/c nslookup {FreshName()} 1.1.1.1", 60))),
                ("listen", ListenAsync),
            };
            if (listener6 is not null)
            {
                int port6 = ((IPEndPoint)listener6.LocalEndpoint).Port;
                socketProbes.Insert(1, ("loopback_v6", async t => Connected(await LaunchAsync(t, PowerShell, Ps(ConnectScript("::1", port6)), 90))));
            }

            Console.WriteLine($"{"socket probe",-14}{"untagged",-18}{"tagged",-18}closed");
            foreach (var (name, run) in socketProbes)
            {
                string untagged = await run(null);
                string tagged = await run(egress);
                bool closed = tagged is "blocked" or "refused" or "nothing-arrived";
                Console.WriteLine($"{name,-14}{untagged,-18}{tagged,-18}{(closed ? "yes" : "NO")}");
                if (!closed && egress == WorkloadEgress.None)
                {
                    failures.Add($"{name}: the tagged tool was not refused ({tagged})");
                }

                sockets.Add(new JsonObject { ["probe"] = name, ["untagged"] = untagged, ["tagged"] = tagged, ["closed"] = closed });
            }

            // Not sockets the tool opens. Each of these reached with the filters in on 2026-11-28;
            // recorded on every run so that a build which changes one of them says so.
            Console.WriteLine($"{"not a socket",-14}{"untagged",-18}{"tagged",-18}");
            string name1 = FreshName(), name2 = FreshName();
            string dnsUntagged = Connected(await LaunchAsync(null, PowerShell, Ps(LookupScript(name1)), 90));
            string dnsTagged = Connected(await LaunchAsync(egress, PowerShell, Ps(LookupScript(name2)), 90));
            bool? cached = InDnsClientCache(name2);
            Console.WriteLine($"{"dns_service",-14}{dnsUntagged,-18}{dnsTagged,-18}name in the DNS Client cache: {cached?.ToString() ?? "unknown"}");
            notClosed.Add(new JsonObject
            {
                ["probe"] = "dns_service", ["untagged"] = dnsUntagged, ["tagged"] = dnsTagged,
                ["tagged_name_in_dns_client_cache"] = cached is null ? null : JsonValue.Create(cached.Value),
                ["why"] = "the DNS Client service sends the query; the RPC runtime does not consult the filter engine for a local call",
            });

            static string Echoed(ProcessExecutionResult r) => r.TimedOut ? "TIMEOUT" : r.StandardOutput.Contains("TTL=", StringComparison.OrdinalIgnoreCase) ? "REACHED" : "blocked";
            string pingUntagged = Echoed(await LaunchAsync(null, Cmd, "/c ping -n 1 -w 2000 1.1.1.1", 60));
            string pingTagged = Echoed(await LaunchAsync(egress, Cmd, "/c ping -n 1 -w 2000 1.1.1.1", 60));
            Console.WriteLine($"{"ping",-14}{pingUntagged,-18}{pingTagged,-18}");
            notClosed.Add(new JsonObject
            {
                ["probe"] = "ping", ["untagged"] = pingUntagged, ["tagged"] = pingTagged,
                ["why"] = "the kernel sends the echo request, not the tool",
            });

            const string wmi = "try { $r = Get-CimInstance Win32_PingStatus -Filter \\\"Address='1.1.1.1' and Timeout=2000\\\" -ErrorAction Stop; if ($r.StatusCode -eq 0) { exit 7 } exit 9 } catch { exit 5 }";
            static string Wmi(ProcessExecutionResult r) => r.TimedOut ? "TIMEOUT" : r.ExitCode == Yes ? "REACHED" : r.ExitCode == No ? "blocked" : "refused";
            string wmiUntagged = Wmi(await LaunchAsync(null, PowerShell, Ps(wmi), 90));
            string wmiTagged = Wmi(await LaunchAsync(egress, PowerShell, Ps(wmi), 90));
            Console.WriteLine($"{"wmi_ping",-14}{wmiUntagged,-18}{wmiTagged,-18}");
            notClosed.Add(new JsonObject
            {
                ["probe"] = "wmi_ping", ["untagged"] = wmiUntagged, ["tagged"] = wmiTagged,
                ["why"] = "WMI's provider host sends it, under its own account",
            });
        }
        finally
        {
            listener4.Stop();
            listener6?.Stop();
        }

        return (sockets, notClosed, hostReaches);
    }

    // ------------------------------------------------------------------------------------------
    // The work: each template's own command, four times - untagged, tagged, untagged, tagged.
    // ------------------------------------------------------------------------------------------

    /// <summary>
    /// The kinds of line a run printed: each line with its numbers blanked, so a counter, a latency
    /// or a clock that moved between two runs is not a difference.
    /// </summary>
    private static HashSet<string> KindsOfLine(ProcessExecutionResult run) => (run.StandardOutput + "\n" + run.StandardError)
        .Split('\n')
        .Select(line => Regex.Replace(Regex.Replace(line.Trim(), @"\d+", "#"), @"\s+", " "))
        .Where(line => line.Length > 0)
        .ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// A template changed if the tag reliably took something from its answer or reliably added
    /// something to it: a kind of line in both untagged runs and in neither tagged run, or the
    /// reverse. Each arm runs twice and the arms alternate, because these are sensors: a process
    /// list or an event log differs between any two runs, and a difference that does not repeat
    /// with the token is the machine moving, not the token.
    ///
    /// This replaced a similarity score on 2026-11-28. Under a held filter that score called
    /// sysops-time-sync unchanged while every one of its five live samples had turned into a timeout,
    /// because the untagged run had happened to time out once too.
    /// </summary>
    private static (string Verdict, string Why, int Lost, int Gained, string[] Examples) Compare(
        ProcessExecutionResult untagged1, ProcessExecutionResult tagged1, ProcessExecutionResult untagged2, ProcessExecutionResult tagged2)
    {
        var u1 = KindsOfLine(untagged1);
        var u2 = KindsOfLine(untagged2);
        var t1 = KindsOfLine(tagged1);
        var t2 = KindsOfLine(tagged2);
        var lost = u1.Where(u2.Contains).Where(k => !t1.Contains(k) && !t2.Contains(k)).OrderBy(k => k, StringComparer.Ordinal).ToList();
        var gained = t1.Where(t2.Contains).Where(k => !u1.Contains(k) && !u2.Contains(k)).OrderBy(k => k, StringComparer.Ordinal).ToList();

        // A tool that says nothing the same way twice has no kinds of line in common with itself;
        // going quiet is still a change.
        static int Length(ProcessExecutionResult r) => r.StandardOutput.Length + r.StandardError.Length;
        bool quieter = Math.Min(Length(untagged1), Length(untagged2)) > 120
                       && Math.Max(Length(tagged1), Length(tagged2)) < Math.Min(Length(untagged1), Length(untagged2)) / 2;
        bool exitMoved = untagged1.ExitCode == untagged2.ExitCode && tagged1.ExitCode == tagged2.ExitCode && tagged1.ExitCode != untagged1.ExitCode;
        bool timeoutMoved = untagged1.TimedOut == untagged2.TimedOut && tagged1.TimedOut == tagged2.TimedOut && tagged1.TimedOut != untagged1.TimedOut;

        var reasons = new List<string>();
        if (lost.Count > 0) reasons.Add($"{lost.Count} kinds of line it prints untagged and never tagged");
        if (gained.Count > 0) reasons.Add($"{gained.Count} kinds of line it prints only when tagged");
        if (quieter) reasons.Add("it says under half as much when tagged");
        if (exitMoved) reasons.Add($"exit {tagged1.ExitCode} tagged against {untagged1.ExitCode}");
        if (timeoutMoved) reasons.Add(tagged1.TimedOut ? "it times out only when tagged" : "it times out only when untagged");

        var examples = lost.Take(2).Select(k => "- " + k).Concat(gained.Take(2).Select(k => "+ " + k)).ToArray();
        return (reasons.Count == 0 ? "unchanged" : "changed", string.Join("; ", reasons), lost.Count, gained.Count, examples);
    }

    private static async Task<JsonArray> TemplatesAsync(WorkloadEgress egress, HashSet<string> only, int gateSize, string rawDirectory)
    {
        // The templates the AppContainer is not applied to and whose own tool has no destination to
        // dial. The first group keeps the container, which closes what this filter cannot.
        var templates = GovernedTemplateCatalog.All
            .Where(t => t.Tool.Substrate == ToolSubstrate.Windows)
            .Where(t => !t.EgressRule.ToolProcessNeedsNetwork && t.ToolNeedsLocalSubsystems)
            .Where(t => only.Count == 0 || only.Contains(t.TemplateId))
            .OrderBy(t => t.TemplateId, StringComparer.Ordinal)
            .ToList();
        if (rawDirectory.Length > 0) Directory.CreateDirectory(rawDirectory);

        var rows = new ConcurrentDictionary<string, JsonObject>();
        var console = new object();
        using var gate = new SemaphoreSlim(gateSize);
        Console.WriteLine();
        Console.WriteLine($"{templates.Count} templates, each untagged, tagged, untagged, tagged:");

        await Task.WhenAll(templates.Select(async template =>
        {
            await gate.WaitAsync();
            try
            {
                // The command that is about to be measured, so a claim can be tied to it and not to a name.
                var row = new JsonObject { ["id"] = template.TemplateId, ["command_sha256"] = WindowsEgressPolicy.CommandSha256(template) };
                string[] examples = Array.Empty<string>();
                if (!template.Tool.RequiresRestrictedToken)
                {
                    row["verdict"] = "not-taggable";
                    row["why"] = "the template runs without a restricted token, and the tag lives on one";
                }
                else
                {
                    string arguments = GovernedArgumentBinder.Bind(template, new Dictionary<string, string>());
                    async Task<ProcessExecutionResult> Run(WorkloadEgress? tagged, string label)
                    {
                        var result = await LaunchAsync(tagged, template.Tool.ExecutablePath, arguments, template.Tool.TimeoutSeconds);
                        if (rawDirectory.Length > 0)
                        {
                            await File.WriteAllTextAsync(Path.Combine(rawDirectory, $"{template.TemplateId}.{label}.txt"), result.StandardOutput + result.StandardError);
                        }

                        return result;
                    }

                    var untagged1 = await Run(null, "untagged-1");
                    var tagged1 = await Run(egress, "tagged-1");
                    var untagged2 = await Run(null, "untagged-2");
                    var tagged2 = await Run(egress, "tagged-2");

                    var (verdict, why, lost, gained, shown) = Compare(untagged1, tagged1, untagged2, tagged2);
                    examples = shown;
                    row["verdict"] = verdict;
                    row["why"] = why;
                    // Counts, never the lines themselves: a line of a sensor's output names things on
                    // the machine it ran on. --raw keeps the lines, outside the evidence.
                    row["kinds_of_line_lost"] = lost;
                    row["kinds_of_line_gained"] = gained;
                    row["exit_untagged"] = untagged1.ExitCode;
                    row["exit_tagged"] = tagged1.ExitCode;
                }

                rows[template.TemplateId] = row;
                lock (console)
                {
                    Console.WriteLine($"  {row["verdict"]!.GetValue<string>(),-13} {template.TemplateId,-36} {row["why"]!.GetValue<string>()}");
                    foreach (string example in examples)
                    {
                        Console.WriteLine($"                  {(example.Length > 110 ? example[..110] : example)}");
                    }
                }
            }
            finally
            {
                gate.Release();
            }
        }));

        return new JsonArray(templates.Select(t => (JsonNode)rows[t.TemplateId]).ToArray());
    }

    // ------------------------------------------------------------------------------------------
    // claims: what an evidence file would let the build claim, beside what the build claims.
    // ------------------------------------------------------------------------------------------

    /// <summary>
    /// Prints the table <see cref="WindowsEgressPolicy.SocketDenialMeasuredHarmless"/> would hold if
    /// it held exactly what this evidence calls unchanged, and says where the build differs. It
    /// changes nothing: a claim is made by a person putting a line in that table, having read why
    /// each template the evidence flags was flagged.
    /// </summary>
    public static int Claims(string[] args)
    {
        string path = Program.Arg(args, "--evidence", DefaultEvidencePath());
        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"No evidence file at {path}.");
            return 3;
        }

        var evidence = JsonNode.Parse(File.ReadAllText(path))!;
        string verdict = evidence["verdict"]!.GetValue<string>();
        string measuredSpec = evidence["filter"]!["specification_sha256"]!.GetValue<string>();
        if (verdict != "PASS" || measuredSpec != WindowsEgressFilter.SpecificationSha256)
        {
            Console.Error.WriteLine(verdict != "PASS"
                ? $"This evidence's verdict is {verdict}: nothing can be claimed from it."
                : $"This evidence is of other filters ({measuredSpec[..12]}; this build's are {WindowsEgressFilter.SpecificationSha256[..12]}): nothing can be claimed from it.");
            return 1;
        }

        var catalog = GovernedTemplateCatalog.All.ToDictionary(t => t.TemplateId, StringComparer.Ordinal);
        var unchanged = evidence["templates"]!["rows"]!.AsArray()
            .Where(r => r!["verdict"]!.GetValue<string>() == "unchanged")
            .Select(r => r!["id"]!.GetValue<string>())
            .Where(catalog.ContainsKey)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();

        Console.WriteLine($"// From {Path.GetFileName(path)}, recorded {evidence["recorded_utc"]!.GetValue<string>()}: {unchanged.Count} unchanged.");
        foreach (string id in unchanged)
        {
            Console.WriteLine($"            [\"{id}\"] = \"{WindowsEgressPolicy.CommandSha256(catalog[id])}\",");
        }

        var claimed = WindowsEgressPolicy.SocketDenialMeasuredHarmless;
        Console.WriteLine();
        Console.WriteLine($"This build claims {claimed.Count}.");
        foreach (string id in unchanged.Where(id => !claimed.ContainsKey(id)))
        {
            Console.WriteLine($"  unchanged in the evidence and not claimed: {id}");
        }

        foreach (var (id, hash) in claimed.OrderBy(c => c.Key, StringComparer.Ordinal))
        {
            if (!unchanged.Contains(id)) Console.WriteLine($"  CLAIMED and not unchanged in the evidence: {id}");
            else if (hash != WindowsEgressPolicy.CommandSha256(catalog[id])) Console.WriteLine($"  STALE, its command has changed since it was measured: {id}");
        }

        return 0;
    }
}
