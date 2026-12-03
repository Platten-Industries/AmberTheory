using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using AmberTheory.Infrastructure.Windows.Security;

namespace AmberTheoryEgress;

/// <summary>
/// Installs, removes, reports and measures the socket-denial filter
/// (<see cref="WindowsEgressFilter"/>). It is its own small program because two of its commands need
/// an administrator, and what runs elevated should be as little as possible: this, not the MCP
/// server and not the console.
///
/// Exit codes: 0 done or present, 1 failed, 2 usage, 3 absent, 4 partial, 5 the engine could not say.
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        string command = args.Length > 0 ? args[0] : "help";
        try
        {
            switch (command)
            {
                case "plan": return Plan();
                case "status": return Report(WindowsEgressFilter.ReadBack());
                case "install": return Report(WindowsEgressFilter.Install());
                case "remove":
                    var after = WindowsEgressFilter.Remove();
                    Console.WriteLine(after.Description);
                    return after.State == EgressFilterPresence.Absent ? 0 : 1;
                case "session": return Session(args);
                case "prove": return await Proof.RunAsync(args);
                case "claims": return Proof.Claims(args);
                default:
                    Console.WriteLine(
                        "ambertheory-egress plan      what the filter is: every rule, its layer and its descriptor\n" +
                        "ambertheory-egress status    whether it is installed here (no administrator needed)\n" +
                        "ambertheory-egress install   add it (administrator)\n" +
                        "ambertheory-egress remove    remove it (administrator)\n" +
                        "ambertheory-egress prove     measure it: sockets, then every open Windows template both ways\n" +
                        "                       [--out FILE] [--raw DIR] [--only id,id] [--gate N] [--rehearse]\n" +
                        "ambertheory-egress claims    what an evidence file lets the build claim, beside what it claims\n" +
                        "                       [--evidence FILE]\n" +
                        "ambertheory-egress session   install, wait to be told to stop, remove (administrator)\n" +
                        "                       --status FILE --stop FILE [--minutes N] [--rehearse]");
                    return command is "help" or "--help" or "-h" ? 0 : 2;
            }
        }
        catch (EgressFilterException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    private static int Plan()
    {
        Console.WriteLine($"provider  {WindowsEgressFilter.ProviderKey:D}  {WindowsEgressFilter.ProviderName}");
        Console.WriteLine($"sublayer  {WindowsEgressFilter.SubLayerKey:D}");
        Console.WriteLine($"keyed on  {WorkloadSids.EgressNone.Value}  (AmberTheory.EGRESS.NONE)");
        Console.WriteLine();
        foreach (var rule in WindowsEgressFilter.Rules)
        {
            Console.WriteLine($"{rule.Layer,-11} weight {rule.Weight,2}  {(rule.Blocks ? "BLOCK " : "PERMIT")}  {rule.Key:D}");
            Console.WriteLine($"            {rule.Sddl}");
        }

        Console.WriteLine();
        Console.WriteLine($"specification sha256  {WindowsEgressFilter.SpecificationSha256}");
        Console.WriteLine("All persistent, added and removed in one transaction. This command changed nothing.");
        return 0;
    }

    private static int Report(EgressFilterReadback readback)
    {
        Console.WriteLine(readback.Description);
        return readback.State switch
        {
            EgressFilterPresence.Present => 0,
            EgressFilterPresence.Absent => 3,
            EgressFilterPresence.Partial => 4,
            _ => 5,
        };
    }

    /// <summary>
    /// One elevation for a whole measurement: install, say so in a file, wait until a file says stop
    /// or the time runs out, remove. The filters are persistent, so unlike a dynamic session they
    /// would outlive this process if it were killed; they block only a token that carries the egress
    /// SID, and <c>ambertheory-egress remove</c> takes them out.
    /// </summary>
    private static int Session(string[] args)
    {
        string status = Arg(args, "--status", "");
        string stop = Arg(args, "--stop", "");
        int minutes = int.TryParse(Arg(args, "--minutes", "45"), out int m) ? m : 45;
        bool rehearse = args.Contains("--rehearse");
        if (status.Length == 0 || stop.Length == 0 || minutes is < 1 or > 120)
        {
            Console.Error.WriteLine("session needs --status FILE and --stop FILE, and --minutes between 1 and 120.");
            return 2;
        }

        void Write(string state, string note)
        {
            // Written beside and moved over, so a reader never sees half a file.
            string temp = status + ".tmp";
            File.WriteAllText(temp, new JsonObject
            {
                ["state"] = state,
                ["note"] = note,
                ["rehearsal"] = rehearse,
                ["elevated"] = IsElevated(),
                ["specification_sha256"] = WindowsEgressFilter.SpecificationSha256,
                ["written_utc"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            }.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, status, overwrite: true);
        }

        try
        {
            if (rehearse)
            {
                Write("installed", "REHEARSAL: the filter engine was never opened and nothing was installed");
            }
            else
            {
                var installed = WindowsEgressFilter.Install();
                if (installed.State != EgressFilterPresence.Present)
                {
                    Write("failed", "installed, but the read-back says: " + installed.Description);
                    return 1;
                }

                Write("installed", installed.Description);
            }

            Console.WriteLine($"[session] installed. Waiting for {stop}, at most {minutes} minutes. Ctrl+C removes the filters now.");
            using var cancelled = new ManualResetEventSlim();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancelled.Set(); };
            var deadline = DateTime.UtcNow.AddMinutes(minutes);
            while (!cancelled.IsSet && DateTime.UtcNow < deadline && !File.Exists(stop))
            {
                Thread.Sleep(250);
            }

            if (rehearse)
            {
                Write("removed", "REHEARSAL: nothing had been installed");
                return 0;
            }

            var removed = WindowsEgressFilter.Remove();
            bool gone = removed.State == EgressFilterPresence.Absent;
            Write(gone ? "removed" : "failed", gone ? "removed; " + removed.Description : "NOT removed: " + removed.Description);
            Console.WriteLine($"[session] {removed.Description}");
            return gone ? 0 : 1;
        }
        catch (EgressFilterException ex)
        {
            Write("failed", ex.Message);
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    internal static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static string Arg(string[] args, string name, string fallback)
    {
        int i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;
    }
}
