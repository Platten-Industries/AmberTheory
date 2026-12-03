using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using AmberTheory.Core.Interfaces;
using AmberTheory.Infrastructure.Windows.JobObjects;
using AmberTheory.Infrastructure.Windows.Jails;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;

namespace AmberTheoryBench;

/// <summary>
/// Measures the wall-clock latency the governed Windows launch path ADDS, by running the same
/// trivial tool twice on the same machine: once through the full containment path, once bare.
///
/// It deliberately does not benchmark anyone else's product. The 200-800ms attributed to cloud
/// sandboxes in the enterprise brief is a third-party claim this harness cannot verify, and
/// publishing unverifiable numbers about named competitors is exactly what made the latency claim
/// unsendable. What can be owned is the delta measured here.
///
/// The tool under test is `cmd.exe /c exit 0` on purpose: the goal is to measure the overhead, so
/// the payload must be as close to zero as a real process launch allows. Anything heavier would
/// dilute the very number being reported.
///
/// Three launch paths are measured, because the engine has three: production's restricted token
/// ("contained", the figure the documents quote), the AppContainer the network-denied templates
/// run in, and the token tagged with workload SIDs that socket denial is keyed on. The tagged
/// launch asks for no filter, so it runs on a machine where none is installed; the filter
/// read-back a socket-denied launch makes first is timed on its own, in whatever state it finds.
///
/// Not an xUnit test, and not run by `dotnet test`. Timing assertions inside the suite would be
/// flaky on a loaded machine and would eventually be muted, which is worse than having no gate.
/// The suite instead binds the DOCUMENTED figure to whatever this harness last committed.
/// </summary>
internal static class Program
{
    private const string ToolPath = @"C:\Windows\System32\cmd.exe";
    private const string ToolArgs = "/c exit 0";
    private const int LaunchTimeoutSeconds = 30;

    private enum LaunchPath { Contained, AppContainer, Tagged }

    private static readonly LaunchPath[] Paths = Enum.GetValues<LaunchPath>();

    private static string Name(LaunchPath path) => path.ToString().ToLowerInvariant();

    private static async Task<int> Main(string[] args)
    {
        int iterations = IntArg(args, "--iterations", 50);
        int warmup = IntArg(args, "--warmup", 5);
        string outPath = StringArg(args, "--out", DefaultEvidencePath());

        if (iterations < 20)
        {
            Console.Error.WriteLine($"[bench] refusing to record fewer than 20 iterations (asked for {iterations}); a percentile over a smaller sample is noise wearing a number's clothes.");
            return 2;
        }

        if (!File.Exists(ToolPath))
        {
            Console.Error.WriteLine($"[bench] tool under test not found: {ToolPath}");
            return 2;
        }

        Console.WriteLine($"[bench] tool           {ToolPath} {ToolArgs}");
        Console.WriteLine($"[bench] iterations     {iterations} (plus {warmup} discarded warmup)");
        Console.WriteLine($"[bench] elevated       {IsElevated()}");
        Console.WriteLine();

        var failures = new List<string>();

        // Warmup is discarded rather than averaged in: the first governed launch pays for JIT of the
        // whole Win32 interop path and a cold filesystem, which is a real cost but not a per-call one.
        for (int i = 0; i < warmup; i++)
        {
            try
            {
                foreach (LaunchPath path in Paths)
                {
                    await ContainedIterationAsync(path);
                }

                await BareIterationAsync();
                WindowsEgressFilter.ReadBack();
            }
            catch (Exception ex)
            {
                failures.Add($"warmup {i}: {ex.GetType().Name}: {ex.Message}");
            }
        }

        var phases = Paths.ToDictionary(path => path, _ => new Phases(iterations));
        var contained = phases[LaunchPath.Contained];
        var bare = new List<double>(iterations);
        var readbackMs = new List<double>(iterations);
        var readback = WindowsEgressFilter.ReadBack();

        // Arms alternate rather than running in blocks, so that a machine that gets busier partway
        // through the run degrades every arm together instead of biasing a delta. The governed paths
        // also take turns going first, so none of them always inherits what the bare launch left warm.
        for (int i = 0; i < iterations; i++)
        {
            for (int k = 0; k < Paths.Length; k++)
            {
                LaunchPath path = Paths[(i + k) % Paths.Length];
                try
                {
                    phases[path].Add(await ContainedIterationAsync(path));
                }
                catch (Exception ex)
                {
                    failures.Add($"{Name(path)} {i}: {ex.GetType().Name}: {ex.Message}");
                }
            }

            try
            {
                bare.Add(await BareIterationAsync());
            }
            catch (Exception ex)
            {
                failures.Add($"bare {i}: {ex.GetType().Name}: {ex.Message}");
            }

            var sw = Stopwatch.StartNew();
            readback = WindowsEgressFilter.ReadBack();
            readbackMs.Add(sw.Elapsed.TotalMilliseconds);
        }

        // A verdict about MEASUREMENT VALIDITY, not about speed. A performance budget belongs to
        // whoever is gating on it, and baking an arbitrary threshold in here would invent a claim
        // rather than record one.
        bool complete = bare.Count == iterations && phases.Values.All(sample => sample.Total.Count == iterations);
        if (!complete)
        {
            failures.Add($"incomplete sample: {string.Join(", ", phases.Select(p => $"{Name(p.Key)}={p.Value.Total.Count}"))}, bare={bare.Count}, wanted {iterations} of each");
        }

        string verdict = failures.Count == 0 ? "PASS" : "FAIL";

        var containedStats = Stats.From(contained.Total);
        var bareStats = Stats.From(bare);

        Console.WriteLine($"  bare       p50 {bareStats.P50:F2} ms   p95 {bareStats.P95:F2} ms");
        Console.WriteLine($"  contained  p50 {containedStats.P50:F2} ms   p95 {containedStats.P95:F2} ms");
        Console.WriteLine($"  overhead   p50 {containedStats.P50 - bareStats.P50:F2} ms   p95 {containedStats.P95 - bareStats.P95:F2} ms");
        Console.WriteLine();
        Console.WriteLine($"  jail provision  p50 {Stats.From(contained.Jail).P50:F2} ms");
        Console.WriteLine($"  sandbox setup   p50 {Stats.From(contained.Sandbox).P50:F2} ms");
        Console.WriteLine($"  launch + wait   p50 {Stats.From(contained.Launch).P50:F2} ms");
        Console.WriteLine($"  jail drain      p50 {Stats.From(contained.Drain).P50:F2} ms");
        Console.WriteLine();
        foreach (LaunchPath path in Paths.Where(path => path != LaunchPath.Contained))
        {
            var stats = Stats.From(phases[path].Total);
            Console.WriteLine($"  {Name(path),-13} p50 {stats.P50:F2} ms   p95 {stats.P95:F2} ms   overhead p50 {stats.P50 - bareStats.P50:F2} ms   p95 {stats.P95 - bareStats.P95:F2} ms");
        }

        Console.WriteLine($"  filter read-back  p50 {Stats.From(readbackMs).P50:F2} ms   ({readback.Description})");
        Console.WriteLine();

        WriteEvidence(outPath, verdict, iterations, bareStats, phases, readback, Stats.From(readbackMs), failures);

        Console.WriteLine($"[bench] verdict {verdict}");
        foreach (var f in failures)
        {
            Console.Error.WriteLine($"[bench] {f}");
        }

        return verdict == "PASS" ? 0 : 1;
    }

    /// <summary>
    /// One full governed launch, phase by phase: ACL jail, job object with its clamps, suspended
    /// start under a restricted token, then the jail drain. Phases are timed separately because a
    /// single blended number hides which ring costs what, and that is the first question a reader
    /// with a latency budget asks.
    /// </summary>
    private static async Task<(double Jail, double Sandbox, double Launch, double Drain)> ContainedIterationAsync(LaunchPath path)
    {
        var jailManager = new NtAclJailManager();
        var missionId = Guid.NewGuid();
        var launcher = new SuspendedProcessLauncher(path == LaunchPath.Tagged
            ? new RestrictedTokenProvider(new WorkloadIdentity(missionId))
            : new RestrictedTokenProvider());

        var sw = Stopwatch.StartNew();
        string jailPath = await jailManager.ProvisionJailAsync(missionId);
        double jail = sw.Elapsed.TotalMilliseconds;

        sw.Restart();
        using var sandbox = new Win32JobSandbox($"BenchJob_{missionId:N}");
        sandbox.ConfigureExtendedLimits(256L * 1024 * 1024, 50);
        double sandboxSetup = sw.Elapsed.TotalMilliseconds;

        sw.Restart();
        ProcessExecutionResult result;
        try
        {
            result = await launcher.LaunchSuspendedInJobAsync(
                ToolPath, ToolArgs, jailPath, sandbox,
                dropAdminPrivileges: true,
                timeoutSeconds: LaunchTimeoutSeconds,
                denyNetworkAccess: path == LaunchPath.AppContainer);
        }
        catch
        {
            // A launch that is refused (a machine that cannot furnish an AppContainer, say) still owes
            // its jail back, or one refused path leaves a directory behind per iteration.
            await jailManager.DrainAndCleanupJailAsync(jailPath);
            throw;
        }

        double launch = sw.Elapsed.TotalMilliseconds;

        sw.Restart();
        await jailManager.DrainAndCleanupJailAsync(jailPath);
        double drain = sw.Elapsed.TotalMilliseconds;

        // A path that could not run the tool must not be recorded as a fast one.
        if (result.TimedOut || result.ExitCode != 0)
        {
            throw new InvalidOperationException($"the tool exited {result.ExitCode} (timed out: {result.TimedOut})");
        }

        return (jail, sandboxSetup, launch, drain);
    }

    /// <summary>
    /// The same tool with no containment at all. The working directory is still created and removed
    /// so the delta reflects the locks rather than directory I/O both arms would pay anyway.
    /// </summary>
    private static async Task<double> BareIterationAsync()
    {
        string dir = Path.Combine(Path.GetTempPath(), "ambertheory_bench_bare_" + Guid.NewGuid().ToString("N"));

        var sw = Stopwatch.StartNew();
        Directory.CreateDirectory(dir);

        using (var p = new Process())
        {
            p.StartInfo = new ProcessStartInfo(ToolPath, ToolArgs)
            {
                WorkingDirectory = dir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            p.Start();
            await p.WaitForExitAsync();
        }

        Directory.Delete(dir, recursive: true);
        return sw.Elapsed.TotalMilliseconds;
    }

    private static void WriteEvidence(
        string path, string verdict, int iterations, Stats bare,
        Dictionary<LaunchPath, Phases> phases, EgressFilterReadback readback, Stats readbackMs, List<string> failures)
    {
        var contained = Stats.From(phases[LaunchPath.Contained].Total);
        var root = new JsonObject
        {
            ["schema"] = 2,
            ["verdict"] = verdict,
            ["recorded_utc"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["subject"] = "governed Windows launch overhead vs the same tool run bare",
            ["tool"] = $"{ToolPath} {ToolArgs}",
            ["os_version"] = Environment.OSVersion.Version.ToString(),
            ["processor_count"] = Environment.ProcessorCount,
            ["elevated"] = IsElevated(),
            ["iterations"] = iterations,
            ["bare_ms"] = bare.ToJson(),
            ["contained_ms"] = contained.ToJson(),
            ["overhead_ms"] = new JsonObject
            {
                ["p50"] = Round(contained.P50 - bare.P50),
                ["p95"] = Round(contained.P95 - bare.P95)
            },
            ["contained_phase_p50_ms"] = PhaseP50(phases[LaunchPath.Contained]),
            // Schema 2 adds the two fields below. Everything above keeps its schema 1 meaning, so a
            // reader of overhead_ms (the suite is one) reads production's path from either.
            ["paths"] = new JsonObject(Paths
                .Where(other => other != LaunchPath.Contained)
                .Select(other => KeyValuePair.Create(Name(other), (JsonNode?)PathJson(phases[other], bare)))),
            ["egress_filter_readback"] = new JsonObject
            {
                ["state"] = readback.Description,
                ["ms"] = readbackMs.ToJson()
            },
            ["failures"] = new JsonArray(failures.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray())
        };

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + Environment.NewLine);
        Console.WriteLine($"[evidence] wrote {path}");
    }

    private static JsonObject PhaseP50(Phases phases) => new()
    {
        ["jail_provision"] = Round(Stats.From(phases.Jail).P50),
        ["sandbox_setup"] = Round(Stats.From(phases.Sandbox).P50),
        ["launch_and_wait"] = Round(Stats.From(phases.Launch).P50),
        ["jail_drain"] = Round(Stats.From(phases.Drain).P50)
    };

    private static JsonObject PathJson(Phases phases, Stats bare)
    {
        var total = Stats.From(phases.Total);
        return new JsonObject
        {
            ["total_ms"] = total.ToJson(),
            ["overhead_ms"] = new JsonObject
            {
                ["p50"] = Round(total.P50 - bare.P50),
                ["p95"] = Round(total.P95 - bare.P95)
            },
            ["phase_p50_ms"] = PhaseP50(phases)
        };
    }

    private static string DefaultEvidencePath()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "evidence");
        return Path.GetFullPath(Path.Combine(dir, $"bench-windows-{Environment.OSVersion.Version}.json"));
    }

    private static bool IsElevated()
    {
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(identity)
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static double Round(double v) => Math.Round(v, 2);

    private static int IntArg(string[] args, string name, int fallback)
    {
        int i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length && int.TryParse(args[i + 1], out int v) ? v : fallback;
    }

    private static string StringArg(string[] args, string name, string fallback)
    {
        int i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;
    }

    private sealed class Phases(int capacity)
    {
        public List<double> Jail { get; } = new(capacity);
        public List<double> Sandbox { get; } = new(capacity);
        public List<double> Launch { get; } = new(capacity);
        public List<double> Drain { get; } = new(capacity);
        public List<double> Total { get; } = new(capacity);

        public void Add((double Jail, double Sandbox, double Launch, double Drain) p)
        {
            Jail.Add(p.Jail);
            Sandbox.Add(p.Sandbox);
            Launch.Add(p.Launch);
            Drain.Add(p.Drain);
            Total.Add(p.Jail + p.Sandbox + p.Launch + p.Drain);
        }
    }

    private readonly record struct Stats(int N, double Min, double P50, double P95, double Max, double Mean)
    {
        public static Stats From(List<double> raw)
        {
            if (raw.Count == 0)
            {
                return new Stats(0, 0, 0, 0, 0, 0);
            }

            var s = raw.ToList();
            s.Sort();
            return new Stats(s.Count, s[0], Percentile(s, 0.50), Percentile(s, 0.95), s[^1], s.Average());
        }

        /// <summary>
        /// Nearest-rank on the sorted sample. Interpolating between neighbours would invent a
        /// latency that was never observed, which is the wrong trade for a number meant as evidence.
        /// </summary>
        private static double Percentile(List<double> sorted, double q)
        {
            int rank = (int)Math.Ceiling(q * sorted.Count);
            return sorted[Math.Clamp(rank - 1, 0, sorted.Count - 1)];
        }

        public JsonObject ToJson() => new()
        {
            ["n"] = N,
            ["min"] = Math.Round(Min, 2),
            ["p50"] = Math.Round(P50, 2),
            ["p95"] = Math.Round(P95, 2),
            ["max"] = Math.Round(Max, 2),
            ["mean"] = Math.Round(Mean, 2)
        };
    }
}
