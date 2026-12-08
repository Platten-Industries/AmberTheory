using System.Text.Json;

namespace AmberTheory.AlertSidecar;

// The runner emits rows only after the corresponding checks and evidence writes succeed.
internal sealed class PilotConsole(NativeRoot descendant)
{
    internal static ulong Ticks(JsonElement sample) => sample.GetProperty("control").GetProperty("cpuTicks").GetUInt64();

    private static void Row(string stage, string text)
    {
        string label = $"{stage,-8}";
        if (Console.IsOutputRedirected || Environment.GetEnvironmentVariable("NO_COLOR") != null)
            Console.Write(label);
        else
        {
            var foreground = Console.ForegroundColor;
            var background = Console.BackgroundColor;
            try
            {
                Console.BackgroundColor = ConsoleColor.Black;
                Console.ForegroundColor = stage == "VERIFIED" ? ConsoleColor.Green : ConsoleColor.Cyan;
                Console.Write(label);
            }
            finally { Console.ForegroundColor = foreground; Console.BackgroundColor = background; }
        }
        Console.WriteLine($" | {text}");
    }

    internal void Admitted(JsonElement before, JsonElement live)
    {
        var target = live.GetProperty("target");
        var control = live.GetProperty("control");
        Console.WriteLine("STAGE    | CANCELLATION PILOT");
        Console.WriteLine("---------+-------------------------------------------------------");
        Row("ADMITTED", $"target  cgroup A {target.GetProperty("cgroup").GetUInt64()}  parent PID {target.GetProperty("pid").GetInt32()}");
        Row("", $"        descendant PID {descendant.Pid}");
        Row("", $"control cgroup B {control.GetProperty("cgroup").GetUInt64()}  CPU ticks {Ticks(before)} -> {Ticks(live)}");
    }

    internal void Revoked(int accepted, int refused) =>
        Row("REVOKED", $"cancel signal HTTP {accepted}  |  wrong-tenant HTTP {refused}");

    internal void Drained(JsonElement after)
    {
        Row("DRAINED", $"originalTargetExited: {after.GetProperty("originalTargetExited").GetRawText()}");
        Row("", $"targetCgroupDrained: {after.GetProperty("targetCgroupDrained").GetRawText()}");
        Row("", $"control CPU ticks {after.GetProperty("controlCpuAtAfterStart").GetUInt64()} -> {Ticks(after)}");
    }

    internal void Verified(string origin)
    {
        Row("VERIFIED", "Offline RSA outcome signature PASS");
        Row("", $"eventOrigin: {origin}");
    }
}
