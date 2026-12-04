using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using AmberTheory.Core;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Data.Catalog;
using AmberTheory.Infrastructure.Windows;
using AmberTheory.Infrastructure.Windows.Jails;
using AmberTheory.Infrastructure.Windows.JobObjects;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;
using Xunit;
using Xunit.Abstractions;

namespace AmberTheory.Tests;

/// <summary>
/// Socket denial is a claim a template makes about itself. This holds each claim to three things:
/// the command that was measured is still the command, the measurement says it answered the same,
/// and the measurement was of the filters this build would install.
///
/// The measurement itself needs an administrator once and is not re-run here, exactly as the kernel
/// proofs are not: <c>ambertheory-egress prove</c> writes the evidence, and this refuses a claim the
/// evidence does not carry.
/// </summary>
public sealed class WindowsEgressClaimsTests
{
    private readonly ITestOutputHelper _out;

    public WindowsEgressClaimsTests(ITestOutputHelper output) => _out = output;

    private static string RepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "AmberTheory.sln")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static IReadOnlyDictionary<string, SingleToolTemplate> Catalog =>
        GovernedTemplateCatalog.All.ToDictionary(t => t.TemplateId, StringComparer.Ordinal);

    [Fact]
    public void EverySocketDenialClaim_IsStillOfTheCommandThatWasMeasured()
    {
        var catalog = Catalog;
        Assert.NotEmpty(WindowsEgressPolicy.SocketDenialMeasuredHarmless);

        foreach (var (id, measured) in WindowsEgressPolicy.SocketDenialMeasuredHarmless)
        {
            Assert.True(catalog.TryGetValue(id, out var template), $"{id} is claimed and is not in the catalog.");
            Assert.True(measured == WindowsEgressPolicy.CommandSha256(template!),
                $"{id}: its command has changed since it was measured. Measure it again (ambertheory-egress prove) or drop the claim; do not edit the hash.");
            Assert.True(WindowsEgressPolicy.MayDenySockets(template!),
                $"{id} is claimed, and is not a Windows template under a restricted token that the AppContainer leaves alone.");
        }

        // The rule's other half, on templates that must never be tagged this way.
        foreach (var template in catalog.Values.Where(t =>
                     t.Tool.Substrate != ToolSubstrate.Windows
                     || t.EgressRule.ToolProcessNeedsNetwork
                     || !t.ToolNeedsLocalSubsystems))
        {
            Assert.False(WindowsEgressPolicy.MayDenySockets(template),
                $"{template.TemplateId} runs under the Linux lease, dials out itself, or keeps the AppContainer: it must not be offered socket denial.");
        }
    }

    [Fact]
    public void EverySocketDenialClaim_IsUnchangedInTheEvidence_AndTheEvidenceIsOfTheseFilters()
    {
        string path = Path.Combine(RepositoryRoot(), "src", "ambertheory-egress", "evidence", "windows-egress-filter.json");
        Assert.True(File.Exists(path), "Templates claim socket denial and there is no measurement on file: run packaging/prove-windows-egress.ps1.");
        var evidence = JsonNode.Parse(File.ReadAllText(path))!;

        Assert.Equal("PASS", evidence["verdict"]!.GetValue<string>());
        // A proof cannot outlive the filters it proved: change one rule and every claim is unproven.
        Assert.True(WindowsEgressFilter.SpecificationSha256 == evidence["filter"]!["specification_sha256"]!.GetValue<string>(),
            "The filters this build installs are not the filters the evidence measured. Run packaging/prove-windows-egress.ps1 again.");
        Assert.Equal(WorkloadSids.EgressNone.Value, evidence["egress_sid"]!.GetValue<string>());
        Assert.False(evidence["elevated"]!.GetValue<bool>(), "The measurement must be made the way AmberTheory launches a tool: unelevated.");

        // The boundary: every socket probe reached untagged and did not reach tagged.
        var sockets = evidence["sockets"]!.AsArray();
        Assert.True(sockets.Count >= 4);
        foreach (var probe in sockets)
        {
            string name = probe!["probe"]!.GetValue<string>();
            Assert.True(probe["untagged"]!.GetValue<string>() is "REACHED" or "ACCEPTED", $"{name}: no positive control.");
            Assert.True(probe["closed"]!.GetValue<bool>(), $"{name}: the tagged tool was not refused.");
        }

        // The work: a claim needs an "unchanged", and a "changed" must not be claimed.
        var rows = evidence["templates"]!["rows"]!.AsArray().ToDictionary(r => r!["id"]!.GetValue<string>(), r => r!, StringComparer.Ordinal);
        var claims = WindowsEgressPolicy.SocketDenialMeasuredHarmless;
        foreach (var (id, measured) in claims)
        {
            Assert.True(rows.TryGetValue(id, out var row), $"{id} is claimed and was not measured.");
            Assert.True(row!["verdict"]!.GetValue<string>() == "unchanged", $"{id} is claimed, and the evidence says its answer changed: {row["why"]}");
            // Evidence written since 2026-11-28 names the command it measured; where it does, it must agree.
            if (row["command_sha256"] is { } command)
            {
                Assert.Equal(measured, command.GetValue<string>());
            }
        }

        var changed = rows.Where(r => r.Value["verdict"]!.GetValue<string>() != "unchanged").Select(r => r.Key).OrderBy(k => k, StringComparer.Ordinal).ToList();
        _out.WriteLine($"{claims.Count} claimed of {rows.Count} measured; not claimed: {string.Join(", ", changed)}");
        Assert.DoesNotContain(changed, claims.ContainsKey);
    }

    /// <summary>
    /// The architecture page states how many templates claim socket denial, of how many the
    /// AppContainer is not applied to. Counted here, so the sentence cannot outlive the table.
    /// </summary>
    [Fact]
    public void TheArchitecturePage_StatesTheNumberOfClaims()
    {
        string page = File.ReadAllText(Path.Combine(RepositoryRoot(), "docs", "ARCHITECTURE-windows-substrate.md"));
        var stated = Regex.Match(page, @"(?<claimed>\d+) of the (?<open>\d+) templates the AppContainer is not applied to claim socket denial");
        Assert.True(stated.Success, "The page no longer states the socket-denial census in the form this test reads.");

        var census = CapabilityManifest.CensusOf(GovernedTemplateCatalog.All);
        Assert.Equal(WindowsEgressPolicy.SocketDenialMeasuredHarmless.Count, int.Parse(stated.Groups["claimed"].Value));
        Assert.Equal(census.Windows - census.NetworkDenied, int.Parse(stated.Groups["open"].Value));
    }

    // ------------------------------------------------------------------------------------------
    // The selector
    // ------------------------------------------------------------------------------------------

    private sealed class InnerSelector(ExecutionSubstrate answer) : IExecutionSubstrateSelector
    {
        public ExecutionSubstrate? For(SingleToolTemplate template, Guid missionId) =>
            template.Tool.Substrate == ToolSubstrate.LinuxLease ? answer : null;
    }

    private static EgressFilterReadback Readback(EgressFilterPresence state) => new(state, 0, 12, $"egress-filter:test ({state})");

    [Fact]
    public void TheSelector_TagsAClaimedTemplate_OnlyWhereTheFilterWasEverInstalled()
    {
        var catalog = Catalog;
        var jails = new NtAclJailManager();
        Func<string, IJobSandbox> jobs = name => new Win32JobSandbox(name);
        var mission = Guid.NewGuid();

        var claimed = catalog[WindowsEgressPolicy.SocketDenialMeasuredHarmless.Keys.OrderBy(k => k, StringComparer.Ordinal).First()];
        var measuredToChange = catalog["sysops-time-sync"];
        var contained = catalog.Values.First(t => t.Tool.Substrate == ToolSubstrate.Windows && !t.ToolNeedsLocalSubsystems);
        var leased = catalog.Values.First(t => t.Tool.Substrate == ToolSubstrate.LinuxLease);

        // Never installed: every launch is what it always was.
        var never = new WindowsEgressSubstrate(jails, jobs, readBack: () => Readback(EgressFilterPresence.Absent));
        foreach (var template in new[] { claimed, measuredToChange, contained, leased })
        {
            Assert.Null(never.For(template, mission));
        }

        // Installed, half there, or unreadable: a claimed template gets the tagged launcher in each
        // case, because only that launcher refuses. Nothing else is touched.
        foreach (var state in new[] { EgressFilterPresence.Present, EgressFilterPresence.Partial, EgressFilterPresence.Unknown })
        {
            var selector = new WindowsEgressSubstrate(jails, jobs, readBack: () => Readback(state));
            var chosen = selector.For(claimed, mission);
            Assert.NotNull(chosen);
            Assert.Equal(WindowsEgressSubstrate.SubstrateName, chosen!.Name);
            Assert.IsType<SuspendedProcessLauncher>(chosen.Launcher);
            Assert.Same(jails, chosen.Jails);

            Assert.Null(selector.For(measuredToChange, mission));
            Assert.Null(selector.For(contained, mission));
            Assert.Null(selector.For(leased, mission));
        }

        // Whatever selector the host already had is asked first, and its answer stands.
        var lease = new ExecutionSubstrate("LinuxLease", jails, jobs, new SuspendedProcessLauncher(new RestrictedTokenProvider()));
        var wrapped = new WindowsEgressSubstrate(jails, jobs, new InnerSelector(lease), () => Readback(EgressFilterPresence.Present));
        Assert.Same(lease, wrapped.For(leased, mission));
        Assert.NotNull(wrapped.For(claimed, mission));
        Assert.NotSame(lease, wrapped.For(claimed, mission));
    }

    /// <summary>
    /// The selector is told the filter is there. The launcher it hands back asks the filter engine
    /// itself, and on a machine where that is not true it refuses: a selector that was wrong, stale
    /// or lied to cannot turn "no sockets" into a tool running with them.
    /// </summary>
    [Fact]
    public async Task TheSelectorsLauncher_AsksTheFilterEngineItself()
    {
        var jails = new NtAclJailManager();
        var mission = Guid.NewGuid();
        var claimed = Catalog[WindowsEgressPolicy.SocketDenialMeasuredHarmless.Keys.OrderBy(k => k, StringComparer.Ordinal).First()];
        var selector = new WindowsEgressSubstrate(jails, name => new Win32JobSandbox(name), readBack: () => Readback(EgressFilterPresence.Present));
        var substrate = selector.For(claimed, mission)!;

        var really = WindowsEgressFilter.ReadBack();
        _out.WriteLine(really.Description);
        string jail = await substrate.Jails.ProvisionJailAsync(mission);
        try
        {
            using var job = substrate.Jobs($"EgressSelector_{mission:N}");
            Task<ProcessExecutionResult> Launch() => substrate.Launcher.LaunchSuspendedInJobAsync(
                @"C:\Windows\System32\cmd.exe", "/c exit 42", jail, job, dropAdminPrivileges: true, timeoutSeconds: 30);

            if (really.State != EgressFilterPresence.Present)
            {
                var refusal = await Assert.ThrowsAsync<SecurityException>(Launch);
                Assert.Contains("NOT launched", refusal.Message);
            }
            else
            {
                var run = await Launch();
                Assert.Equal(42, run.ExitCode);
                Assert.Contains("token:workload-sids=class,mission,egress-none", run.AppliedControls!);
            }
        }
        finally
        {
            await substrate.Jails.DrainAndCleanupJailAsync(jail);
        }
    }

    /// <summary>
    /// A selector nothing composes selects nothing. For a day this one was built, tested and handed to
    /// no engine: the suite was green and no mission could be launched this way. Both hosts are read
    /// as source, for the reason <see cref="CompositionRootTests"/> gives: the test project cannot
    /// reference the WinUI app, and ambertheory-mcp composes inside its entry point.
    ///
    /// What is held: each host gives the engine this selector and no other, and the lease selector is
    /// inside it, so a template that runs under the Linux lease is still asked of the lease first.
    /// </summary>
    [Fact]
    public void BothHosts_GiveTheEngineThisSelector_WithTheLeaseSelectorInsideIt()
    {
        var budget = TimeSpan.FromSeconds(1);
        string console = File.ReadAllText(Path.Combine(RepositoryRoot(), "src", "AmberTheory.UI", "App.xaml.cs"));
        string mcp = File.ReadAllText(Path.Combine(RepositoryRoot(), "src", "ambertheory-mcp", "Program.cs"));

        // The console's engine takes its selector from the container, where the last registration wins.
        var registrations = Regex.Matches(console, @"AddSingleton<IExecutionSubstrateSelector\b[^;]*;", RegexOptions.None, budget);
        string registration = Assert.Single(registrations).Value;
        Assert.Matches(new Regex(@"^AddSingleton<IExecutionSubstrateSelector>\(\s*sp\s*=>\s*new WindowsEgressSubstrate\(", RegexOptions.None, budget), registration);
        Assert.Contains("new LinuxLeaseSubstrate(", registration);

        // ambertheory-mcp builds its engine by hand: what it passes as `substrates:` is the wrapper.
        var composed = Regex.Match(mcp, @"var (?<name>\w+) = new WindowsEgressSubstrate\([^;]*\bleaseSubstrate\);", RegexOptions.None, budget);
        Assert.True(composed.Success, "ambertheory-mcp no longer wraps its lease selector in WindowsEgressSubstrate.");
        string passed = Assert.Single(Regex.Matches(mcp, @"\bsubstrates:\s*(?<value>\w+)\)", RegexOptions.None, budget)).Groups["value"].Value;
        Assert.Equal(composed.Groups["name"].Value, passed);
    }
}
