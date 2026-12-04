using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace AmberTheory.Tests;

/// <summary>
/// R7: The portable Linux lease daemon statically links <c>libbpf</c>, <c>libelf</c>, <c>zlib</c>,
/// <c>zstd</c> and its Rust crate graph, and travels inside both <c>ambertheory-mcp.exe</c> and the
/// community installer. MIT and BSD-2/3-Clause binary redistributions require their copyright and
/// disclaimer texts to travel with the binary, so <c>packaging/THIRD-PARTY-LICENSES.txt</c> is bound
/// mechanically to <c>native/ambertheory-agent/Cargo.lock</c> and copied by
/// <c>packaging/write-distribution-license.ps1</c> into every package layout.
/// </summary>
public sealed class ThirdPartyLicenseTests
{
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

    [Fact]
    public void DaemonThirdPartyLicenses_MatchesCargoLockAndCoversEveryStaticDependency()
    {
        string root = RepositoryRoot();
        string lockPath = Path.Combine(root, "native", "ambertheory-agent", "Cargo.lock");
        string noticesPath = Path.Combine(root, "packaging", "THIRD-PARTY-LICENSES.txt");

        Assert.True(File.Exists(noticesPath),
            "packaging/THIRD-PARTY-LICENSES.txt is missing; generate it with packaging/update-third-party-licenses.ps1.");

        byte[] lockLfBytes = Encoding.UTF8.GetBytes(File.ReadAllText(lockPath).Replace("\r\n", "\n", StringComparison.Ordinal));
        string expectedLockSha = Convert.ToHexString(SHA256.HashData(lockLfBytes)).ToLowerInvariant();

        string notices = File.ReadAllText(noticesPath).Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Contains($"Cargo.lock SHA-256: {expectedLockSha}\n", notices, StringComparison.Ordinal);

        // All four statically linked C libraries in the portable daemon, including BSD binary-form clauses.
        string[] requiredCLibraries =
        {
            "==== c-library libbpf (vendored in libbpf-sys ",
            "--- LICENSE.BSD-2-Clause ---",
            "--- LICENSE.LGPL-2.1 ---",
            "==== c-library libelf (elfutils) ",
            "==== c-library zlib ",
            "==== c-library zstd (libzstd) ",
        };
        foreach (string marker in requiredCLibraries)
        {
            Assert.Contains(marker, notices, StringComparison.Ordinal);
        }

        int zstdIndex = notices.IndexOf("==== c-library zstd (libzstd) ", StringComparison.Ordinal);
        int part2Index = notices.IndexOf("PART 2 — RUST CRATES RESOLVED FOR ", StringComparison.Ordinal);
        Assert.True(zstdIndex >= 0 && part2Index > zstdIndex, "C library section boundaries are malformed.");
        string zstdSection = notices[zstdIndex..part2Index];
        Assert.Contains("Redistribution and use in source and binary forms", zstdSection, StringComparison.Ordinal);

        // Parse every [[package]] block from Cargo.lock and confirm 100% accounting in THIRD-PARTY-LICENSES.txt.
        string lockText = Encoding.UTF8.GetString(lockLfBytes);
        var crateMatches = Regex.Matches(
            lockText,
            @"\[\[package\]\]\nname = ""(?<name>[^""]+)""\nversion = ""(?<version>[^""]+)""",
            RegexOptions.CultureInvariant);

        Assert.True(crateMatches.Count > 80, $"Parsed unexpectedly few packages ({crateMatches.Count}) from Cargo.lock.");

        var resolvedHeaders = Regex.Matches(
                notices,
                @"^==== crate (?<name>\S+) (?<version>\S+) \[(?:linked|build)\] ",
                RegexOptions.Multiline | RegexOptions.CultureInvariant)
            .Select(m => $"{m.Groups["name"].Value}@{m.Groups["version"].Value}")
            .ToHashSet(StringComparer.Ordinal);

        var excludedEntries = Regex.Matches(
                notices,
                @"^  - excluded-crate (?<name>\S+) (?<version>\S+)$",
                RegexOptions.Multiline | RegexOptions.CultureInvariant)
            .Select(m => $"{m.Groups["name"].Value}@{m.Groups["version"].Value}")
            .ToHashSet(StringComparer.Ordinal);

        Assert.Empty(resolvedHeaders.Intersect(excludedEntries, StringComparer.Ordinal));

        var unaccounted = new List<string>();
        foreach (Match pkg in crateMatches)
        {
            string name = pkg.Groups["name"].Value;
            string version = pkg.Groups["version"].Value;
            if (string.Equals(name, "ambertheory-agent", StringComparison.Ordinal))
            {
                continue;
            }

            string key = $"{name}@{version}";
            if (!resolvedHeaders.Contains(key) && !excludedEntries.Contains(key))
            {
                unaccounted.Add(key);
            }
        }

        Assert.True(unaccounted.Count == 0,
            "Cargo.lock packages missing from packaging/THIRD-PARTY-LICENSES.txt: " + string.Join(", ", unaccounted));
    }

    [Fact]
    public void WriteDistributionLicense_StagesThirdPartyNoticesAlongsidePrimaryLicenses()
    {
        string root = RepositoryRoot();
        string script = Path.Combine(root, "packaging", "write-distribution-license.ps1");
        string stage = Path.Combine(Path.GetTempPath(), $"ambertheory-license-stage-{Guid.NewGuid():N}");

        try
        {
            var psi = new ProcessStartInfo("powershell.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (string arg in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, "-Destination", stage })
            {
                psi.ArgumentList.Add(arg);
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("powershell.exe failed to start.");
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            Assert.True(proc.ExitCode == 0, $"write-distribution-license.ps1 exited {proc.ExitCode}: {stderr}");

            string[] expectedFiles =
            {
                "LICENSE-MIT",
                "LICENSE-APACHE",
                "LICENSE-GPL-2.0",
                "NOTICE",
                "COMMERCIAL.md",
                "DISTRIBUTION-NOTICE.txt",
                "THIRD-PARTY-LICENSES.txt",
                "INSTALLER-LICENSE.txt",
            };
            foreach (string name in expectedFiles)
            {
                string full = Path.Combine(stage, name);
                Assert.True(File.Exists(full) && new FileInfo(full).Length > 0, $"Missing or empty staged license file: {name}");
            }

            string distNotice = File.ReadAllText(Path.Combine(stage, "DISTRIBUTION-NOTICE.txt"));
            Assert.Contains("THIRD-PARTY-LICENSES.txt", distNotice, StringComparison.Ordinal);

            string communityTesting = File.ReadAllText(Path.Combine(root, "docs", "COMMUNITY-TESTING.md"));
            Assert.Contains("THIRD-PARTY-LICENSES.txt", communityTesting, StringComparison.Ordinal);
        }
        finally
        {
            try
            {
                if (Directory.Exists(stage))
                {
                    Directory.Delete(stage, recursive: true);
                }
            }
            catch (IOException)
            {
                // Best-effort temp cleanup.
            }
        }
    }
}
