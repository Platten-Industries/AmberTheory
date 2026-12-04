using System;
using System.Collections.Generic;
using System.Linq;

namespace AmberTheory.Host;

/// <summary>
/// Whether a lease somebody asked for may run under an envelope, decided by code alone.
///
/// The somebody may be an agent, and behind the agent may be text an attacker wrote, so what is asked
/// for is treated as input and nothing more. One rule decides: the lease that runs is no wider than
/// the envelope in any dimension. Executables and hosts are the caller's to choose, inside the
/// envelope's lists. Everything else - protected paths, the read-only flag, the duration and the
/// limits - is taken from the envelope and is not the caller's to state at all, because for those a
/// "narrower" request can do harm of its own: a protected path left out, a deadline that cuts a task
/// off part-way.
///
/// What a task last ran under without a refusal is remembered and reused, and it goes through this
/// same decision each time. Remembering widens nothing: it was admitted once, and it is admitted again.
/// </summary>
public abstract record LeaseAdmission
{
    private LeaseAdmission()
    {
    }

    /// <summary>The caller named what it wanted.</summary>
    public const string AsRequested = "as requested";

    /// <summary>The caller named nothing, and this task has run without a refusal before.</summary>
    public const string Remembered = "remembered";

    /// <summary>The caller named nothing and nothing is remembered: one executable, no network.</summary>
    public const string CommandAlone = "the command alone";

    /// <summary>The lease may run. <paramref name="Basis"/> says where its lists came from.</summary>
    public sealed record Admitted(LeaseTemplate Template, string Basis) : LeaseAdmission;

    /// <summary>
    /// Nothing runs. The two lists are what was asked for outside the envelope: what the operator
    /// would have to approve, in a wider envelope, before this request could be admitted.
    /// </summary>
    public sealed record Refused(string Reason, IReadOnlyList<string> OutsideExecutables, IReadOnlyList<string> OutsideHosts) : LeaseAdmission;

    /// <param name="askedExecutables">Null when the caller did not say; empty when it asked for none beyond the command.</param>
    /// <param name="askedHosts">Null when the caller did not say; empty when it asked for no network.</param>
    /// <param name="remembered">What this task last ran under without a refusal, if anything.</param>
    public static LeaseAdmission Decide(LeaseEnvelope envelope, string command, IReadOnlyList<string>? askedExecutables,
        IReadOnlyList<string>? askedHosts, LeaseTemplate? remembered)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        static Refused Malformed(string reason) => new(reason, Array.Empty<string>(), Array.Empty<string>());

        if (!LeaseTemplate.IsGuestPath(command))
        {
            return Malformed($"command '{command}' is not an absolute guest path.");
        }

        if (askedExecutables is { Count: > LeaseTemplate.MaxEntries } || askedHosts is { Count: > LeaseTemplate.MaxEntries })
        {
            return Malformed($"a request names at most {LeaseTemplate.MaxEntries} executables and {LeaseTemplate.MaxEntries} hosts.");
        }

        // A list the caller left unsaid stays as it last ran clean, or at its least. One it stated is
        // exactly what it stated: naming fewer hosts than last time is how a caller narrows.
        var executables = new SortedSet<string>(StringComparer.Ordinal) { command };
        foreach (string executable in askedExecutables ?? remembered?.Executables ?? Array.Empty<string>())
        {
            if (!LeaseTemplate.IsGuestPath(executable))
            {
                return Malformed($"executable '{executable}' is not an absolute guest path.");
            }

            executables.Add(executable);
        }

        var hosts = new List<EgressHostRule>();
        foreach (string host in askedHosts ?? remembered?.EgressHosts ?? Array.Empty<string>())
        {
            if (host is null || !EgressHostRule.TryParse(host, out EgressHostRule rule))
            {
                return Malformed($"'{host}' is not a host rule. Write name, name:port, *.suffix or *.suffix:port, in lower case, never an address.");
            }

            if (!hosts.Contains(rule))
            {
                hosts.Add(rule);
            }
        }

        string[] outsideExecutables = executables.Where(executable => !envelope.Maximum.Executables.Contains(executable, StringComparer.Ordinal)).ToArray();
        string[] outsideHosts = hosts.Where(rule => !envelope.Covers(rule)).Select(rule => rule.ToString()).ToArray();
        if (outsideExecutables.Length + outsideHosts.Length > 0)
        {
            string[] outside = outsideExecutables.Concat(outsideHosts).ToArray();
            return new Refused(
                $"{string.Join(", ", outside)} {(outside.Length == 1 ? "is" : "are")} outside the envelope approved for task class '{envelope.TaskClass}'.",
                outsideExecutables, outsideHosts);
        }

        LeaseTemplate maximum = envelope.Maximum;
        try
        {
            return new Admitted(
                LeaseTemplate.Of(executables, hosts.Select(rule => rule.ToString()), maximum.ProtectedPaths, maximum.ReadOnlyFs,
                    maximum.DurationSeconds, maximum.MaxMemoryBytes, maximum.MaxCpuPercent, maximum.MaxPids),
                askedExecutables is not null || askedHosts is not null ? AsRequested : remembered is not null ? Remembered : CommandAlone);
        }
        catch (FormatException ex)
        {
            // More distinct names under one wildcard than a template holds, and nothing else: every
            // entry was checked above.
            return Malformed(ex.Message);
        }
    }
}
