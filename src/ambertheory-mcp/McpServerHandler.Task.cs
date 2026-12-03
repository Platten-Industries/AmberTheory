using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Host;
using AmberTheory.Infrastructure.Linux;

namespace AmberTheoryMcp;

/// <summary>
/// run_task: a lease written for the call, inside an envelope the operator approved for its class.
///
/// run_command's lease is the request itself, bounded only by the operator's egress policy and the
/// guest's ceiling, and the ceiling admits every system binary. Here the caller names a class of task
/// and what it wants for this one, and <see cref="LeaseAdmission"/> decides: no wider than the
/// envelope, or nothing runs. What a task ran under without a refusal is remembered, narrowed to the
/// hosts it used, so the same call starts next time from a lease known to be enough and no wider.
///
/// Nothing on this endpoint approves an envelope, widens one, or can. That is a command the operator
/// runs in their own terminal (<c>ambertheory-mcp envelope</c>), and its absence from the tool list is the point.
/// </summary>
public partial class McpServerHandler
{
    private readonly TaskEnvelopeStore? _taskEnvelopes;

    /// <summary>What bounds the next request of a task's caller, in the words the refusal profile uses.</summary>
    private const string TaskScope = "the envelope approved for this task class";

    /// <summary>An admitted task: the approval it runs under, the lease it was given, and how it is remembered.</summary>
    private sealed record LeaseTask(LeaseEnvelope Envelope, LeaseTemplate Template, string TaskKey, string Basis);

    private static McpToolDefinition RunTaskTool() => new()
    {
        Name = "run_task",
        Description = "Run one command as a task of a class the operator approved an envelope for. The lease holds what this request names - or, when it names nothing, what the same task last ran under without a refusal - and never more than the envelope: an executable or hostname outside it is refused before any lease exists. The working directory is a workspace the daemon makes for the run and removes after it, and the duration and limits are the envelope's. The result names the lease's template by a digest that is the same for every run of it.",
        InputSchema = JsonSerializer.Deserialize<JsonElement>(@"
        {
            ""type"": ""object"",
            ""additionalProperties"": false,
            ""properties"": {
                ""taskClass"": { ""type"": ""string"", ""description"": ""The task class, as the operator named it in the envelope they approved."" },
                ""command"": { ""type"": ""string"", ""description"": ""The executable to run, as an absolute guest path inside the envelope."" },
                ""args"": { ""type"": ""array"", ""items"": { ""type"": ""string"" }, ""description"": ""Arguments as a vector, already separated."" },
                ""allowedExecPaths"": { ""type"": ""array"", ""items"": { ""type"": ""string"" }, ""description"": ""Other executables the command starts, each inside the envelope. Omit to keep what this task last ran under, or the command alone."" },
                ""allowedEgressHosts"": { ""type"": ""array"", ""items"": { ""type"": ""string"" }, ""description"": ""Hostnames to reach, as name[:port] or *.suffix[:port] (port 443 unless given), each inside the envelope and this server's egress host policy. Omit to keep what this task last ran under, or no network; an empty list asks for no network."" },
                ""traceId"": { ""type"": ""string"", ""description"": ""Optional external orchestrator trace id (LangSmith/OpenTelemetry run id). Correlated into the chained audit ledger and echoed in the auditAnchor result item."" },
                ""clientName"": { ""type"": ""string"", ""description"": ""Optional calling framework name (e.g. langgraph, copilot-studio), recorded with the trace correlation."" }
            },
            ""required"": [""taskClass"", ""command""]
        }")
    };

    private async Task<McpToolCallResult> ExecuteRunTaskAsync(JsonElement args, string actor, CancellationToken ct)
    {
        const string ledgerTool = "mcp-tool-run_task";
        var startedAtUtc = DateTimeOffset.UtcNow;
        var missionId = Guid.NewGuid();

        string? malformed = ReadTaskRequest(args, out string taskClass, out string command, out string[] argv, out string[]? executables, out string[]? hosts);
        if (malformed is not null)
        {
            return await RefuseTaskAsync(malformed, new { taskClass, reason = malformed });
        }

        if (_taskEnvelopes is null)
        {
            return await RefuseTaskAsync("this server has no envelope store, so no task class is approved on it.", new { taskClass });
        }

        LeaseEnvelope? envelope;
        try
        {
            envelope = _taskEnvelopes.Find(taskClass);
        }
        catch (EnvelopeNotInForceException ex)
        {
            // The store's verdict alone. A fault of the database underneath is not caught here: it
            // would be written to the ledger as a task refused for want of an envelope, which it is not.
            return await RefuseTaskAsync(ex.Message, new { taskClass, reason = ex.Message });
        }

        if (envelope is null)
        {
            return await RefuseTaskAsync(
                $"no envelope is approved for task class '{taskClass}'. The operator approves one in their own terminal: ambertheory-mcp envelope <file> --approve <sha256>.",
                new { taskClass });
        }

        string taskKey = TaskEnvelopeStore.TaskKey(envelope, command, argv);
        LeaseAdmission decision = LeaseAdmission.Decide(envelope, command, executables, hosts, _taskEnvelopes.Remembered(taskKey, envelope));

        // The envelope is the second bound on a task's hosts, not a way round the first: what the
        // operator started this server with still has to contain every name the lease would hold.
        // Which bound refused decides what the caller is told would lift it: an operator sent to
        // approve a wider envelope for a name their own server policy excludes gets nowhere.
        string widenedBy = "approving another envelope in their own terminal";
        if (decision is LeaseAdmission.Admitted { Template.EgressHosts.Count: > 0 } named
            && _egressPolicy.AuthorizeHosts(named.Template.EgressHosts).Refusal is { } outsidePolicy)
        {
            decision = new LeaseAdmission.Refused(
                "the envelope allows it, but this server's egress host policy (ambertheory-mcp --egress-host) does not: " + outsidePolicy,
                Array.Empty<string>(),
                named.Template.EgressHosts.Where(rule => !LeaseRefusalProfile.InPolicy(_egressPolicy)(rule)).ToArray());
            widenedBy = "starting this server with the name in --egress-host";
        }

        if (decision is LeaseAdmission.Refused refusal)
        {
            bool outside = refusal.OutsideExecutables.Count + refusal.OutsideHosts.Count > 0;
            return await RefuseTaskAsync(
                refusal.Reason + (outside ? $" Only the operator can widen it, by {widenedBy}." : string.Empty),
                new { taskClass, taskKey, envelopeSha256 = envelope.Sha256, reason = refusal.Reason, outsideExecutables = refusal.OutsideExecutables, outsideHosts = refusal.OutsideHosts });
        }

        var admitted = (LeaseAdmission.Admitted)decision;
        var task = new LeaseTask(envelope, admitted.Template, taskKey, admitted.Basis);
        LeaseSpec lease = admitted.Template.ToLease(missionId, $"{LinuxLeaseSubstrate.DefaultGuestWorkspacesRoot}/{missionId:N}") with
        {
            // What the guest signs into its receipt beside the outcome: which class of task this was,
            // and the exact envelope it ran under. The fields are the bound-execution ones an agent's
            // contract uses, because an envelope is the same kind of thing: an approval, by its hash.
            ExecutionContext = new LeaseExecutionContext(envelope.TaskClass, envelope.Sha256, "local", "stdio", missionId.ToString("N")),
        };

        // Durable before any effect, as an agent's admission is: no row, no run. The row names the
        // command and its arguments, as run_command's admission does: taskKey is only their hash, and
        // a server that dies between the daemon starting the task and the execution row would
        // otherwise leave a ledger that says something was admitted and cannot say what.
        await AppendScrubbedLogAsync(missionId, ledgerTool, "TASK_ADMITTED",
            JsonSerializer.Serialize(new
            {
                taskClass, taskKey, command, args = argv, envelopeSha256 = envelope.Sha256, templateSha256 = admitted.Template.Sha256,
                basis = admitted.Basis, template = admitted.Template.CanonicalJson,
            }), actor, ct);

        var execution = JsonSerializer.SerializeToElement(new
        {
            command, args = argv, workingDirectory = lease.WorkingDirectory, allowNetwork = lease.AllowNetwork,
            timeoutSeconds = lease.LeaseDurationSeconds,
        });
        McpToolCallResult result = await ExecuteRunCommandAsync(execution, ct, "run_task", lease, task);
        result.Content.Add(new McpContentItem
        {
            Type = "text",
            Text = JsonSerializer.Serialize(new
            {
                task = new { taskClass, taskKey, envelopeSha256 = envelope.Sha256, templateSha256 = admitted.Template.Sha256, basis = admitted.Basis },
            }),
        });
        return result;

        // A refusal is a run with a record, as it is for run_command: the bundle for it says nothing
        // ran and why, and the ledger keeps what was asked for outside the envelope.
        async Task<McpToolCallResult> RefuseTaskAsync(string reason, object details)
        {
            await AppendScrubbedLogAsync(missionId, ledgerTool, "TASK_REFUSED", JsonSerializer.Serialize(details), actor, ct);
            var facts = NewLeaseFacts(missionId, ledgerTool, actor, startedAtUtc, command, string.Join(" ", argv), string.Empty, 0);
            facts.TemplateSha256 = "none: the call was refused before a lease was authored";
            facts.WorkspacePath = null;
            facts.DeclaredEgress = "none: nothing was admitted";
            facts.Admission = $"Refused: {reason}";
            facts.ExecutionState = "Refused";
            facts.TerminalReason = reason;
            await SealLeaseFactsAsync(facts);
            return new McpToolCallResult
            {
                IsError = true,
                Content = new List<McpContentItem>
                {
                    new()
                    {
                        Type = "text",
                        Text = $"[AMBERTHEORY POLICY] run_task was refused before any lease was requested: {Scrub(reason)} " +
                               "This is a check in the MCP host, not a kernel denial.\n" +
                               $"[AMBERTHEORY RUN RECORD] mission {missionId:D} — export it with the export_run_record tool.",
                    },
                },
            };
        }
    }

    /// <summary>
    /// The request's fields, or why it is not a request. Only what a caller may decide is accepted:
    /// naming a working directory, a duration or a limit is refused, not ignored, because a field that
    /// is accepted and dropped reads back to its caller as granted.
    /// </summary>
    private static string? ReadTaskRequest(JsonElement args, out string taskClass, out string command, out string[] argv,
        out string[]? executables, out string[]? hosts)
    {
        taskClass = command = string.Empty;
        argv = Array.Empty<string>();
        executables = hosts = null;
        if (args.ValueKind != JsonValueKind.Object)
        {
            return "its arguments are not an object.";
        }

        foreach (JsonProperty field in args.EnumerateObject())
        {
            if (field.Name is not ("taskClass" or "command" or "args" or "allowedExecPaths" or "allowedEgressHosts" or "traceId" or "clientName"))
            {
                return $"'{field.Name}' is not a field of run_task. The working directory, the duration and the limits are the envelope's, not the caller's.";
            }
        }

        taskClass = args.TryGetProperty("taskClass", out var named) && named.ValueKind == JsonValueKind.String ? named.GetString()! : string.Empty;
        if (!LeaseEnvelope.IsTaskClass(taskClass))
        {
            return "taskClass is required: the class's name, as the operator wrote it in the envelope.";
        }

        command = args.TryGetProperty("command", out var asked) && asked.ValueKind == JsonValueKind.String ? asked.GetString()! : string.Empty;
        if (command.Length == 0)
        {
            return "command is required: the executable to run, as an absolute guest path.";
        }

        static bool Strings(JsonElement source, string name, out string[]? values)
        {
            values = null;
            if (!source.TryGetProperty(name, out var list))
            {
                return true;
            }

            if (list.ValueKind != JsonValueKind.Array || list.EnumerateArray().Any(entry => entry.ValueKind != JsonValueKind.String))
            {
                return false;
            }

            values = list.EnumerateArray().Select(entry => entry.GetString()!).ToArray();
            return true;
        }

        if (!Strings(args, "args", out string[]? vector) || !Strings(args, "allowedExecPaths", out executables) || !Strings(args, "allowedEgressHosts", out hosts))
        {
            return "args, allowedExecPaths and allowedEgressHosts are each a list of strings.";
        }

        argv = vector ?? Array.Empty<string>();
        return null;
    }

    /// <summary>A host a task's next request may name: inside its envelope and inside this server's own policy.</summary>
    private Func<string, bool> TaskMayName(LeaseTask task) => rule =>
        EgressHostRule.TryParse(rule, out EgressHostRule parsed) && task.Envelope.Covers(parsed) && LeaseRefusalProfile.InPolicy(_egressPolicy)(rule);

    /// <summary>
    /// The kernel names a refused executable by inode and no path, so the profile cannot say which
    /// one it was. What can be said without guessing is what else the envelope allows.
    /// </summary>
    private static string? TaskExecutablesNotHeld(LeaseTask task, LeaseRefusalProfile refused)
    {
        if (refused.RefusedExecInodes.Count == 0 && refused.ExecRefusalsNotNamed is null or 0)
        {
            return null;
        }

        string[] notHeld = task.Envelope.Maximum.Executables.Except(task.Template.Executables, StringComparer.Ordinal).ToArray();
        return notHeld.Length == 0
            ? "the envelope allows no executable this lease did not hold: only the operator can widen it"
            : $"the envelope also allows {string.Join(", ", notHeld)}: a request may name any of them in allowedExecPaths";
    }

    /// <summary>
    /// A lease that names no host has no proxy, so the kernel refuses what it dials and reports an
    /// address with no name. The profile cannot say which host that was. It can say that it happened,
    /// and which hosts a request may name.
    /// </summary>
    private string? TaskNetworkNotHeld(LeaseTask task, LeaseRefusalProfile refused)
    {
        if (task.Template.EgressHosts.Count > 0 || refused.KernelNetworkRefusals is not > 0)
        {
            return null;
        }

        string[] mayName = task.Envelope.Maximum.EgressHosts.Where(TaskMayName(task)).ToArray();
        return $"this lease named no host, so it had no proxy to name what it dialled: the kernel refused {refused.KernelNetworkRefusals} connection attempt(s). "
            + (mayName.Length == 0
                ? "The envelope and this server's egress host policy allow no host between them: only the operator can widen that."
                : $"The envelope allows {string.Join(", ", mayName)}: a request may name any of them in allowedEgressHosts.");
    }

    private static string TaskLine(LeaseTask task) =>
        $"[AMBERTHEORY TASK] class {task.Envelope.TaskClass}, envelope sha256:{task.Envelope.Sha256}, template sha256:{task.Template.Sha256} ({task.Basis})";

    /// <summary>
    /// Remembers the lease a task just ran under, when the run shows it was enough: it succeeded,
    /// under an enforcing lease, and reached for no host and no executable the lease did not hold.
    /// "No host" is the proxy's account where the lease had one, and the kernel's count of refused
    /// connections where it had none. A connection a tool dialled past its proxy is refused by
    /// address whatever the lease names, and is not held against the lease.
    /// That is a measurement of one run, not a proof about the next; a later run that takes another
    /// path is refused what this lease lacks, and says so.
    ///
    /// What is remembered is what the run used, not what was asked for. The proxy's own list of the
    /// hosts it carried is in the guest's signed outcome, so a host rule that carried nothing is left
    /// out: otherwise a caller that asked for the whole envelope would be remembered as needing all
    /// of it, and every task would settle at its widest. Executables are kept as granted, because
    /// nothing records which of them ran. Leaving a rule out can only cost a refusal later, which
    /// names the rule and which the caller may ask for again; it can never widen anything.
    /// </summary>
    private async Task<string?> RememberIfSufficientAsync(LeaseTask task, Guid missionId, string ledgerTool,
        ProcessExecutionResult result, LeaseRefusalProfile refused, string actor, CancellationToken ct)
    {
        // A run under what is already remembered has nothing new to record.
        if (_taskEnvelopes is null || task.Basis == LeaseAdmission.Remembered
            || result.ExitCode != 0 || result.TimedOut || result.Lease is not { Installed: true, Enforcing: true } lease || !refused.LacksNothing
            // A lease that named no host had no proxy, so what it dialled was refused in the kernel and
            // is in no list of missing hosts: the kernel's count is the only account of it. A count
            // that is not known is not a count of none.
            || task.Template.EgressHosts.Count == 0 && refused.KernelNetworkRefusals is not 0)
        {
            return null;
        }

        LeaseTemplate ran = task.Template, used = ran;
        string[] unused = lease.EgressHosts is { } carried
            ? ran.EgressHosts.Where(rule => !carried.Any(host => Carries(rule, host))).ToArray()
            : Array.Empty<string>();
        if (unused.Length > 0)
        {
            used = LeaseTemplate.Of(ran.Executables, ran.EgressHosts.Except(unused, StringComparer.Ordinal), ran.ProtectedPaths, ran.ReadOnlyFs,
                ran.DurationSeconds, ran.MaxMemoryBytes, ran.MaxCpuPercent, ran.MaxPids);
        }

        try
        {
            _taskEnvelopes.Remember(task.TaskKey, task.Envelope, used, missionId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The run happened and its record is still to be sealed: a store that will not take a
            // row must not turn a finished run into a failed call. Nothing is remembered, and it says so.
            return $"[AMBERTHEORY TASK] this run lacked no host and no executable, but its template could not be remembered ({ex.GetType().Name}); the next call starts from what it names.";
        }

        await AppendScrubbedLogAsync(missionId, ledgerTool, "TEMPLATE_REMEMBERED",
            JsonSerializer.Serialize(new
            {
                taskClass = task.Envelope.TaskClass, taskKey = task.TaskKey, envelopeSha256 = task.Envelope.Sha256,
                ranUnderSha256 = ran.Sha256, templateSha256 = used.Sha256, hostRulesNotUsed = unused,
                kernelRefusalsByHook = refused.KernelRefusalsByHook,
            }), actor, ct);
        return $"[AMBERTHEORY TASK] this run lacked no host and no executable, so its template is remembered as sha256:{used.Sha256}"
            + (unused.Length == 0 ? string.Empty : $", without the host rule(s) it did not use ({string.Join(", ", unused)})")
            + ": the same call, naming nothing, runs under it next time.";
    }

    /// <summary>Whether a host the proxy carried is one <paramref name="rule"/> admits.</summary>
    private static bool Carries(string rule, string host) =>
        EgressHostRule.TryParse(rule, out EgressHostRule granted) && EgressHostRule.TryParse(host, out EgressHostRule reached) && granted.Covers(reached);
}
