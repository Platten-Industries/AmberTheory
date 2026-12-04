using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AmberTheory.Core;
using AmberTheory.Core.Enums;
using AmberTheory.Core.Interfaces;
using AmberTheory.Core.Models;
using AmberTheory.Infrastructure.Data;
using AmberTheory.Infrastructure.Data.Audit;
using AmberTheory.Infrastructure.Data.Templates;
using AmberTheory.Infrastructure.Network.Http;
using AmberTheory.Infrastructure.Network.Identity;
using AmberTheory.Infrastructure.Network.Vertex;
using AmberTheory.Infrastructure.Windows.Jails;
using AmberTheory.Infrastructure.Windows.JobObjects;
using AmberTheory.Infrastructure.Windows.Process;
using AmberTheory.Infrastructure.Windows.Security;
using AmberTheory.Infrastructure.Windows.Vault;

namespace AmberTheory.Tests;

public static class DiagnosticVerificationRunner
{
    public static async Task<bool> RunVerificationAsync()
    {
        // 1. Initialize Infrastructure Components
        var restrictedTokenProvider = new RestrictedTokenProvider();
        var jailManager = new NtAclJailManager();
        var processLauncher = new SuspendedProcessLauncher(restrictedTokenProvider);
        var vault = new DpapiCredentialVault();
        var tokenLifecycleManager = new TokenLifecycleManager(vault);
        var (httpClient, firewall) = HardenedHttpClientFactory.CreateHardenedClient();
        var vertexClient = new VertexAiStreamClient(httpClient, firewall, vault, tokenLifecycleManager);
        var storageContext = new SqliteStorageContext();
        var auditLedger = new SqliteChainedAuditLedger(storageContext);
        var templateRegistry = new SqliteTemplateRegistry(storageContext);
        var credentialSanitizer = new AmberTheory.Infrastructure.Network.Identity.PromptCredentialSanitizer();
        var revocationManager = new AmberTheory.Infrastructure.Network.Identity.IncidentRevocationManager(auditLedger);

        Func<string, IJobSandbox> jobSandboxFactory = name => new Win32JobSandbox(name);

        var engine = new LeaseExecutionEngine(
            jailManager,
            processLauncher,
            vertexClient,
            auditLedger,
            jobSandboxFactory,
            semanticMemoryIndex: null,
            dlpSanitizer: null,
            credentialSanitizer: credentialSanitizer,
            revocationManager: revocationManager);


        // 2. Perform Startup Orphan Sweep
        int swept = await jailManager.SweepOrphanJailsAsync();

        // 3. Load Templates
        var templates = await templateRegistry.GetAllTemplatesAsync();

        const string SmokeTestTemplateId = "net-dns-audit";
        var template = await templateRegistry.GetTemplateByIdAsync(SmokeTestTemplateId);
        if (template is not null)
        {
            var stdoutList = new List<string>();
            var aiList = new List<string>();

            await foreach (var chunk in engine.ExecuteLeaseAsync(template, new Dictionary<string, string>(), "Operator_SecOpsTier1"))
            {
                if (chunk.ChunkType == LeaseChunkType.Stdout)
                    stdoutList.Add(chunk.Content);
                else if (chunk.ChunkType == LeaseChunkType.AiToken)
                    aiList.Add(chunk.Content);
            }

            // 4. Verify Chained Audit Ledger
            bool isValid = await auditLedger.VerifyLedgerIntegrityAsync();
            var logs = await auditLedger.GetAuditLogsAsync();

            return isValid && logs.Count > 0;
        }

        return false;
    }
}
