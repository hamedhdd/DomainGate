using System.Security.Cryptography;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;
using DomainGate.Setup.Core.Steps;

namespace DomainGate.Setup.Core;

/// <summary>
/// Orchestrates DomainGate Domain Controller / AD setup steps in transactional upgrade order:
/// 1. Read-only preflight + master key conflict checks (before touching any running service)
/// 2. Optional gMSA provisioning
/// 3. Stop running service and wait for process exit (releasing .exe/.dll locks)
/// 4. Snapshot existing binaries/config, copy new binaries, harden ACLs, write config
/// 5. Configure service, safely migrate legacy v1.3.0 Registry key, and start service
/// Automatic rollback restores original binaries/config and restarts the old service if any step fails after stopping it.
/// </summary>
public sealed class SetupOrchestrator
{
    private readonly IReadOnlyList<ISetupStep> _steps;
    private readonly IProcessRunner? _rollbackRunner;
    private readonly UpgradeRollbackContext? _rollbackContext;

    public SetupOrchestrator(
        IReadOnlyList<ISetupStep> steps,
        IProcessRunner? rollbackRunner = null,
        UpgradeRollbackContext? rollbackContext = null)
    {
        _steps = steps;
        _rollbackRunner = rollbackRunner;
        _rollbackContext = rollbackContext;
    }

    public static SetupOrchestrator CreateDefault(
        ICertificateInspector? certInspector = null,
        IProcessRunner? runner = null,
        IServiceRegistryKeyStore? registryKeyStore = null,
        IWindowsServiceLifecycle? serviceLifecycle = null)
    {
        var ci = certInspector ?? new CertificateInspector();
        var pr = runner ?? new SafeProcessRunner();
        var rks = registryKeyStore ?? new WindowsServiceRegistryKeyStore();
        var sl = serviceLifecycle ?? new WindowsServiceLifecycle(pr);
        var rollback = new UpgradeRollbackContext();

        return new SetupOrchestrator([
            new PreflightUpgradeValidationStep(rks),
            new ProvisionGmsaStep(pr),
            new StopExistingServiceStep(sl, rollback),
            new CopyServerBinariesAndHardenAclStep(rks, rollback),
            new WriteServerConfigStep(ci, rollback),
            new InstallWindowsServiceStep(pr, rks, sl, rollback),
            new ConfigureFirewallStep(pr),
            new DeploySysvolAdmxStep(),
            new CreateDomainGpoStep(pr),
            new CreateAdSecurityGroupsStep(pr),
            new StageEndpointMsiStep(),
            new PostInstallHealthCheckStep()
        ], pr, rollback);
    }

    public static string GenerateHaMasterKeyBase64()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            return Convert.ToBase64String(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public async Task<SetupExecutionSummary> ExecuteAsync(
        WizardInstallOptions options,
        IProgress<SetupProgressEvent>? progress = null,
        CancellationToken ct = default)
    {
        var results = new List<InstallStepResult>(_steps.Count + 1);
        bool allOk = true;

        try
        {
            for (int i = 0; i < _steps.Count; i++)
            {
                var step = _steps[i];
                if (!step.ShouldRun(options))
                {
                    var skipped = new InstallStepResult(step.StepId, step.StepName, true, true, "Skipped by wizard selection.", []);
                    results.Add(skipped);
                    progress?.Report(new SetupProgressEvent(i + 1, _steps.Count, step.StepName, "Skipped", skipped.Message));
                    continue;
                }

                progress?.Report(new SetupProgressEvent(i + 1, _steps.Count, step.StepName, "Running", "Executing..."));
                InstallStepResult res;
                try
                {
                    res = await step.ExecuteAsync(options, ct);
                }
                catch (Exception ex)
                {
                    res = new InstallStepResult(step.StepId, step.StepName, false, false, $"Unexpected error: {ex.Message}", []);
                }

                results.Add(res);
                progress?.Report(new SetupProgressEvent(i + 1, _steps.Count, step.StepName, res.Succeeded ? "Succeeded" : "Failed", res.Message));

                if (!res.Succeeded)
                {
                    allOk = false;
                    // Abort pipeline on any preflight, gMSA, stop, copy, config, or service failure
                    if (step.StepId is "preflight-upgrade" or "provision-gmsa" or "stop-service" or "copy-server" or "write-config" or "windows-service")
                        break;
                }
            }

            // If an upgrade failed AFTER stopping the previous running service, restore original binaries/config and restart it
            if (!allOk && !options.DryRun && _rollbackContext is { ServiceWasStoppedForUpgrade: true, ServiceRestartedByUpgrade: false })
            {
                var rollbackWarnings = new List<string>();
                try
                {
                    if (!string.IsNullOrWhiteSpace(_rollbackContext.InstallDirectory))
                    {
                        _rollbackContext.RestoreBinariesAndConfig(_rollbackContext.InstallDirectory);
                    }

                    bool restarted = false;
                    if (_rollbackRunner is not null)
                    {
                        var startRes = await _rollbackRunner.RunAsync("sc.exe", ["start", options.ServiceName], ct);
                        restarted = startRes.ExitCode == 0 || startRes.StandardOutput.Contains("1056");
                    }

                    string rollbackMsg = restarted
                        ? $"Upgrade failed after stopping '{options.ServiceName}'; restored previous binaries/config and restarted the existing service to prevent MFA outage."
                        : $"Upgrade failed after stopping '{options.ServiceName}'; restored previous binaries/config, but automatic service restart failed — start '{options.ServiceName}' manually.";
                    results.Add(new InstallStepResult("upgrade-rollback", "Rollback and restart previous service", restarted, false, rollbackMsg, rollbackWarnings));
                    progress?.Report(new SetupProgressEvent(_steps.Count, _steps.Count, "Rollback and restart previous service", restarted ? "Succeeded" : "Failed", rollbackMsg));
                }
                catch (Exception ex)
                {
                    string err = $"Upgrade rollback encountered an error: {ex.Message}";
                    results.Add(new InstallStepResult("upgrade-rollback", "Rollback and restart previous service", false, false, err, rollbackWarnings));
                }
            }

            // Apply deferred non-elevated test-mode ACLs once all writes/rollback have finished
            if (!options.DryRun && _rollbackContext is { DeferredNonElevatedAclHardening: true } && !string.IsNullOrWhiteSpace(_rollbackContext.InstallDirectory))
            {
                var aclWarnings = new List<string>();
                string dataDir = Path.Combine(_rollbackContext.InstallDirectory, "data");
                if (Directory.Exists(dataDir))
                    NtfsAclHardener.HardenDataDirectory(dataDir, _rollbackContext.ServiceAccount ?? options.ServiceAccount, aclWarnings);
                if (Directory.Exists(_rollbackContext.InstallDirectory))
                    NtfsAclHardener.HardenInstallDirectory(_rollbackContext.InstallDirectory, _rollbackContext.ServiceAccount ?? options.ServiceAccount, aclWarnings);
            }
        }
        finally
        {
            _rollbackContext?.Dispose();
        }

        string consoleUrl = $"https://{options.ListenFqdn}:{options.Port}/";
        string pwFile = Path.Combine(options.InstallDirectory, "data", "initial-admin-password.txt");
        return new SetupExecutionSummary(allOk, options.DryRun, consoleUrl, pwFile, results);
    }
}
