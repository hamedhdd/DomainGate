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
    private readonly IWindowsServiceLifecycle? _rollbackLifecycle;
    private readonly ICertificateInspector? _rollbackCertInspector;
    private readonly UpgradeRollbackContext? _rollbackContext;

    public SetupOrchestrator(
        IReadOnlyList<ISetupStep> steps,
        IProcessRunner? rollbackRunner = null,
        UpgradeRollbackContext? rollbackContext = null,
        IWindowsServiceLifecycle? rollbackLifecycle = null,
        ICertificateInspector? rollbackCertInspector = null)
    {
        _steps = steps;
        _rollbackRunner = rollbackRunner;
        _rollbackContext = rollbackContext;
        _rollbackLifecycle = rollbackLifecycle;
        _rollbackCertInspector = rollbackCertInspector;
    }

    public static SetupOrchestrator CreateDefault(
        ICertificateInspector? certInspector = null,
        IProcessRunner? runner = null,
        IServiceRegistryKeyStore? registryKeyStore = null,
        IWindowsServiceLifecycle? serviceLifecycle = null,
        ISetupStep? healthCheckStepOverride = null)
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
            new CopyServerBinariesAndHardenAclStep(rks, rollback, sl),
            new WriteServerConfigStep(ci, rollback),
            new InstallWindowsServiceStep(pr, rks, sl, rollback),
            new ConfigureFirewallStep(pr),
            new DeploySysvolAdmxStep(),
            new CreateDomainGpoStep(pr),
            new CreateAdSecurityGroupsStep(pr),
            new StageEndpointMsiStep(),
            healthCheckStepOverride ?? new PostInstallHealthCheckStep(sl)
        ], pr, rollback, sl, ci);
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
        bool shouldRollbackUpgrade = false;
        bool rollbackPerformed = false;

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

                if (ct.IsCancellationRequested)
                {
                    allOk = false;
                    shouldRollbackUpgrade = true;
                    var cancelledRes = new InstallStepResult(step.StepId, step.StepName, false, false, "Installation cancelled by caller.", []);
                    results.Add(cancelledRes);
                    progress?.Report(new SetupProgressEvent(i + 1, _steps.Count, step.StepName, "Failed", cancelledRes.Message));
                    break;
                }

                progress?.Report(new SetupProgressEvent(i + 1, _steps.Count, step.StepName, "Running", "Executing..."));
                InstallStepResult res;
                try
                {
                    res = await step.ExecuteAsync(options, ct);
                }
                catch (OperationCanceledException)
                {
                    res = new InstallStepResult(step.StepId, step.StepName, false, false, "Step cancelled by caller.", []);
                    shouldRollbackUpgrade = true;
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
                    // Roll back whenever any post-stop binary/config/service/health-check step fails (including startup crashes!)
                    if (step.StepId is "copy-server" or "write-config" or "windows-service" or "health-check")
                    {
                        shouldRollbackUpgrade = true;
                    }

                    // Abort pipeline on any preflight, gMSA, stop, copy, config, service, or cancellation failure
                    if (step.StepId is "preflight-upgrade" or "provision-gmsa" or "stop-service" or "copy-server" or "write-config" or "windows-service" || ct.IsCancellationRequested)
                        break;
                }
            }

            // Transactional rollback: runs with an INDEPENDENT bounded CancellationToken (never the run's canceled ct),
            // stops any crashing/unhealthy new version, restores binaries/config/ACLs/previous service account independently,
            // and ALWAYS attempts to restart the previous working service even if partial file cleanup fails.
            if (!allOk && !options.DryRun && shouldRollbackUpgrade && _rollbackContext is { ServiceWasStoppedForUpgrade: true })
            {
                rollbackPerformed = true;
                using var rollbackCts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                CancellationToken rct = rollbackCts.Token;
                var rollbackWarnings = new List<string>();
                bool filesRestored = true;
                bool restarted = false;

                try
                {
                    // 1. Disarm SCM crash-recovery restarts & disable service startup BEFORE stopping/restoring files so
                    // Windows SCM cannot restart a crashed new binary mid-copy (preventing file locks & mixed assemblies!).
                    if (_rollbackRunner is not null)
                    {
                        try
                        {
                            await _rollbackRunner.RunAsync("sc.exe", ["failure", options.ServiceName, "reset=", "0", "actions=", string.Empty], rct);
                            await _rollbackRunner.RunAsync("sc.exe", ["config", options.ServiceName, "start=", "disabled"], rct);
                        }
                        catch (Exception ex)
                        {
                            rollbackWarnings.Add($"Rollback SCM disarm warning: {ex.Message}");
                        }
                    }

                    // 2. Stop any newly started / crashing / unhealthy service now that SCM cannot auto-restart it
                    if (_rollbackLifecycle is not null)
                    {
                        try
                        {
                            await _rollbackLifecycle.StopAndWaitAsync(options.ServiceName, TimeSpan.FromSeconds(15), rct);
                        }
                        catch (Exception ex)
                        {
                            rollbackWarnings.Add($"Rollback stop warning: {ex.Message}");
                        }
                    }

                    // 3. Restore original binaries and appsettings.Production.json (best-effort per file; never aborts restart)
                    if (!string.IsNullOrWhiteSpace(_rollbackContext.InstallDirectory))
                    {
                        try
                        {
                            filesRestored = _rollbackContext.RestoreBinariesAndConfig(_rollbackContext.InstallDirectory, rollbackWarnings);
                        }
                        catch (Exception ex)
                        {
                            filesRestored = false;
                            rollbackWarnings.Add($"Rollback file restoration warning: {ex.Message}");
                        }
                    }

                    // 4. Revoke newly granted TLS private-key Read ACL on rollback, and restore previous NTFS/TLS/SCM state
                    if (!string.IsNullOrWhiteSpace(_rollbackContext.GrantedTlsPrivateKeyPath)
                        && !string.IsNullOrWhiteSpace(_rollbackContext.GrantedTlsPrivateKeyAccount)
                        && _rollbackCertInspector is not null)
                    {
                        bool sameThumbprintAndAccount = string.Equals(_rollbackContext.PreviousTlsThumbprint, options.TlsCertThumbprint.Trim().Replace(" ", "").Replace(":", ""), StringComparison.OrdinalIgnoreCase)
                            && string.Equals(_rollbackContext.PreviousServiceSnapshot?.ServiceAccount, _rollbackContext.GrantedTlsPrivateKeyAccount, StringComparison.OrdinalIgnoreCase);
                        if (!sameThumbprintAndAccount)
                        {
                            try
                            {
                                var revRes = _rollbackCertInspector.RevokePrivateKeyReadAccess(
                                    _rollbackContext.GrantedTlsPrivateKeyPath, _rollbackContext.GrantedTlsPrivateKeyAccount);
                                if (!revRes.Succeeded)
                                    rollbackWarnings.Add($"Rollback TLS key ACL revoke warning: {revRes.Message}");
                            }
                            catch (Exception ex)
                            {
                                rollbackWarnings.Add($"Rollback TLS key ACL revoke warning: {ex.Message}");
                            }
                        }
                    }

                    // If service account changed during upgrade, restore NTFS ACLs + TLS private-key Read ACL + SCM obj=/binPath=/sidtype
                    var prevSnap = _rollbackContext.PreviousServiceSnapshot;
                    string? prevAccount = prevSnap?.ServiceAccount;
                    if (_rollbackContext.AclsModified && !string.IsNullOrWhiteSpace(prevAccount) && !string.IsNullOrWhiteSpace(_rollbackContext.InstallDirectory))
                    {
                        try
                        {
                            NtfsAclHardener.HardenInstallDirectory(_rollbackContext.InstallDirectory, prevAccount, rollbackWarnings);
                            string dataDir = Path.Combine(_rollbackContext.InstallDirectory, "data");
                            if (Directory.Exists(dataDir))
                                NtfsAclHardener.HardenDataDirectory(dataDir, prevAccount, rollbackWarnings);
                        }
                        catch (Exception ex)
                        {
                            rollbackWarnings.Add($"Rollback NTFS ACL restoration warning for '{prevAccount}': {ex.Message}");
                        }

                        if (!string.IsNullOrWhiteSpace(_rollbackContext.PreviousTlsThumbprint) && _rollbackCertInspector is not null)
                        {
                            try
                            {
                                var pkRes = _rollbackCertInspector.GrantPrivateKeyReadAccess(_rollbackContext.PreviousTlsThumbprint, prevAccount);
                                if (!pkRes.Succeeded)
                                    rollbackWarnings.Add($"Rollback TLS key ACL warning: {pkRes.Message}");
                            }
                            catch (Exception ex)
                            {
                                rollbackWarnings.Add($"Rollback TLS key ACL warning: {ex.Message}");
                            }
                        }
                    }

                    if (_rollbackContext.ServiceConfigModified && prevSnap is not null && _rollbackRunner is not null)
                    {
                        try
                        {
                            var restoreArgs = new List<string> { "config", options.ServiceName };
                            if (!string.IsNullOrWhiteSpace(prevSnap.BinPath))
                            {
                                restoreArgs.Add("binPath=");
                                restoreArgs.Add(prevSnap.BinPath);
                            }
                            if (!string.IsNullOrWhiteSpace(prevSnap.ServiceAccount))
                            {
                                restoreArgs.AddRange(InstallWindowsServiceStep.BuildServiceAccountArguments(prevSnap.ServiceAccount, rollbackWarnings));
                            }
                            if (restoreArgs.Count > 2)
                            {
                                var cfgBack = await _rollbackRunner.RunAsync("sc.exe", restoreArgs, rct);
                                if (cfgBack.ExitCode != 0)
                                    rollbackWarnings.Add($"Rollback sc.exe config warning: {cfgBack.StandardOutput} {cfgBack.StandardError}".Trim());
                            }
                            if (prevSnap.ServiceSidType.HasValue)
                            {
                                string sidMode = prevSnap.ServiceSidType.Value switch
                                {
                                    1 => "unrestricted",
                                    3 => "restricted",
                                    _ => "none"
                                };
                                await _rollbackRunner.RunAsync("sc.exe", ["sidtype", options.ServiceName, sidMode], rct);
                            }
                        }
                        catch (Exception ex)
                        {
                            rollbackWarnings.Add($"Rollback SCM account restoration warning: {ex.Message}");
                        }
                    }
                }
                finally
                {
                    // 5. Re-enable previous service start type (preserving delayed-auto/demand/etc.) & SCM crash recovery, then restart
                    string restoredStartType = !string.IsNullOrWhiteSpace(_rollbackContext?.PreviousServiceSnapshot?.StartType)
                        ? _rollbackContext!.PreviousServiceSnapshot!.StartType!
                        : "auto";
                    if (_rollbackRunner is not null)
                    {
                        try
                        {
                            await _rollbackRunner.RunAsync("sc.exe", ["config", options.ServiceName, "start=", restoredStartType], rct);
                            await _rollbackRunner.RunAsync("sc.exe", ["failure", options.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/30000"], rct);
                        }
                        catch (Exception ex)
                        {
                            rollbackWarnings.Add($"Rollback SCM re-enable warning: {ex.Message}");
                        }
                    }

                    try
                    {
                        if (_rollbackLifecycle is not null)
                        {
                            restarted = await _rollbackLifecycle.StartAndVerifyRunningAsync(options.ServiceName, TimeSpan.FromSeconds(15), rct);
                        }
                        else if (_rollbackRunner is not null)
                        {
                            var startRes = await _rollbackRunner.RunAsync("sc.exe", ["start", options.ServiceName], rct);
                            restarted = startRes.ExitCode == 0 || startRes.StandardOutput.Contains("1056");
                        }
                    }
                    catch (Exception ex)
                    {
                        rollbackWarnings.Add($"Rollback service restart error: {ex.Message}");
                    }
                }

                string fileState = filesRestored ? "restored previous binaries/config" : "partially restored binaries/config (see warnings)";
                string rollbackMsg = restarted
                    ? $"Upgrade failed after stopping '{options.ServiceName}'; {fileState} and restarted the previous service to prevent MFA outage."
                    : $"Upgrade failed after stopping '{options.ServiceName}'; {fileState}, but automatic service restart failed — start '{options.ServiceName}' manually.";
                results.Add(new InstallStepResult("upgrade-rollback", "Rollback and restart previous service", restarted && filesRestored, false, rollbackMsg, rollbackWarnings));
                progress?.Report(new SetupProgressEvent(_steps.Count, _steps.Count, "Rollback and restart previous service", restarted && filesRestored ? "Succeeded" : "Failed", rollbackMsg));
            }
            else if (!allOk && !options.DryRun && shouldRollbackUpgrade && _rollbackContext is { ServiceCreatedByThisRun: true, ServiceWasStoppedForUpgrade: false })
            {
                // Fresh-install rollback: stop and delete the newly created service so a failed fresh install
                // never leaves behind an orphaned service (e.g. LocalSystem) or causes a retry to look like an upgrade.
                rollbackPerformed = true;
                using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                CancellationToken rct = cleanupCts.Token;
                var cleanupWarnings = new List<string>();
                bool deleted = false;
                try
                {
                    if (_rollbackLifecycle is not null)
                    {
                        try { await _rollbackLifecycle.StopAndWaitAsync(options.ServiceName, TimeSpan.FromSeconds(15), rct); }
                        catch (Exception ex) { cleanupWarnings.Add($"Fresh-install rollback stop warning: {ex.Message}"); }
                    }
                    else if (_rollbackRunner is not null)
                    {
                        try { await _rollbackRunner.RunAsync("sc.exe", ["stop", options.ServiceName], rct); }
                        catch { }
                    }

                    if (_rollbackRunner is not null)
                    {
                        var delRes = await _rollbackRunner.RunAsync("sc.exe", ["delete", options.ServiceName], rct);
                        deleted = delRes.ExitCode == 0;
                        if (!deleted)
                            cleanupWarnings.Add($"sc.exe delete failed: {delRes.StandardOutput} {delRes.StandardError}".Trim());
                    }

                    if (!string.IsNullOrWhiteSpace(_rollbackContext.GrantedTlsPrivateKeyPath)
                        && !string.IsNullOrWhiteSpace(_rollbackContext.GrantedTlsPrivateKeyAccount)
                        && _rollbackCertInspector is not null)
                    {
                        try
                        {
                            _rollbackCertInspector.RevokePrivateKeyReadAccess(
                                _rollbackContext.GrantedTlsPrivateKeyPath, _rollbackContext.GrantedTlsPrivateKeyAccount);
                        }
                        catch { }
                    }
                }
                catch (Exception ex)
                {
                    cleanupWarnings.Add($"Fresh-install rollback error: {ex.Message}");
                }

                string msg = deleted
                    ? $"Fresh install failed; stopped and deleted newly created service '{options.ServiceName}'."
                    : $"Fresh install failed; attempted to remove newly created service '{options.ServiceName}' (see warnings).";
                results.Add(new InstallStepResult("fresh-install-rollback", "Clean up partially created service", deleted, false, msg, cleanupWarnings));
                progress?.Report(new SetupProgressEvent(_steps.Count, _steps.Count, "Clean up partially created service", deleted ? "Succeeded" : "Failed", msg));
            }

            // After a successful upgrade that switched TLS certificates, revoke the old certificate's private-key Read ACL
            // so the service account no longer retains access to the retired certificate's private key.
            if (allOk && !options.DryRun && _rollbackContext is { PreviousTlsThumbprint: not null } && _rollbackCertInspector is not null)
            {
                string newThumb = options.TlsCertThumbprint.Trim().Replace(" ", "").Replace(":", "");
                if (!string.IsNullOrWhiteSpace(newThumb)
                    && !string.Equals(_rollbackContext.PreviousTlsThumbprint, newThumb, StringComparison.OrdinalIgnoreCase))
                {
                    string acctToRevoke = _rollbackContext.PreviousServiceSnapshot?.ServiceAccount ?? options.ServiceAccount;
                    try
                    {
                        _rollbackCertInspector.RevokePrivateKeyReadAccessByThumbprint(_rollbackContext.PreviousTlsThumbprint, acctToRevoke);
                        if (!string.Equals(acctToRevoke, options.ServiceAccount, StringComparison.OrdinalIgnoreCase))
                        {
                            _rollbackCertInspector.RevokePrivateKeyReadAccessByThumbprint(_rollbackContext.PreviousTlsThumbprint, options.ServiceAccount);
                        }
                    }
                    catch { }
                }
            }

            // Apply deferred non-elevated test-mode ACLs once all writes/rollback have finished
            if (!options.DryRun && _rollbackContext is { DeferredNonElevatedAclHardening: true } && !string.IsNullOrWhiteSpace(_rollbackContext.InstallDirectory))
            {
                var aclWarnings = new List<string>();
                string effectiveAccount = rollbackPerformed && !string.IsNullOrWhiteSpace(_rollbackContext.PreviousServiceSnapshot?.ServiceAccount)
                    ? _rollbackContext.PreviousServiceSnapshot!.ServiceAccount!
                    : (_rollbackContext.ServiceAccount ?? options.ServiceAccount);
                string dataDir = Path.Combine(_rollbackContext.InstallDirectory, "data");
                if (Directory.Exists(dataDir))
                    NtfsAclHardener.HardenDataDirectory(dataDir, effectiveAccount, aclWarnings);
                if (Directory.Exists(_rollbackContext.InstallDirectory))
                    NtfsAclHardener.HardenInstallDirectory(_rollbackContext.InstallDirectory, effectiveAccount, aclWarnings);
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
