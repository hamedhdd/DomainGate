using System.Security.Cryptography;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;
using DomainGate.Setup.Core.Steps;

namespace DomainGate.Setup.Core;

/// <summary>
/// Orchestrates DomainGate Domain Controller / AD setup steps sequentially with progress reporting and Dry-Run support.
/// </summary>
public sealed class SetupOrchestrator
{
    private readonly IReadOnlyList<ISetupStep> _steps;

    public SetupOrchestrator(IReadOnlyList<ISetupStep> steps)
    {
        _steps = steps;
    }

    public static SetupOrchestrator CreateDefault(
        ICertificateInspector? certInspector = null,
        IProcessRunner? runner = null,
        IServiceRegistryKeyStore? registryKeyStore = null)
    {
        var ci = certInspector ?? new CertificateInspector();
        var pr = runner ?? new SafeProcessRunner();
        var rks = registryKeyStore ?? new WindowsServiceRegistryKeyStore();

        return new SetupOrchestrator([
            new ProvisionGmsaStep(pr),
            new CopyServerBinariesAndHardenAclStep(rks),
            new WriteServerConfigStep(ci),
            new InstallWindowsServiceStep(pr, rks),
            new ConfigureFirewallStep(pr),
            new DeploySysvolAdmxStep(),
            new CreateDomainGpoStep(pr),
            new CreateAdSecurityGroupsStep(pr),
            new StageEndpointMsiStep(),
            new PostInstallHealthCheckStep()
        ]);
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
        var results = new List<InstallStepResult>(_steps.Count);
        bool allOk = true;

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
                // Stop dependent steps if gMSA/copy/config/service failed (e.g. master key conflict)
                if (step.StepId is "provision-gmsa" or "copy-server" or "write-config" or "windows-service")
                    break;
            }
        }

        string consoleUrl = $"https://{options.ListenFqdn}:{options.Port}/";
        string pwFile = Path.Combine(options.InstallDirectory, "data", "initial-admin-password.txt");
        return new SetupExecutionSummary(allOk, options.DryRun, consoleUrl, pwFile, results);
    }
}
