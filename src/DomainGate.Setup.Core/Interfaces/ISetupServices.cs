using System.Security.Cryptography.X509Certificates;
using DomainGate.Setup.Core.Models;

namespace DomainGate.Setup.Core.Interfaces;

public interface IEnvironmentDetector
{
    EnvironmentDiscoveryResult Detect();
}

public sealed record PrivateKeyAclResult(bool Succeeded, string Message, string? KeyFilePath = null);

public interface ICertificateInspector
{
    TlsCertificateCandidate Inspect(X509Certificate2 cert, string? expectedFqdn = null);
    IReadOnlyList<TlsCertificateCandidate> ListLocalMachineCertificates(string? expectedFqdn = null);
    TlsCertificateCandidate CreateLabSelfSignedCertificate(string dnsFqdn, StoreLocation storeLocation = StoreLocation.LocalMachine, bool installToTrustedRoot = true);
    PrivateKeyAclResult GrantPrivateKeyReadAccess(string thumbprint, string serviceAccount, StoreLocation storeLocation = StoreLocation.LocalMachine);
    PrivateKeyAclResult RevokePrivateKeyReadAccess(string keyFilePath, string serviceAccount) =>
        new(true, "No-op private key ACL revocation.");
    PrivateKeyAclResult RevokePrivateKeyReadAccessByThumbprint(string thumbprint, string serviceAccount, StoreLocation storeLocation = StoreLocation.LocalMachine) =>
        new(true, "No-op private key ACL revocation by thumbprint.");
}

public interface ILdapsPreflightTester
{
    Task<LdapsPreflightResult> TestConnectionAsync(string dcFqdn, int port, string baseDn, string adMode = "Ldaps", CancellationToken ct = default);
}

public sealed record ProcessRunResult(int ExitCode, string StandardOutput, string StandardError);

public interface IProcessRunner
{
    Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default);
}

public interface IServiceRegistryKeyStore
{
    string? TryReadLegacyMasterKey(string serviceName);
    bool RemoveLegacyMasterKey(string serviceName);
}

public sealed record ServiceConfigSnapshot(
    string ServiceName,
    string? ServiceAccount,
    string? BinPath,
    int? ServiceSidType,
    string? StartType = null);

public interface IWindowsServiceLifecycle
{
    bool ServiceExists(string serviceName);
    bool IsServiceRunning(string serviceName);
    bool IsServiceStopped(string serviceName) => ServiceExists(serviceName) && !IsServiceRunning(serviceName);
    ServiceConfigSnapshot? CaptureSnapshot(string serviceName);
    Task<bool> StopAndWaitAsync(string serviceName, TimeSpan timeout, CancellationToken ct = default);
    Task<bool> StartAndVerifyRunningAsync(string serviceName, TimeSpan timeout, CancellationToken ct = default);
}

public interface ISetupStep
{
    string StepId { get; }
    string StepName { get; }
    bool ShouldRun(WizardInstallOptions options);
    Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default);
}
