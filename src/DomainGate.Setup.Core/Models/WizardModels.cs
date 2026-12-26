namespace DomainGate.Setup.Core.Models;

public sealed record TlsCertificateCandidate(
    string Thumbprint,
    string Subject,
    string Issuer,
    DateTimeOffset NotBeforeUtc,
    DateTimeOffset NotAfterUtc,
    string KeyAlgorithm,
    int KeySizeBits,
    string SignatureAlgorithm,
    IReadOnlyList<string> DnsSans,
    bool HasPrivateKey,
    bool IsSelfSigned,
    bool IsExpired,
    bool IsNotYetValid,
    bool HasWeakKey,
    bool HasWeakSignature,
    IReadOnlyList<string> ValidationIssues,
    bool HasServerAuthEku = true,
    bool MatchesExpectedFqdn = true)
{
    public bool IsProductionReady =>
        HasPrivateKey && !IsExpired && !IsNotYetValid && !HasWeakKey && !HasWeakSignature && HasServerAuthEku && MatchesExpectedFqdn && !IsSelfSigned;

    public bool IsUsableForLab =>
        HasPrivateKey && !IsExpired && !IsNotYetValid && !HasWeakKey && !HasWeakSignature && HasServerAuthEku && MatchesExpectedFqdn;

    public string DisplaySummary =>
        $"{Subject} [{KeyAlgorithm}-{KeySizeBits}, {SignatureAlgorithm}, exp {NotAfterUtc:yyyy-MM-dd}]" +
        (IsSelfSigned ? " (Self-Signed)" : "") +
        (ValidationIssues.Count > 0 ? $" — {ValidationIssues[0]}" : " — Valid");
}

public sealed record EnvironmentDiscoveryResult(
    bool IsElevatedAdmin,
    bool IsDomainJoined,
    bool IsDomainController,
    int DomainRole,
    string ComputerName,
    string DnsHostName,
    string NetBiosDomain,
    string DnsDomainName,
    string DefaultBaseDn,
    string SysvolPolicyDefinitionsPath,
    bool SysvolReachable,
    bool HasActiveDirectoryModule,
    bool HasGroupPolicyModule,
    IReadOnlyList<TlsCertificateCandidate> LocalMachineCertificates);

public sealed record LdapsPreflightResult(
    bool Succeeded,
    string Message,
    int SampleEntriesFound = 0);

public sealed class WizardInstallOptions
{
    // Target Server & Files
    // Default under %ProgramFiles% where standard users cannot pre-create folders (C:\Services\DomainGateServer remains supported for upgrades).
    public string InstallDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "DomainGate", "Server");
    public string ServerSourceDirectory { get; set; } = string.Empty;
    public string AdmxSourceDirectory { get; set; } = string.Empty;
    public string MsiSourcePath { get; set; } = string.Empty;

    // Network & TLS
    public string ListenFqdn { get; set; } = string.Empty;
    public int Port { get; set; } = 8443;
    public string TlsCertThumbprint { get; set; } = string.Empty;
    public bool CreateLabSelfSignedCert { get; set; }
    /// <summary>
    /// Optional comma-separated IPv4/IPv6 CIDR subnets permitted to access /api/v1/admin/*
    /// (e.g. "127.0.0.1/32,::1/128,10.0.10.0/24"). Recommended for production to block remote admin lockout DoS.
    /// </summary>
    public string AdminAllowedCidrs { get; set; } = string.Empty;

    // Database
    public string DatabaseProvider { get; set; } = "Sqlite"; // Sqlite | SqlServer | Postgres
    public string DatabaseConnectionString { get; set; } = string.Empty;
    public string HaMasterKeyBase64 { get; set; } = string.Empty;
    public bool ForceOverwriteMasterKey { get; set; }

    // Active Directory
    public string AdMode { get; set; } = "Ldaps"; // Ldaps | Local
    public string DomainControllerFqdn { get; set; } = string.Empty;
    public int LdapsPort { get; set; } = 636;
    public string BaseDn { get; set; } = string.Empty;
    public string NetBiosDomain { get; set; } = "CORP";
    public string DnsDomainName { get; set; } = "corp.local";
    public bool UseKerberosServiceAccount { get; set; } = true;
    /// <summary>
    /// Optional semicolon- or newline-separated custom Tier-0 AD group SIDs or full DNs protected
    /// as SuperAdmin-only (e.g. "CN=DomainGate-Admins,OU=Security,DC=corp,DC=local;S-1-5-21-...").
    /// </summary>
    public string ExtraPrivilegedGroups { get; set; } = string.Empty;
    public string BootstrapAdminUser { get; set; } = "secadmin";

    // Automation Toggles
    public bool InstallWindowsService { get; set; } = true;
    public string ServiceName { get; set; } = "DomainGateAuthServer";
    public string ServiceAccount { get; set; } = @"NT SERVICE\DomainGateAuthServer";
    public bool ProvisionGmsa { get; set; }
    /// <summary>
    /// Optional dedicated AD security group (e.g. "DomainGate-Servers") authorized to retrieve the gMSA password
    /// across HA server nodes. When empty, only this host's computer account is authorized.
    /// </summary>
    public string GmsaAllowedPrincipalsGroup { get; set; } = string.Empty;
    /// <summary>
    /// Explicit opt-in required before setup will ever create a permanent forest-wide backdated AD KDS Root Key
    /// (and even then strictly guarded to forests whose total DC count across ALL domains is &lt;= 1).
    /// </summary>
    public bool AllowLabKdsRootKeyInit { get; set; }
    public bool ConfigureFirewall { get; set; } = true;
    public bool DeploySysvolAdmx { get; set; } = true;
    public string SysvolPolicyDefinitionsPath { get; set; } = string.Empty;
    public bool CreateDomainGpo { get; set; } = true;
    public string GpoName { get; set; } = "DomainGate MFA Policy";
    public bool CreateAdSecurityGroups { get; set; } = true;
    public string MfaUsersGroupName { get; set; } = "DomainGate-MFA-Users";
    public string BreakGlassGroupName { get; set; } = "DomainGate-BreakGlass";
    /// <summary>
    /// Optional target OU Distinguished Name for AD security groups (e.g. "OU=Tier0-Groups,DC=corp,DC=local").
    /// Recommended so Account Operators / delegated helpdesk cannot modify Break-Glass group membership.
    /// </summary>
    public string AdGroupsTargetOu { get; set; } = string.Empty;
    public bool StageEndpointMsi { get; set; } = true;
    public string MsiStagingDirectory { get; set; } = string.Empty;
    public bool RunPostInstallHealthCheck { get; set; } = true;
    /// <summary>
    /// Total seconds the post-install health check polls /api/v1/health before failing and triggering rollback.
    /// Defaults to 240s to cover the server's 180s boot-time DB retry window plus up to 60s distributed
    /// schema lock wait, while still failing immediately if the Windows service transitions to Stopped.
    /// </summary>
    public int HealthCheckTimeoutSeconds { get; set; } = 240;
    public bool DryRun { get; set; }
}

public sealed record InstallStepResult(
    string StepId,
    string StepName,
    bool Succeeded,
    bool Skipped,
    string Message,
    IReadOnlyList<string> Warnings);

public sealed record SetupProgressEvent(
    int StepIndex,
    int TotalSteps,
    string StepName,
    string Status, // Running | Succeeded | Skipped | Failed
    string Message);

public sealed record SetupExecutionSummary(
    bool AllSucceeded,
    bool WasDryRun,
    string AdminConsoleUrl,
    string InitialPasswordFilePath,
    IReadOnlyList<InstallStepResult> StepResults);
