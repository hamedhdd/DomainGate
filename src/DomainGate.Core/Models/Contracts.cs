namespace DomainGate.Core.Models;

public sealed record EncryptedPayload(
    string CiphertextBase64,
    string NonceBase64,
    string TagBase64,
    int KeyVersion = 1);

public sealed record AdUserInfo(
    string Domain,
    string SamAccountName,
    string? UserPrincipalName,
    string DisplayName,
    string? DistinguishedName,
    IReadOnlyList<string> MemberOfGroups,
    bool IsEnabled,
    bool TokenGroupsResolved = true,
    int AdminCount = 0,
    string? ObjectSid = null);

public sealed record AdUserSummary(
    string Domain,
    string SamAccountName,
    string? UserPrincipalName,
    string DisplayName,
    bool IsEnabled);

public sealed record PolicyEvaluationRequest(
    string Domain,
    string Username,
    string MachineName,
    string ClientIp,
    LogonScenario Scenario,
    string CorrelationId,
    bool DryRun = false);

public sealed record PolicyEvaluationResult(
    PolicyDecision Decision,
    AuthCompletionMode CompletionMode,
    IReadOnlyList<MfaFactorType> AvailableFactors,
    string? MatchedRuleName,
    string Message,
    bool LoginEnrollmentEligible = false,
    int? LockoutRemainingSeconds = null,
    int TrustedMachineWindowMinutes = 0);

public sealed record MfaVerificationRequest(
    string Domain,
    string Username,
    MfaFactorType Factor,
    string CredentialInput,
    string MachineName,
    string ClientIp,
    LogonScenario Scenario,
    string CorrelationId,
    Guid? MachineId = null,
    bool SkipMachineLimitsAndSpray = false);

public sealed record MfaVerificationResult(
    bool Succeeded,
    MfaFactorType Factor,
    AuthCompletionMode CompletionMode,
    string Message,
    string? DecisionToken = null,
    DateTimeOffset? DecisionExpiresUtc = null,
    int? RemainingAttempts = null,
    int? LockoutRemainingSeconds = null);

public sealed record PushInitiationRequest(
    string Domain,
    string Username,
    string MachineName,
    string ClientIp,
    LogonScenario Scenario,
    string CorrelationId,
    bool SkipMachineRateLimit = false,
    bool IsSelfService = false,
    bool? ForceNumberMatch = null);

public sealed record PushInitiationResult(
    bool Succeeded,
    Guid ChallengeId,
    string MatchNumber,
    DateTimeOffset ExpiresAtUtc,
    string Message,
    bool RequireNumberMatch = false);

public sealed record PushResponseRequest(
    Guid ChallengeId,
    Guid DeviceId,
    bool Approved,
    string MatchNumber,
    string SignatureBase64,
    string ClientIp,
    string CorrelationId,
    bool FraudReported = false,
    string? TenantId = null,
    string? WebAuthnAuthenticatorDataBase64 = null,
    string? WebAuthnClientDataJsonBase64 = null);

public sealed record PushStatusResult(
    Guid ChallengeId,
    PushChallengeStatus Status,
    string? DecisionToken,
    DateTimeOffset? ExpiresAtUtc,
    string Message);

public sealed record RateLimitDecision(
    bool Allowed,
    int RetryAfterSeconds,
    string Reason);

public sealed record AuditEventEntry(
    string CorrelationId,
    string EventType,
    string Outcome,
    string Domain,
    string Username,
    string MachineName,
    string ClientIp,
    LogonScenario Scenario,
    string? FactorUsed,
    string Detail);

/// <summary>
/// Phase 2 Passwordless PKINIT seam: contract for issuing short-lived AD CS Smartcard Logon certificates.
/// </summary>
public sealed record PkinitIssuanceRequest(
    string Domain,
    string Username,
    string UserPrincipalName,
    byte[] PublicKeyCsrDer,
    TimeSpan Lifetime,
    string CorrelationId);

public sealed record PkinitIssuanceResult(
    bool Succeeded,
    byte[]? CertificateDer,
    DateTimeOffset? NotAfterUtc,
    string Message);

/// <summary>
/// Three-state Active Directory privilege classification so transient AD outages or incomplete
/// group resolution fail closed for the current request without mutating/demoting device state.
/// </summary>
public enum AccountPrivilegeStatus
{
    NotPrivileged = 0,
    Privileged = 1,
    Unknown = 2
}

/// <summary>
/// Single-lookup evaluation of both web-app authenticator policy eligibility and account privilege
/// status, avoiding duplicate AD queries and eliminating TOCTOU windows between the two checks.
/// </summary>
public sealed record WebAppAuthenticatorEvaluation(
    bool Allowed,
    AccountPrivilegeStatus PrivilegeStatus)
{
    public bool IsDefinitelyPrivileged => PrivilegeStatus == AccountPrivilegeStatus.Privileged;
    public bool IsPrivilegeUnknown => PrivilegeStatus == AccountPrivilegeStatus.Unknown;
}

/// <summary>
/// Server-side security switches loaded from appsettings on the Domain Controller.
/// Because these live in server configuration (not the Admin Console database), an attacker who
/// compromises the Admin Console alone cannot flip them on.
/// </summary>
public sealed class DomainGateSecurityOptions
{
    public bool AllowPrivilegedWebAppAuthenticators { get; set; } = false;

    /// <summary>
    /// Computed at server startup: true ONLY when DomainGate:Relay:PwaOrigin is configured and its
    /// hostname differs from DomainGate:Relay:Url.
    /// </summary>
    public bool PwaHostedSeparately { get; set; } = false;
}
