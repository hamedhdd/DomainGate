using DomainGate.Core.Models;

namespace DomainGate.Core.Interfaces;

public interface ISecretProtector
{
    EncryptedPayload Encrypt(ReadOnlySpan<byte> plaintext);
    byte[] Decrypt(EncryptedPayload payload);
}

public interface IPasswordHasher
{
    string Hash(string secret);
    bool Verify(string secret, string encodedHash);
}

/// <summary>
/// Fast server-keyed HMAC-SHA256 hasher for high-entropy random tokens (machine API keys,
/// mobile device bearer tokens) so unauthenticated requests cannot trigger 32 MiB Argon2id DoS.
/// </summary>
public interface ITokenHasher
{
    bool IsSupportedFormat(string? encodedHash);
    string Hash(string token);
    bool Verify(string token, string encodedHash);
}

public interface ITotpAlgorithm
{
    byte[] GenerateSecret(int byteLength = 20);
    string EncodeBase32(ReadOnlySpan<byte> bytes);
    byte[] DecodeBase32(string base32);
    string ComputeCode(ReadOnlySpan<byte> secret, long timeStep, int digits = 6, string algorithm = "SHA1");
    bool TryVerify(
        ReadOnlySpan<byte> secret,
        string code,
        DateTimeOffset utcNow,
        long lastUsedTimeStep,
        out long matchedTimeStep,
        int digits = 6,
        int periodSeconds = 30,
        int allowedDriftSteps = 1,
        string algorithm = "SHA1");
}

public sealed record WebAuthnVerificationResult(bool Valid, long NewSignCount, string? FailureReason = null);

public sealed record WebAuthnRegistrationResult(
    bool Valid,
    string PublicKeySpkiPem,
    string CredentialIdBase64Url,
    long InitialSignCount,
    string? FailureReason = null);

public interface IWebAuthnAssertionVerifier
{
    WebAuthnVerificationResult VerifyAssertion(
        string publicKeySpkiPem,
        string expectedRpId,
        string expectedOrigin,
        long storedSignCount,
        string expectedCanonicalPayload,
        string? authenticatorDataBase64,
        string? clientDataJsonBase64,
        string? signatureBase64);
}

public interface IWebAuthnRegistrationVerifier
{
    WebAuthnRegistrationResult VerifyRegistration(
        string expectedRpId,
        string expectedOrigin,
        string expectedChallengePayload,
        string? attestationObjectBase64,
        string? clientDataJsonBase64,
        string? reportedCredentialIdBase64Url = null,
        string? reportedPublicKeySpkiPem = null);
}

public interface IPushSignatureVerifier
{
    bool VerifyApprovalSignature(
        string publicKeySpkiPem,
        Guid challengeId,
        string challengeNonce,
        string matchNumber,
        bool approved,
        string signatureBase64);

    bool VerifyApprovalSignatureV2(
        string publicKeySpkiPem,
        string tenantId,
        Guid challengeId,
        string challengeNonce,
        string matchNumber,
        bool approved,
        bool fraudReported,
        string signatureBase64) => false;
}

/// <summary>
/// Outbound wake-up seam invoked when a PushChallenge is created. Implemented by RelayConnectorHostedService
/// to send an opaque wake-up frame over the persistent outbound WSS:443 Relay connection.
/// </summary>
public interface IPushWakeupNotifier
{
    Task NotifyChallengeCreatedAsync(PushChallenge challenge, IReadOnlyList<PushDevice> activeDevices, CancellationToken ct = default);
}

public interface IMfaFactorProvider
{
    MfaFactorType FactorType { get; }
    Task<MfaVerificationResult> VerifyAsync(UserAccount user, MfaVerificationRequest request, CancellationToken ct = default);
}

public interface IActiveDirectoryService
{
    Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default);
    Task<IReadOnlyList<AdUserSummary>> SearchUsersAsync(string? query, int maxResults = 25, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<AdUserSummary>>([]);
    Task<IReadOnlyList<AdUserSummary>> ListGroupMembersAsync(string groupNameOrDn, int maxResults = 500, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<AdUserSummary>>([]);
    Task<bool> ComputerAccountExistsAsync(string domain, string machineName, CancellationToken ct = default)
        => Task.FromResult(false);
    Task<bool> ValidateCredentialsAsync(string domain, string username, string password, CancellationToken ct = default)
        => Task.FromResult(false);
}

/// <summary>
/// Maps aliases of the server's managed Active Directory domain (e.g. DNS FQDN "ABR.TEST" -> NetBIOS "ABR")
/// to a single canonical NetBIOS domain while leaving foreign or local machine domains untouched.
/// </summary>
public interface IDomainCanonicalizer
{
    string Canonicalize(string? domain);
}

public interface IPolicyEngine
{
    Task<PolicyEvaluationResult> EvaluateAsync(PolicyEvaluationRequest request, CancellationToken ct = default);
    Task<int> GetTrustedMachineWindowMinutesAsync(string domain, string username, CancellationToken ct = default)
        => Task.FromResult(0);
    Task<bool> ShouldRequirePushNumberMatchingAsync(
        string domain,
        string username,
        LogonScenario scenario = LogonScenario.Unknown,
        string? clientIp = null,
        CancellationToken ct = default)
        => Task.FromResult(true);
    Task<bool> ShouldAllowWebAppAuthenticatorAsync(
        string domain,
        string username,
        CancellationToken ct = default)
        => Task.FromResult(false);
    Task<AccountPrivilegeStatus> GetAccountPrivilegeStatusAsync(
        string domain,
        string username,
        CancellationToken ct = default)
        => Task.FromResult(AccountPrivilegeStatus.NotPrivileged);
    async Task<WebAppAuthenticatorEvaluation> EvaluateWebAppAuthenticatorAsync(
        string domain,
        string username,
        CancellationToken ct = default)
    {
        bool allowed = await ShouldAllowWebAppAuthenticatorAsync(domain, username, ct);
        var priv = await GetAccountPrivilegeStatusAsync(domain, username, ct);
        return new WebAppAuthenticatorEvaluation(allowed && priv != AccountPrivilegeStatus.Unknown, priv);
    }
    async Task<bool> IsPrivilegedAccountAsync(
        string domain,
        string username,
        CancellationToken ct = default)
        => await GetAccountPrivilegeStatusAsync(domain, username, ct) != AccountPrivilegeStatus.NotPrivileged;
}

public interface IRateLimiter
{
    RateLimitDecision CheckAndConsume(string bucketKey, int maxAttempts, TimeSpan window);
    Task<RateLimitDecision> CheckAndConsumeAsync(string bucketKey, int maxAttempts, TimeSpan window, CancellationToken ct = default)
        => Task.FromResult(CheckAndConsume(bucketKey, maxAttempts, window));
    void Reset(string bucketKey);
}

public interface IUserMachineFailureTracker
{
    Task<bool> RecordMachineFailureAndCheckSprayAsync(
        string machineName,
        Guid userId,
        DateTimeOffset utcNow,
        int distinctUserThreshold,
        TimeSpan window,
        CancellationToken ct = default);
    Task ClearMachineSprayFailuresAsync(string machineName, CancellationToken ct = default) => Task.CompletedTask;
    Task<int> GetUserMachineLockoutCountAsync(Guid userId, string machineName, CancellationToken ct = default);
    Task<int> IncrementUserMachineLockoutCountAsync(Guid userId, string machineName, DateTimeOffset utcNow, CancellationToken ct = default);
    Task ResetUserMachineLockoutCountAsync(Guid userId, string machineName, CancellationToken ct = default);
}

public interface IAuditLogger
{
    Task WriteAsync(AuditEventEntry entry, CancellationToken ct = default);
}

/// <summary>
/// Pluggable external SIEM/monitoring sink (e.g. Windows Event Log, RFC 5424 Syslog).
/// Implementations must be non-blocking and resilient so SIEM outages never impact MFA latency.
/// </summary>
public interface IAuditSink
{
    Task EmitAsync(AuditEventEntry entry, DateTimeOffset timestampUtc, CancellationToken ct = default);
}

/// <summary>
/// Optional SMS OTP delivery contract for self-service recovery/phone change flows.
/// Implement and register in DI to integrate a custom SMS panel API.
/// </summary>
public interface ISmsNotificationProvider
{
    bool IsConfigured { get; }
    Task<bool> SendOtpAsync(string phoneNumber, string code, CancellationToken ct = default);
}

public interface IConsumedTokenStore
{
    Task<bool> TryConsumeAsync(string nonce, DateTimeOffset expiresAtUtc, CancellationToken ct = default);
}

public interface IDecisionTokenService
{
    (string Token, DateTimeOffset ExpiresUtc) IssueDecisionToken(string domain, string username, string machineName, LogonScenario scenario, MfaFactorType factor);
    bool ValidateDecisionToken(string token, string domain, string username, string machineName, LogonScenario scenario);
    Task<bool> ConsumeDecisionTokenAsync(string token, string domain, string username, string machineName, LogonScenario scenario, CancellationToken ct = default);
}

/// <summary>
/// Phase 2 extension contract: plug in an AD CS Enrollment Agent implementation to transition from
/// Password + 2FA to passwordless Kerberos PKINIT (SMARTCARD_REQUIRED) without refactoring Core/Server.
/// </summary>
public interface IPkinitCertificateIssuer
{
    bool IsConfigured { get; }
    Task<PkinitIssuanceResult> IssueShortLivedLogonCertAsync(PkinitIssuanceRequest request, CancellationToken ct = default);
}

public interface IUserRepository
{
    Task<UserAccount?> FindByDomainUserAsync(string domain, string samAccountName, CancellationToken ct = default);
    Task<UserAccount?> FindByIdAsync(Guid userId, CancellationToken ct = default);
    Task<IReadOnlyList<UserAccount>> ListAllAsync(CancellationToken ct = default);
    Task AddAsync(UserAccount user, CancellationToken ct = default);
    Task SaveChangesAsync(CancellationToken ct = default);
}

public interface IPushChallengeRepository
{
    Task AddAsync(PushChallenge challenge, CancellationToken ct = default);
    Task<PushChallenge?> FindByIdAsync(Guid challengeId, CancellationToken ct = default);
    Task<bool> TryClaimDecisionTokenAsync(Guid challengeId, DateTimeOffset utcNow, CancellationToken ct = default);
    Task<IReadOnlyList<PushChallenge>> ListPendingForUserAsync(Guid userId, DateTimeOffset utcNow, CancellationToken ct = default);
    Task<IReadOnlyList<PushChallenge>> ListRecentAsync(int limit = 50, CancellationToken ct = default);
    Task SaveChangesAsync(CancellationToken ct = default);
}

public interface IMachineRepository
{
    Task<RegisteredMachine?> FindByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult<RegisteredMachine?>(null);
    Task<RegisteredMachine?> FindByApiKeyPrefixAsync(string prefix, CancellationToken ct = default);
    Task<RegisteredMachine?> FindByCertThumbprintAsync(string thumbprint, CancellationToken ct = default);
    Task<RegisteredMachine?> FindByNameAsync(string domain, string machineName, CancellationToken ct = default);
    Task<IReadOnlyList<RegisteredMachine>> ListAllAsync(CancellationToken ct = default);
    Task AddAsync(RegisteredMachine machine, CancellationToken ct = default);
    Task SaveChangesAsync(CancellationToken ct = default);
}

public interface IPolicyRepository
{
    Task<IReadOnlyList<DomainPolicyRule>> ListEnabledOrderedAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DomainPolicyRule>> ListAllOrderedAsync(CancellationToken ct = default);
    Task<DomainPolicyRule?> FindByIdAsync(Guid id, CancellationToken ct = default);
    Task AddAsync(DomainPolicyRule rule, CancellationToken ct = default);
    Task SaveChangesAsync(CancellationToken ct = default);
}

public interface ITrustedMachineSessionRepository
{
    Task<TrustedMachineSession?> FindActiveAsync(Guid userId, string machineName, DateTimeOffset utcNow, CancellationToken ct = default);
    Task UpsertAsync(Guid userId, string machineName, DateTimeOffset trustedUntilUtc, CancellationToken ct = default);
    Task RevokeForUserAsync(Guid userId, CancellationToken ct = default);
}

public interface IAuditRepository
{
    Task AddAsync(AuditEvent auditEvent, CancellationToken ct = default);
    Task<IReadOnlyList<AuditEvent>> QueryRecentAsync(string? username, string? machineName, string? outcome, int limit = 100, CancellationToken ct = default);
    Task<(int Total24h, int Succeeded24h, int Failed24h, int PushApproved24h)> GetLast24hStatsAsync(DateTimeOffset utcNow, CancellationToken ct = default);
}
