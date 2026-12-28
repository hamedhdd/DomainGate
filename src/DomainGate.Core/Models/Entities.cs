namespace DomainGate.Core.Models;

public sealed class UserAccount
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Domain { get; set; } = string.Empty;
    public string SamAccountName { get; set; } = string.Empty;
    public string? UserPrincipalName { get; set; }
    public string DisplayName { get; set; } = string.Empty;
    public bool IsBreakGlass { get; set; }
    public bool IsDisabled { get; set; }
    public int FailedAttempts { get; set; }
    public int LockoutCount { get; set; }
    public DateTimeOffset? LockoutUntilUtc { get; set; }
    public AuthCompletionMode PreferredCompletionMode { get; set; } = AuthCompletionMode.PasswordValidated;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastAuthenticatedAtUtc { get; set; }

    // Time-limited, single-use, Argon2id-hashed invitation code issued by an admin for first-time login-screen QR enrollment.
    public string? LoginEnrollmentCodeHash { get; set; }
    public DateTimeOffset? LoginEnrollmentCodeExpiresAtUtc { get; set; }
    public int LoginEnrollmentFailedAttempts { get; set; }

    // Time-limited, single-use, Argon2id-hashed pairing code issued by an admin for Companion PWA push device pairing
    // (avoids ever signing an admin into a user's mobile browser).
    public string? PushPairingCodeHash { get; set; }
    public DateTimeOffset? PushPairingCodeExpiresAtUtc { get; set; }
    public int PushPairingCodeFailedAttempts { get; set; }
    public bool PushPairingCodeRequiresEncryption { get; set; }

    // Helpdesk temporary MFA bypass (one-time or time-limited, fully audited with granting admin & ticket reason).
    public DateTimeOffset? TemporaryBypassUntilUtc { get; set; }
    public int? TemporaryBypassRemainingUses { get; set; }
    public string? TemporaryBypassReason { get; set; }
    public string? TemporaryBypassGrantedBy { get; set; }

    public ICollection<TotpEnrollment> TotpEnrollments { get; set; } = [];
    public ICollection<PushDevice> PushDevices { get; set; } = [];
    public ICollection<RecoveryCode> RecoveryCodes { get; set; } = [];

    public bool HasActiveLoginEnrollmentInvite(DateTimeOffset utcNow) =>
        !string.IsNullOrWhiteSpace(LoginEnrollmentCodeHash)
        && LoginEnrollmentCodeExpiresAtUtc is not null
        && LoginEnrollmentCodeExpiresAtUtc > utcNow;

    public bool HasActivePushPairingCode(DateTimeOffset utcNow) =>
        !string.IsNullOrWhiteSpace(PushPairingCodeHash)
        && PushPairingCodeExpiresAtUtc is not null
        && PushPairingCodeExpiresAtUtc > utcNow;

    public bool HasActiveTemporaryBypass(DateTimeOffset utcNow) =>
        TemporaryBypassUntilUtc is not null
        && TemporaryBypassUntilUtc > utcNow
        && (TemporaryBypassRemainingUses is null || TemporaryBypassRemainingUses > 0);
}

public sealed class TotpEnrollment
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public UserAccount? User { get; set; }
    public string Label { get; set; } = "Authenticator";
    public string EncryptedSecretBase64 { get; set; } = string.Empty;
    public string NonceBase64 { get; set; } = string.Empty;
    public string TagBase64 { get; set; } = string.Empty;
    public int KeyVersion { get; set; } = 1;
    public int Digits { get; set; } = 6;
    public int PeriodSeconds { get; set; } = 30;
    public string HashAlgorithm { get; set; } = "SHA1";
    public bool IsConfirmed { get; set; }
    public bool IsActive { get; set; } = true;

    /// <summary>
    /// Highest accepted TOTP time step (UnixTimeSeconds / PeriodSeconds) to enforce strict single-use anti-replay.
    /// </summary>
    public long LastUsedTimeStep { get; set; } = -1;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class PushDevice
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public UserAccount? User { get; set; }
    public string DeviceName { get; set; } = "Companion Device";
    public string PublicKeySpkiPem { get; set; } = string.Empty;
    /// <summary>
    /// Optional P-256 ECDH SPKI public key (PEM or Base64 DER) registered by native mobile apps for
    /// ECIES end-to-end encryption of challenge details across an untrusted Relay.
    /// </summary>
    public string? EncryptionPublicKeySpkiPem { get; set; }
    /// <summary>
    /// Opaque random routing ID registered on DomainGate.Relay for zero-knowledge FCM/APNs/WebPush wakeups.
    /// </summary>
    public string RelayRoutingId { get; set; } = string.Empty;
    /// <summary>
    /// Authenticator device type: "android-native" | "pwa" | "legacy-companion".
    /// PWA devices MUST verify hardware WebAuthn assertions on the Domain Controller for every decision.
    /// </summary>
    public string Platform { get; set; } = "android-native";
    public string? WebAuthnCredentialId { get; set; }
    public string? WebAuthnRpId { get; set; }
    public string? WebAuthnOrigin { get; set; }
    public long WebAuthnSignCount { get; set; }
    /// <summary>
    /// Dual-control approval status for privileged web-app authenticators: "Approved" | "Pending" | "Rejected".
    /// Standard and native Android devices default to "Approved".
    /// </summary>
    public string ApprovalStatus { get; set; } = "Approved";
    public string? ApprovedByAdmin { get; set; }
    public DateTimeOffset? ApprovedAtUtc { get; set; }
    /// <summary>
    /// Human-verifiable SHA-256 fingerprint of PublicKeySpkiPem ("SHA256:XXXX-...") for out-of-band
    /// second-admin verification of privileged web-app devices.
    /// </summary>
    public string? SigningKeyFingerprint { get; set; }
    public string DeviceTokenHash { get; set; } = string.Empty;
    public bool IsActive { get; set; } = true;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastSeenAtUtc { get; set; }

    public bool IsWebAppAuthenticator =>
        string.Equals(Platform, "pwa", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True only when a second administrator explicitly verified and approved this device.
    /// Devices paired while unprivileged (or prior to v2.9.0) have an empty ApprovedByAdmin and
    /// must not be usable for privileged accounts until approved.
    /// </summary>
    public bool HasSecondAdminApproval =>
        !string.IsNullOrWhiteSpace(ApprovedByAdmin) &&
        string.Equals(ApprovalStatus, "Approved", StringComparison.OrdinalIgnoreCase);
}

public sealed class PushChallenge
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public UserAccount? User { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public string ClientIp { get; set; } = string.Empty;
    public LogonScenario Scenario { get; set; }
    public bool IsSelfService { get; set; }
    /// <summary>
    /// Safe-by-default anti-MFA-fatigue: true requires 2-digit number matching; false (One-Tap Approve + Biometric)
    /// is only allowed when an explicit policy rule opts out for local console WorkstationUnlock.
    /// </summary>
    public bool RequireNumberMatch { get; set; } = true;
    public string MatchNumber { get; set; } = string.Empty;
    /// <summary>
    /// Server-generated CSPRNG sorted CSV of 2-digit choices (real number + random decoys, e.g. "14,47,82")
    /// persisted once at challenge creation so polls are identical without any client-computable decoy seed.
    /// </summary>
    public string? MatchNumberChoicesCsv { get; set; }
    public string ChallengeNonce { get; set; } = string.Empty;
    public PushChallengeStatus Status { get; set; } = PushChallengeStatus.Pending;
    public int MatchFailures { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset? ResolvedAtUtc { get; set; }
    public Guid? ResolvedByDeviceId { get; set; }
    public bool DecisionTokenIssued { get; set; }
    public DateTimeOffset? DecisionTokenIssuedAtUtc { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
}

public sealed class RecoveryCode
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public UserAccount? User { get; set; }
    public string CodeHash { get; set; } = string.Empty;
    public bool IsUsed { get; set; }
    public DateTimeOffset? UsedAtUtc { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class RegisteredMachine
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string MachineName { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public string? ClientCertThumbprint { get; set; }
    public string ApiKeyPrefix { get; set; } = string.Empty;
    public string ApiKeyHash { get; set; } = string.Empty;
    public string EncryptedHmacKeyBase64 { get; set; } = string.Empty;
    public string HmacNonceBase64 { get; set; } = string.Empty;
    public string HmacTagBase64 { get; set; } = string.Empty;
    public int HmacKeyVersion { get; set; } = 1;
    public bool IsActive { get; set; } = true;
    public string ApprovalStatus { get; set; } = "Approved"; // Approved | Pending | Rejected
    public DateTimeOffset? QuarantinedAtUtc { get; set; }
    public string? QuarantineReason { get; set; }
    public string? EnrollmentRequestedFromIp { get; set; }
    public string? EnrollmentPickupTokenHash { get; set; }
    public DateTimeOffset? EnrollmentPickupExpiresAtUtc { get; set; }
    public string? PendingApiKeyCiphertext { get; set; }
    public string? PendingApiKeyNonce { get; set; }
    public string? PendingApiKeyTag { get; set; }
    public string AgentVersion { get; set; } = "1.0.0";
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastSeenAtUtc { get; set; }
}

public sealed class DomainPolicyRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "Default Domain MFA";
    public int Priority { get; set; } = 100;
    public string TargetAdGroup { get; set; } = "*";
    public string? TargetOuDn { get; set; }
    public bool RequireForLogon { get; set; } = true;
    public bool RequireForUnlock { get; set; } = true;
    public bool RequireForRdp { get; set; } = true;
    public bool RequireForUac { get; set; } = true;
    public bool AllowUnenrolledGrace { get; set; }
    /// <summary>
    /// Opt-in per policy rule (default false): permits first-time QR enrollment on the Windows/RDP logon screen
    /// ONLY when the user also holds a valid, time-limited, single-use invitation code issued by an admin.
    /// </summary>
    public bool AllowLoginScreenEnrollment { get; set; }
    /// <summary>
    /// Optional per-user + per-machine trusted window in minutes (0 = disabled; e.g. 15).
    /// After a verified MFA on a workstation/RDP host, subsequent Unlock and RemoteDesktop reconnects
    /// for the same user on the same authenticated machine skip MFA until the window expires.
    /// </summary>
    public int TrustedMachineWindowMinutes { get; set; }
    /// <summary>
    /// When true, the trusted-machine window also applies to fresh Interactive Logon (still never UAC).
    /// </summary>
    public bool TrustedWindowIncludeLogon { get; set; }
    /// <summary>
    /// When true (default, recommended), push notifications require typing a 2-digit number shown
    /// on the Windows screen to defend against MFA fatigue. Unchecking allows one-tap + biometric
    /// approval ONLY on local console workstation unlock (RemoteDesktop and remote IPs always require matching).
    /// </summary>
    public bool RequirePushNumberMatching { get; set; } = true;
    /// <summary>
    /// Controls whether non-privileged users matched by this rule may pair and approve using the
    /// Relay/WebAuthn PWA authenticator. Off by default.
    /// </summary>
    public bool AllowWebAppAuthenticators { get; set; } = false;
    /// <summary>
    /// Per-rule opt-in allowing privileged / Tier-0 AD accounts matched by this rule to use web-app
    /// authenticators. Takes effect ONLY when BOTH the server config switch
    /// (DomainGate:Security:AllowPrivilegedWebAppAuthenticators) is true AND the PWA is hosted on a
    /// separate origin from the Relay (DomainGate:Relay:PwaOrigin), and every privileged PWA device
    /// requires second-admin out-of-band fingerprint approval.
    /// </summary>
    public bool AllowPrivilegedWebAppAuthenticators { get; set; } = false;
    public bool BypassBreakGlass { get; set; } = true;
    public FailBehavior FailBehavior { get; set; } = FailBehavior.FailClosed;
    public bool IsEnabled { get; set; } = true;
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AuditEvent
{
    public long Id { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string CorrelationId { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public string Outcome { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string ClientIp { get; set; } = string.Empty;
    public LogonScenario Scenario { get; set; }
    public string? FactorUsed { get; set; }
    public string Detail { get; set; } = string.Empty;
}

public sealed class ConsumedDecisionToken
{
    public string Nonce { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset ConsumedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class TrustedMachineSession
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public UserAccount? User { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public DateTimeOffset TrustedUntilUtc { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastUsedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AdminAccount
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = "Operator"; // SuperAdmin | Operator | Auditor
    public string AuthSource { get; set; } = "Local"; // Local | ActiveDirectory
    public bool IsActive { get; set; } = true;
    public bool MustChangePassword { get; set; }
    public int FailedAttempts { get; set; }
    public int LockoutCount { get; set; }
    public DateTimeOffset? LockoutUntilUtc { get; set; }

    // Mandatory Admin TOTP MFA state
    public string? EncryptedTotpSecretBase64 { get; set; }
    public string? TotpNonceBase64 { get; set; }
    public string? TotpTagBase64 { get; set; }
    public int TotpKeyVersion { get; set; } = 1;
    public bool IsMfaEnrolled { get; set; }
    public long TotpLastUsedTimeStep { get; set; } = -1;

    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastLoginAtUtc { get; set; }
}

public sealed class AdminSession
{
    public string TokenHash { get; set; } = string.Empty;
    public Guid AdminId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Role { get; set; } = "Operator";
    public bool MfaVerified { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset LastActivityUtc { get; set; }
}

public sealed class SelfServiceSession
{
    public string TokenHash { get; set; } = string.Empty;
    public Guid UserId { get; set; }
    public string Domain { get; set; } = string.Empty;
    public string SamAccountName { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset? StepUpPushVerifiedAtUtc { get; set; }
    public Guid? PendingStepUpChallengeId { get; set; }
}

public sealed class RateLimitEvent
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string BucketKey { get; set; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
}

public sealed class RateLimitCounter
{
    public string CounterKey { get; set; } = string.Empty;
    public int Count { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
}

public sealed class MachineSprayOptions
{
    public int DistinctUserThreshold { get; set; } = 15;
    public int WindowMinutes { get; set; } = 10;
    public bool QuarantineOnSpray { get; set; } = true;
    public string[] ExemptMachines { get; set; } = [];
}

public sealed class UserMachineLockout
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public int LockoutCount { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Persists DomainGate.Server's cluster-shared P-256 relay identity keys ("relay-client" and
/// "server-signing") in the database, encrypted at rest using ISecretProtector (HaMasterKeyBase64
/// / master.key.dpapi) so multi-node HA clusters share identical Relay auth and pinned signing keys.
/// </summary>
public sealed class RelayIdentityKey
{
    public string KeyName { get; set; } = string.Empty; // "relay-client" | "server-signing"
    public string EncryptedPkcs8Base64 { get; set; } = string.Empty;
    public string NonceBase64 { get; set; } = string.Empty;
    public string TagBase64 { get; set; } = string.Empty;
    public int KeyVersion { get; set; } = 1;
    public string PublicKeySpkiPem { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
