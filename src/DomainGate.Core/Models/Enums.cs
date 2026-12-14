namespace DomainGate.Core.Models;

public enum LogonScenario
{
    Unknown = 0,
    InteractiveLogon = 1,
    WorkstationUnlock = 2,
    RemoteDesktop = 3,
    UacElevation = 4
}

public enum MfaFactorType
{
    Totp = 1,
    Push = 2,
    RecoveryCode = 3,
    Fido2 = 4,
    SmartCardRfid = 5
}

public enum PolicyDecision
{
    Deny = 0,
    RequireMfa = 1,
    Bypass = 2,
    EnrollRequired = 3
}

/// <summary>
/// Phase 1 validates MFA before handing Windows credentials to LSASS;
/// Phase 2 switches accounts to SMARTCARD_REQUIRED and issues ephemeral PKINIT certificates.
/// </summary>
public enum AuthCompletionMode
{
    PasswordValidated = 1,
    PkinitCertificateIssued = 2
}

public enum PushChallengeStatus
{
    Pending = 0,
    Approved = 1,
    Denied = 2,
    Expired = 3,
    FailedMatch = 4
}

public enum FailBehavior
{
    FailClosed = 0,
    FailOpenAudit = 1
}
