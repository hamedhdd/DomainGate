using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Infrastructure.Services;

public sealed record TotpEnrollmentProvisionResult(
    Guid EnrollmentId,
    string Base32Secret,
    string OtpAuthUri);

public sealed record MachineRegistrationResult(
    Guid MachineId,
    string ApiKeyPlaintext,
    string HmacSecretBase64,
    string ApiKeyPrefix);

public sealed class EnrollmentService
{
    private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // Ambiguity-free alphabet
    private readonly IUserRepository _users;
    private readonly ITotpAlgorithm _totp;
    private readonly ISecretProtector _protector;
    private readonly IPasswordHasher _hasher;
    private readonly ITokenHasher _tokenHasher;
    private readonly IAuditLogger _audit;
    private readonly IDomainCanonicalizer _domainCanonicalizer;

    public EnrollmentService(
        IUserRepository users,
        ITotpAlgorithm totp,
        ISecretProtector protector,
        IPasswordHasher hasher,
        IAuditLogger audit,
        IDomainCanonicalizer? domainCanonicalizer = null,
        ITokenHasher? tokenHasher = null)
    {
        _users = users;
        _totp = totp;
        _protector = protector;
        _hasher = hasher;
        _tokenHasher = tokenHasher ?? throw new ArgumentNullException(nameof(tokenHasher));
        _audit = audit;
        _domainCanonicalizer = domainCanonicalizer ?? IdentityDomainCanonicalizer.Instance;
    }

    public async Task<UserAccount> EnsureUserAsync(string domain, string samAccountName, string? displayName = null, bool isBreakGlass = false, CancellationToken ct = default, string? userPrincipalName = null)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(samAccountName);
        var existing = await _users.FindByDomainUserAsync(normDomain, normUser, ct);
        if (existing is not null)
        {
            if (!string.IsNullOrWhiteSpace(displayName) && existing.DisplayName == existing.SamAccountName)
                existing.DisplayName = LogSanitizer.Sanitize(displayName, 256);
            if (!string.IsNullOrWhiteSpace(userPrincipalName))
                existing.UserPrincipalName = LogSanitizer.Sanitize(userPrincipalName, 256);
            await _users.SaveChangesAsync(ct);
            return existing;
        }

        var user = new UserAccount
        {
            Domain = normDomain,
            SamAccountName = normUser,
            UserPrincipalName = string.IsNullOrWhiteSpace(userPrincipalName)
                ? $"{normUser}@{normDomain.ToLowerInvariant()}.local"
                : LogSanitizer.Sanitize(userPrincipalName, 256),
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? normUser : LogSanitizer.Sanitize(displayName, 256),
            IsBreakGlass = isBreakGlass
        };
        await _users.AddAsync(user, ct);
        await _users.SaveChangesAsync(ct);
        return user;
    }

    public async Task<TotpEnrollmentProvisionResult> BeginTotpEnrollmentAsync(Guid userId, string label, string issuer = "DomainGate", bool autoConfirm = false, CancellationToken ct = default, string? performedByAdmin = null)
    {
        var user = await _users.FindByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException("User not found.");

        byte[] rawSecret = _totp.GenerateSecret(20);
        try
        {
            string base32 = _totp.EncodeBase32(rawSecret);
            var encrypted = _protector.Encrypt(rawSecret);

            var enrollment = new TotpEnrollment
            {
                UserId = user.Id,
                Label = LogSanitizer.Sanitize(string.IsNullOrWhiteSpace(label) ? "Authenticator" : label, 128),
                EncryptedSecretBase64 = encrypted.CiphertextBase64,
                NonceBase64 = encrypted.NonceBase64,
                TagBase64 = encrypted.TagBase64,
                KeyVersion = encrypted.KeyVersion,
                Digits = 6,
                PeriodSeconds = 30,
                HashAlgorithm = "SHA1",
                IsConfirmed = autoConfirm,
                IsActive = true
            };

            user.TotpEnrollments.Add(enrollment);
            await _users.SaveChangesAsync(ct);

            string accountLabel = Uri.EscapeDataString($"{user.Domain}\\{user.SamAccountName}");
            string escapedIssuer = Uri.EscapeDataString(issuer);
            string uri = $"otpauth://totp/{escapedIssuer}:{accountLabel}?secret={base32}&issuer={escapedIssuer}&algorithm=SHA1&digits=6&period=30";

            string actor = string.IsNullOrWhiteSpace(performedByAdmin) ? "system" : LogSanitizer.NormalizeUsername(performedByAdmin);
            await _audit.WriteAsync(new AuditEventEntry(
                Guid.NewGuid().ToString("N")[..12], "TotpEnroll", autoConfirm ? "Confirmed" : "Pending",
                user.Domain, user.SamAccountName, string.IsNullOrWhiteSpace(performedByAdmin) ? "SERVER" : "CONSOLE", actor, LogonScenario.Unknown, "Totp",
                $"Admin '{actor}' created TOTP enrollment {enrollment.Id:N}."), ct);

            return new TotpEnrollmentProvisionResult(enrollment.Id, base32, uri);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawSecret);
        }
    }

    public async Task<bool> ConfirmTotpEnrollmentAsync(Guid userId, Guid enrollmentId, string verificationCode, CancellationToken ct = default, string? performedByAdmin = null)
    {
        var user = await _users.FindByIdAsync(userId, ct);
        var enrollment = user?.TotpEnrollments.FirstOrDefault(e => e.Id == enrollmentId && e.IsActive);
        if (user is null || enrollment is null)
            return false;

        byte[] secret = _protector.Decrypt(new EncryptedPayload(
            enrollment.EncryptedSecretBase64,
            enrollment.NonceBase64,
            enrollment.TagBase64,
            enrollment.KeyVersion));

        try
        {
            if (!_totp.TryVerify(secret, verificationCode, DateTimeOffset.UtcNow, enrollment.LastUsedTimeStep, out long step, enrollment.Digits, enrollment.PeriodSeconds, 1, enrollment.HashAlgorithm))
                return false;

            enrollment.IsConfirmed = true;
            enrollment.LastUsedTimeStep = step;
            await _users.SaveChangesAsync(ct);

            string actor = string.IsNullOrWhiteSpace(performedByAdmin) ? "system" : LogSanitizer.NormalizeUsername(performedByAdmin);
            await _audit.WriteAsync(new AuditEventEntry(
                Guid.NewGuid().ToString("N")[..12], "TotpConfirm", "Succeeded",
                user.Domain, user.SamAccountName, string.IsNullOrWhiteSpace(performedByAdmin) ? "SERVER" : "CONSOLE", actor, LogonScenario.Unknown, "Totp",
                $"Admin '{actor}' confirmed TOTP enrollment {enrollment.Id:N}."), ct);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public sealed record LoginEnrollmentInviteResult(string InviteCode, DateTimeOffset ExpiresAtUtc);

    private static string NormalizeInviteCode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        return new string(raw.Trim().Where(char.IsAsciiLetterOrDigit).ToArray()).ToUpperInvariant();
    }

    /// <summary>
    /// Issues a time-limited, single-use, Argon2id-hashed invitation code allowing an unenrolled user
    /// to complete first-time QR enrollment on the Windows/RDP logon screen (when permitted by policy).
    /// </summary>
    public async Task<LoginEnrollmentInviteResult> IssueLoginEnrollmentInviteAsync(
        Guid userId,
        int ttlHours = 24,
        string issuedByAdmin = "admin",
        CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException("User not found.");

        if (user.IsDisabled ||
            user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) ||
            user.PushDevices.Any(d => d.IsActive))
        {
            throw new InvalidOperationException("User is disabled or already has active MFA factors.");
        }

        int clampedHours = Math.Clamp(ttlHours, 1, 168);
        var chars = new char[10];
        for (int i = 0; i < chars.Length; i++)
            chars[i] = RecoveryAlphabet[RandomNumberGenerator.GetInt32(RecoveryAlphabet.Length)];

        string formatted = $"{new string(chars, 0, 5)}-{new string(chars, 5, 5)}";
        string normalized = new string(chars);
        DateTimeOffset expiresAt = DateTimeOffset.UtcNow.AddHours(clampedHours);

        user.LoginEnrollmentCodeHash = _hasher.Hash(normalized);
        user.LoginEnrollmentCodeExpiresAtUtc = expiresAt;
        user.LoginEnrollmentFailedAttempts = 0;
        await _users.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "LoginEnrollmentInviteIssued", "Issued",
            user.Domain, user.SamAccountName, "CONSOLE", "admin", LogonScenario.Unknown, "Totp",
            $"Admin '{LogSanitizer.NormalizeUsername(issuedByAdmin)}' issued a {clampedHours}h login-screen QR enrollment invite."), ct);

        return new LoginEnrollmentInviteResult(formatted, expiresAt);
    }

    public async Task<bool> RevokeLoginEnrollmentInviteAsync(Guid userId, string revokedByAdmin = "admin", CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(userId, ct);
        if (user is null) return false;

        user.LoginEnrollmentCodeHash = null;
        user.LoginEnrollmentCodeExpiresAtUtc = null;
        user.LoginEnrollmentFailedAttempts = 0;
        await _users.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "LoginEnrollmentInviteRevoked", "Revoked",
            user.Domain, user.SamAccountName, "CONSOLE", "admin", LogonScenario.Unknown, "Totp",
            $"Admin '{LogSanitizer.NormalizeUsername(revokedByAdmin)}' revoked login-screen enrollment invite."), ct);
        return true;
    }

    /// <summary>
    /// Initiates a first-time TOTP enrollment directly from the Windows/RDP login screen.
    /// Strictly requires a valid, unexpired, admin-issued invitation code and zero existing confirmed MFA factors.
    /// </summary>
    public async Task<TotpEnrollmentProvisionResult> BeginLoginScreenTotpEnrollmentAsync(
        string domain,
        string samAccountName,
        string enrollmentCode,
        string machineName,
        string clientIp,
        LogonScenario scenario,
        string correlationId,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(samAccountName);
        var user = await _users.FindByDomainUserAsync(normDomain, normUser, ct);
        var now = DateTimeOffset.UtcNow;

        if (user is null ||
            user.IsDisabled ||
            user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) ||
            user.PushDevices.Any(d => d.IsActive) ||
            user.RecoveryCodes.Any(r => !r.IsUsed) ||
            !user.HasActiveLoginEnrollmentInvite(now))
        {
            throw new InvalidOperationException("First-time login-screen enrollment is not authorized for this account.");
        }

        string normalizedCode = NormalizeInviteCode(enrollmentCode);
        if (string.IsNullOrEmpty(normalizedCode) || !_hasher.Verify(normalizedCode, user.LoginEnrollmentCodeHash!))
        {
            user.LoginEnrollmentFailedAttempts++;
            bool burned = user.LoginEnrollmentFailedAttempts >= 5;
            if (burned)
            {
                user.LoginEnrollmentCodeHash = null;
                user.LoginEnrollmentCodeExpiresAtUtc = null;
                user.LoginEnrollmentFailedAttempts = 0;
            }
            await _users.SaveChangesAsync(ct);

            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "LoginScreenTotpEnrollInviteFailed", burned ? "InviteRevoked" : "Failed",
                user.Domain, user.SamAccountName, LogSanitizer.Sanitize(machineName, 128),
                LogSanitizer.Sanitize(clientIp, 64), scenario, "Totp",
                burned
                    ? "5 invalid login-screen enrollment invite attempts; invitation revoked."
                    : "Invalid login-screen enrollment invite code."), ct);
            throw new UnauthorizedAccessException("Invalid or expired enrollment invite code.");
        }

        user.LoginEnrollmentFailedAttempts = 0;

        // Revoke any stale unconfirmed pending enrollments so only one QR secret is active at a time.
        foreach (var stale in user.TotpEnrollments.Where(t => t.IsActive && !t.IsConfirmed))
        {
            stale.IsActive = false;
        }

        byte[] rawSecret = _totp.GenerateSecret(20);
        try
        {
            string base32 = _totp.EncodeBase32(rawSecret);
            var encrypted = _protector.Encrypt(rawSecret);

            var enrollment = new TotpEnrollment
            {
                UserId = user.Id,
                Label = "First-Login Authenticator",
                EncryptedSecretBase64 = encrypted.CiphertextBase64,
                NonceBase64 = encrypted.NonceBase64,
                TagBase64 = encrypted.TagBase64,
                KeyVersion = encrypted.KeyVersion,
                Digits = 6,
                PeriodSeconds = 30,
                HashAlgorithm = "SHA1",
                IsConfirmed = false,
                IsActive = true
            };

            user.TotpEnrollments.Add(enrollment);
            await _users.SaveChangesAsync(ct);

            string accountLabel = Uri.EscapeDataString($"{user.Domain}\\{user.SamAccountName}");
            string escapedIssuer = Uri.EscapeDataString("DomainGate");
            string uri = $"otpauth://totp/{escapedIssuer}:{accountLabel}?secret={base32}&issuer={escapedIssuer}&algorithm=SHA1&digits=6&period=30";

            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "LoginScreenTotpEnrollBegin", "Pending",
                user.Domain, user.SamAccountName, LogSanitizer.Sanitize(machineName, 128),
                LogSanitizer.Sanitize(clientIp, 64), scenario, "Totp",
                $"Issued first-login TOTP QR enrollment {enrollment.Id:N} using valid admin invite."), ct);

            return new TotpEnrollmentProvisionResult(enrollment.Id, base32, uri);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawSecret);
        }
    }

    /// <summary>
    /// Confirms a pending first-time login-screen TOTP enrollment with a live 6-digit code,
    /// atomically consumes the one-time admin invite, and writes a high-visibility security alert.
    /// </summary>
    public async Task<bool> ConfirmLoginScreenTotpEnrollmentAsync(
        string domain,
        string samAccountName,
        Guid enrollmentId,
        string verificationCode,
        string machineName,
        string clientIp,
        LogonScenario scenario,
        string correlationId,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(samAccountName);
        var user = await _users.FindByDomainUserAsync(normDomain, normUser, ct);
        var now = DateTimeOffset.UtcNow;
        if (user is null || user.IsDisabled || !user.HasActiveLoginEnrollmentInvite(now))
            return false;

        if (user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) ||
            user.PushDevices.Any(d => d.IsActive))
        {
            return false;
        }

        var enrollment = user.TotpEnrollments.FirstOrDefault(e => e.Id == enrollmentId && e.IsActive && !e.IsConfirmed);
        if (enrollment is null)
            return false;

        byte[] secret = _protector.Decrypt(new EncryptedPayload(
            enrollment.EncryptedSecretBase64,
            enrollment.NonceBase64,
            enrollment.TagBase64,
            enrollment.KeyVersion));

        try
        {
            if (!_totp.TryVerify(secret, verificationCode, now, enrollment.LastUsedTimeStep, out long step, enrollment.Digits, enrollment.PeriodSeconds, 1, enrollment.HashAlgorithm))
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    correlationId, "LoginScreenTotpEnrollConfirm", "Failed",
                    user.Domain, user.SamAccountName, LogSanitizer.Sanitize(machineName, 128),
                    LogSanitizer.Sanitize(clientIp, 64), scenario, "Totp",
                    "Invalid 6-digit confirmation code during first-login enrollment."), ct);
                return false;
            }

            enrollment.IsConfirmed = true;
            enrollment.LastUsedTimeStep = step;
            user.LastAuthenticatedAtUtc = now;
            // Consume the one-time admin invitation code so it can never be reused.
            user.LoginEnrollmentCodeHash = null;
            user.LoginEnrollmentCodeExpiresAtUtc = null;
            user.LoginEnrollmentFailedAttempts = 0;
            await _users.SaveChangesAsync(ct);

            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "SecurityAlert_LoginScreenMfaEnrolled", "AlertEnrolled",
                user.Domain, user.SamAccountName, LogSanitizer.Sanitize(machineName, 128),
                LogSanitizer.Sanitize(clientIp, 64), scenario, "Totp",
                $"ALERT: User completed first-time login-screen TOTP enrollment {enrollment.Id:N} on {LogSanitizer.Sanitize(machineName, 128)} ({scenario}); one-time invite consumed."), ct);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public async Task<IReadOnlyList<string>> GenerateRecoveryCodesAsync(Guid userId, int count = 10, CancellationToken ct = default, string? performedByAdmin = null)
    {
        var user = await _users.FindByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException("User not found.");

        // Invalidate previous unused recovery codes when regenerating.
        foreach (var old in user.RecoveryCodes.Where(r => !r.IsUsed))
        {
            old.IsUsed = true;
            old.UsedAtUtc = DateTimeOffset.UtcNow;
        }

        var plaintextCodes = new List<string>(count);
        for (int i = 0; i < count; i++)
        {
            string raw = GenerateRandomCode(10);
            string formatted = $"{raw[..5]}-{raw[5..]}";
            plaintextCodes.Add(formatted);

            user.RecoveryCodes.Add(new RecoveryCode
            {
                UserId = user.Id,
                CodeHash = _hasher.Hash(raw),
                IsUsed = false
            });
        }

        await _users.SaveChangesAsync(ct);

        string actor = string.IsNullOrWhiteSpace(performedByAdmin) ? "system" : LogSanitizer.NormalizeUsername(performedByAdmin);
        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "RecoveryCodesGenerated", "Succeeded",
            user.Domain, user.SamAccountName, string.IsNullOrWhiteSpace(performedByAdmin) ? "SERVER" : "CONSOLE", actor, LogonScenario.Unknown, "RecoveryCode",
            $"Admin '{actor}' generated {count} single-use Argon2id-hashed recovery codes."), ct);

        return plaintextCodes;
    }

    public async Task<(PushDevice Device, string DeviceBearerToken)> RegisterPushDeviceAsync(
        Guid userId,
        string deviceName,
        string publicKeySpkiPem,
        CancellationToken ct = default,
        string? performedByAdmin = null)
    {
        var user = await _users.FindByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException("User not found.");

        // Validate PEM key before persisting (must be ECDSA >= 256-bit)
        using (var ecdsa = ECDsa.Create())
        {
            ecdsa.ImportFromPem(publicKeySpkiPem);
            if (ecdsa.KeySize < 256)
                throw new ArgumentException("Push device ECDSA key must be at least 256-bit (P-256 or stronger).");
        }

        string bearer = "dgd_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string routingId = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var device = new PushDevice
        {
            UserId = user.Id,
            DeviceName = LogSanitizer.Sanitize(string.IsNullOrWhiteSpace(deviceName) ? "Companion Device" : deviceName, 128),
            PublicKeySpkiPem = publicKeySpkiPem.Trim(),
            RelayRoutingId = routingId,
            DeviceTokenHash = _tokenHasher.Hash(bearer),
            IsActive = true
        };

        user.PushDevices.Add(device);
        await _users.SaveChangesAsync(ct);

        string actor = string.IsNullOrWhiteSpace(performedByAdmin) ? "system" : LogSanitizer.NormalizeUsername(performedByAdmin);
        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "PushDeviceEnroll", "Succeeded",
            user.Domain, user.SamAccountName, string.IsNullOrWhiteSpace(performedByAdmin) ? "SERVER" : "CONSOLE", actor, LogonScenario.Unknown, "Push",
            $"Admin '{actor}' enrolled push device '{device.DeviceName}' ({device.Id:N})."), ct);

        return (device, bearer);
    }

    public sealed record PushPairingCodeResult(string PairingCode, DateTimeOffset ExpiresAtUtc);

    public async Task<PushPairingCodeResult> IssuePushPairingCodeAsync(
        Guid userId,
        int validMinutes = 15,
        string? issuedByAdmin = null,
        CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException("User not found.");

        int clampedMinutes = Math.Clamp(validMinutes, 5, 1440);
        string raw = GenerateRandomCode(10);
        string displayCode = $"{raw[..5]}-{raw[5..]}";
        var expires = DateTimeOffset.UtcNow.AddMinutes(clampedMinutes);

        user.PushPairingCodeHash = _hasher.Hash(raw);
        user.PushPairingCodeExpiresAtUtc = expires;
        user.PushPairingCodeFailedAttempts = 0;
        user.PushPairingCodeRequiresEncryption = true;
        await _users.SaveChangesAsync(ct);

        string actor = string.IsNullOrWhiteSpace(issuedByAdmin) ? "admin" : LogSanitizer.NormalizeUsername(issuedByAdmin);
        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "PushPairingCodeIssued", "Succeeded",
            user.Domain, user.SamAccountName, "CONSOLE", actor, LogonScenario.Unknown, "Push",
            $"Admin '{actor}' issued one-time mobile push pairing code (valid {clampedMinutes} min, expires {expires:O})."), ct);

        return new PushPairingCodeResult(displayCode, expires);
    }

    public async Task RevokePushPairingCodeAsync(Guid userId, string? revokedByAdmin = null, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException("User not found.");

        user.PushPairingCodeHash = null;
        user.PushPairingCodeExpiresAtUtc = null;
        user.PushPairingCodeFailedAttempts = 0;
        user.PushPairingCodeRequiresEncryption = false;
        await _users.SaveChangesAsync(ct);

        string actor = string.IsNullOrWhiteSpace(revokedByAdmin) ? "admin" : LogSanitizer.NormalizeUsername(revokedByAdmin);
        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "PushPairingCodeRevoked", "Succeeded",
            user.Domain, user.SamAccountName, "CONSOLE", actor, LogonScenario.Unknown, "Push",
            $"Admin '{actor}' revoked pending mobile push pairing code."), ct);
    }

    public async Task<(PushDevice Device, string DeviceBearerToken)> RedeemPushPairingCodeAsync(
        string domain,
        string username,
        string pairingCode,
        string deviceName,
        string publicKeySpkiPem,
        string clientIp,
        string correlationId,
        CancellationToken ct = default,
        string? encryptionPublicKeySpkiB64 = null,
        string devicePlatform = "android-native",
        string? webAuthnCredentialId = null,
        string? webAuthnRpId = null,
        string? webAuthnOrigin = null,
        long initialWebAuthnSignCount = 0,
        bool pairingRequestWasEncrypted = false,
        bool enforceEncryptedRelayPairing = false,
        bool requireAdminApproval = false)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(username);
        var normCode = NormalizeInviteCode(pairingCode);
        var normPlatform = string.Equals(devicePlatform?.Trim(), "pwa", StringComparison.OrdinalIgnoreCase)
            ? "pwa"
            : "android-native";
        if (string.IsNullOrWhiteSpace(normCode))
            throw new UnauthorizedAccessException("A valid one-time pairing code is required.");

        var user = await _users.FindByDomainUserAsync(normDomain, normUser, ct);
        if (user is null || user.IsDisabled || !user.HasActivePushPairingCode(DateTimeOffset.UtcNow))
        {
            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "MobileDevicePair", "Rejected",
                normDomain, normUser, "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                "Rejected mobile pairing: no active pairing code or user disabled."), ct);
            throw new UnauthorizedAccessException("Invalid or expired pairing code.");
        }

        // SECURITY (Relay E2EE Pairing): Refuse plaintext pairing downgrades for all v2.8.0+ pairing codes
        // issued with a server-pairing-ecdh key. Only pre-upgrade QR codes (PushPairingCodeRequiresEncryption == false)
        // may fall back to plaintext during the short rollout window, emitting a SIEM SecurityAlert.
        if (enforceEncryptedRelayPairing && !pairingRequestWasEncrypted)
        {
            if (user.PushPairingCodeRequiresEncryption)
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    correlationId, "SecurityAlert_PlaintextPairingRejected", "Rejected",
                    user.Domain, user.SamAccountName, "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                    $"SECURITY ALERT: Rejected unencrypted Relay pairing attempt for {user.Domain}\\{user.SamAccountName} from {clientIp}; pairing code requires encryptedPairEnvelope (possible Relay MITM downgrade or outdated app < v2.8.0)."), ct);
                throw new InvalidOperationException(
                    "Encrypted pairing is required for this QR code. Update your DomainGate Authenticator app to v2.8.0+ and try again.");
            }

            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "SecurityAlert_LegacyPlaintextPairingUsed", "Warning",
                user.Domain, user.SamAccountName, "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                $"SECURITY ALERT: Accepted legacy unencrypted Relay pairing for pre-upgrade QR code ({user.Domain}\\{user.SamAccountName}, IP {clientIp})."), ct);
        }

        if (!_hasher.Verify(normCode, user.PushPairingCodeHash!))
        {
            user.PushPairingCodeFailedAttempts++;
            bool burned = user.PushPairingCodeFailedAttempts >= 5;
            if (burned)
            {
                user.PushPairingCodeHash = null;
                user.PushPairingCodeExpiresAtUtc = null;
            }
            await _users.SaveChangesAsync(ct);

            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "MobileDevicePair", "Rejected",
                user.Domain, user.SamAccountName, "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                burned ? "Invalid pairing code (5th attempt) — pairing code revoked." : "Invalid pairing code."), ct);
            throw new UnauthorizedAccessException("Invalid or expired pairing code.");
        }

        // Validate signing PEM key before burning the pairing code:
        // - Native Android requires ECDSA >= 256-bit (P-256 or stronger)
        // - PWA WebAuthn authenticators accept ECDSA >= 256-bit (ES256, alg -7) OR RSA >= 2048-bit (RS256, alg -257)
        ValidateSigningPublicKeyPem(publicKeySpkiPem, allowRsa: normPlatform == "pwa");

        if (normPlatform == "pwa")
        {
            if (string.IsNullOrWhiteSpace(webAuthnCredentialId) || webAuthnCredentialId.Trim().Length > 256)
                throw new ArgumentException("A valid WebAuthn credentialId is required for web-app authenticators.");
            if (string.IsNullOrWhiteSpace(webAuthnRpId) || string.IsNullOrWhiteSpace(webAuthnOrigin))
                throw new ArgumentException("Expected WebAuthn RP ID and Origin are required for web-app authenticators.");
        }

        // Validate optional P-256 ECDH encryption key (used for E2EE challenge envelopes over the untrusted Relay)
        string? validatedEncKeyPem = null;
        if (!string.IsNullOrWhiteSpace(encryptionPublicKeySpkiB64))
        {
            string trimmedEnc = encryptionPublicKeySpkiB64.Trim();
            using var ecdh = ECDiffieHellman.Create();
            if (trimmedEnc.StartsWith("-----BEGIN", StringComparison.Ordinal))
            {
                ecdh.ImportFromPem(trimmedEnc);
            }
            else
            {
                byte[] der = Convert.FromBase64String(trimmedEnc);
                ecdh.ImportSubjectPublicKeyInfo(der, out _);
            }
            if (ecdh.KeySize != 256)
                throw new ArgumentException("Push device encryption key must be NIST P-256.");
            validatedEncKeyPem = ecdh.ExportSubjectPublicKeyInfoPem();
        }

        // Burn pairing code immediately on valid redemption (single-use)
        user.PushPairingCodeHash = null;
        user.PushPairingCodeExpiresAtUtc = null;
        user.PushPairingCodeFailedAttempts = 0;
        user.PushPairingCodeRequiresEncryption = false;

        string bearer = "dgd_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string routingId = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        string signingKeyFp = ComputeSigningKeyFingerprint(publicKeySpkiPem);
        bool isPendingApproval = normPlatform == "pwa" && requireAdminApproval;
        var device = new PushDevice
        {
            UserId = user.Id,
            DeviceName = LogSanitizer.Sanitize(string.IsNullOrWhiteSpace(deviceName) ? "Companion Device" : deviceName, 128),
            PublicKeySpkiPem = publicKeySpkiPem.Trim(),
            EncryptionPublicKeySpkiPem = validatedEncKeyPem,
            RelayRoutingId = routingId,
            Platform = normPlatform,
            WebAuthnCredentialId = normPlatform == "pwa" ? webAuthnCredentialId!.Trim() : null,
            WebAuthnRpId = normPlatform == "pwa" ? webAuthnRpId!.Trim().ToLowerInvariant() : null,
            WebAuthnOrigin = normPlatform == "pwa" ? webAuthnOrigin!.Trim() : null,
            WebAuthnSignCount = normPlatform == "pwa" ? Math.Max(0, initialWebAuthnSignCount) : 0,
            ApprovalStatus = isPendingApproval ? "Pending" : "Approved",
            SigningKeyFingerprint = signingKeyFp,
            DeviceTokenHash = _tokenHasher.Hash(bearer),
            IsActive = !isPendingApproval
        };

        user.PushDevices.Add(device);
        await _users.SaveChangesAsync(ct);

        if (isPendingApproval)
        {
            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "SecurityAlert_PrivilegedWebAppPendingApproval", "PendingApproval",
                user.Domain, user.SamAccountName, "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                $"SECURITY ALERT: Privileged account '{user.Domain}\\{user.SamAccountName}' paired web-app device '{device.DeviceName}' ({device.Id:N}, key {signingKeyFp}) from {clientIp}. Device is INACTIVE pending second-SuperAdmin out-of-band fingerprint approval."), ct);
        }
        else
        {
            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "SecurityAlert_MobileDevicePaired", "Succeeded",
                user.Domain, user.SamAccountName, "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                $"SECURITY ALERT: Push device '{device.DeviceName}' ({device.Id:N}, platform={device.Platform}, key {signingKeyFp}) paired via one-time pairing code from {clientIp}."), ct);
        }

        return (device, bearer);
    }

    public static string ComputeSigningKeyFingerprint(string publicKeySpkiPem)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeySpkiPem);
            return DomainGate.Relay.Protocol.RelayCrypto.ComputePublicKeyFingerprint(ecdsa.ExportSubjectPublicKeyInfo());
        }
        catch (CryptographicException) { }

        using var rsa = RSA.Create();
        rsa.ImportFromPem(publicKeySpkiPem);
        return DomainGate.Relay.Protocol.RelayCrypto.ComputePublicKeyFingerprint(rsa.ExportSubjectPublicKeyInfo());
    }

    private static void ValidateSigningPublicKeyPem(string publicKeySpkiPem, bool allowRsa)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeySpkiPem);
            if (ecdsa.KeySize < 256)
                throw new ArgumentException("Push device ECDSA key must be at least 256-bit (P-256 or stronger).");
            return;
        }
        catch (ArgumentException)
        {
            throw;
        }
        catch (CryptographicException) when (allowRsa)
        {
            // Fall through to RSA validation for RS256 WebAuthn platform authenticators
        }

        using var rsa = RSA.Create();
        rsa.ImportFromPem(publicKeySpkiPem);
        if (rsa.KeySize < 2048)
            throw new ArgumentException("WebAuthn RSA signing key must be at least 2048-bit.");
    }

    private static string GenerateRandomCode(int length)
    {
        Span<char> chars = stackalloc char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = RecoveryAlphabet[RandomNumberGenerator.GetInt32(RecoveryAlphabet.Length)];
        }
        return new string(chars);
    }
}

public sealed class MachineRegistrationService
{
    private static readonly System.Text.RegularExpressions.Regex AgentVersionRegex = new(
        @"^[0-9]+(\.[0-9]+){1,3}(-[A-Za-z0-9.\-]+)?$",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    // SECURITY: X-DomainGate-Agent-Version is self-reported by the endpoint and NOT covered by the
    // HMAC request signature. Treat it as strictly informational dashboard telemetry — it must NEVER
    // be used to allow, deny, or weaken any authentication, authorization, or policy decision.
    private static string? SanitizeAgentVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string trimmed = raw.Trim();
        if (trimmed.Length > 32) return null;
        return AgentVersionRegex.IsMatch(trimmed) ? trimmed : null;
    }

    private readonly IMachineRepository _machines;
    private readonly IPasswordHasher _hasher;
    private readonly ITokenHasher _tokenHasher;
    private readonly ISecretProtector _protector;
    private readonly IAuditLogger _audit;
    private readonly IDomainCanonicalizer _domainCanonicalizer;

    public MachineRegistrationService(
        IMachineRepository machines,
        IPasswordHasher hasher,
        ISecretProtector protector,
        IAuditLogger audit,
        IDomainCanonicalizer? domainCanonicalizer = null,
        ITokenHasher? tokenHasher = null)
    {
        _machines = machines;
        _hasher = hasher;
        _tokenHasher = tokenHasher ?? throw new ArgumentNullException(nameof(tokenHasher));
        _protector = protector;
        _audit = audit;
        _domainCanonicalizer = domainCanonicalizer ?? IdentityDomainCanonicalizer.Instance;
    }

    public async Task<MachineRegistrationResult> RegisterOrRotateMachineAsync(
        string domain,
        string machineName,
        string? clientCertThumbprint = null,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normMachine = LogSanitizer.Sanitize(machineName, 128).ToUpperInvariant();
        if (ReservedMachineNames.IsReserved(normMachine))
            throw new ArgumentException($"Machine name '{normMachine}' is reserved and cannot be registered.");
        var normThumb = string.IsNullOrWhiteSpace(clientCertThumbprint)
            ? null
            : clientCertThumbprint.Trim().Replace(" ", "").ToUpperInvariant();

        string prefix = "dgm_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        string secretPart = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string apiKeyPlaintext = $"{prefix}.{secretPart}";

        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        string hmacBase64 = Convert.ToBase64String(hmacKey);
        var encHmac = _protector.Encrypt(hmacKey);
        CryptographicOperations.ZeroMemory(hmacKey);

        var existing = await _machines.FindByNameAsync(normDomain, normMachine, ct);
        if (existing is null)
        {
            existing = new RegisteredMachine
            {
                Domain = normDomain,
                MachineName = normMachine,
                ClientCertThumbprint = normThumb,
                ApiKeyPrefix = prefix,
                ApiKeyHash = _tokenHasher.Hash(apiKeyPlaintext),
                EncryptedHmacKeyBase64 = encHmac.CiphertextBase64,
                HmacNonceBase64 = encHmac.NonceBase64,
                HmacTagBase64 = encHmac.TagBase64,
                HmacKeyVersion = encHmac.KeyVersion,
                IsActive = true
            };
            await _machines.AddAsync(existing, ct);
        }
        else
        {
            existing.ClientCertThumbprint = normThumb ?? existing.ClientCertThumbprint;
            existing.ApiKeyPrefix = prefix;
            existing.ApiKeyHash = _tokenHasher.Hash(apiKeyPlaintext);
            existing.EncryptedHmacKeyBase64 = encHmac.CiphertextBase64;
            existing.HmacNonceBase64 = encHmac.NonceBase64;
            existing.HmacTagBase64 = encHmac.TagBase64;
            existing.HmacKeyVersion = encHmac.KeyVersion;
            existing.IsActive = true;
        }

        await _machines.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "MachineRegistered", "Succeeded",
            normDomain, "SYSTEM", normMachine, "local", LogonScenario.Unknown, null,
            $"Machine registered with prefix {prefix}."), ct);

        return new MachineRegistrationResult(existing.Id, apiKeyPlaintext, hmacBase64, prefix);
    }

    public async Task<RegisteredMachine?> AuthenticateMachineAsync(
        string? clientCertThumbprint,
        string? apiKeyHeader,
        string? timestampHeader,
        string? hmacSignatureHeader,
        string httpMethod,
        string pathAndQuery,
        string bodySha256Hex,
        string? agentVersion = null,
        CancellationToken ct = default)
    {
        string? validAgentVersion = SanitizeAgentVersion(agentVersion);

        // Path 1: mTLS AD CS Client Certificate
        if (!string.IsNullOrWhiteSpace(clientCertThumbprint))
        {
            var thumb = clientCertThumbprint.Trim().Replace(" ", "").ToUpperInvariant();
            var certMachine = await _machines.FindByCertThumbprintAsync(thumb, ct);
            if (certMachine is not null)
            {
                certMachine.LastSeenAtUtc = DateTimeOffset.UtcNow;
                if (validAgentVersion is not null)
                    certMachine.AgentVersion = validAgentVersion;
                await _machines.SaveChangesAsync(ct);
                return certMachine;
            }
        }

        // Path 2: Per-machine API Key + MANDATORY HMAC-SHA256 timestamped request signature
        if (string.IsNullOrWhiteSpace(apiKeyHeader) ||
            string.IsNullOrWhiteSpace(timestampHeader) ||
            string.IsNullOrWhiteSpace(hmacSignatureHeader))
        {
            return null;
        }

        int dot = apiKeyHeader.IndexOf('.');
        if (dot <= 0)
            return null;

        if (!long.TryParse(timestampHeader.Trim(), out long unixTs))
            return null;

        long drift = Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - unixTs);
        if (drift > 120)
            return null;

        string prefix = apiKeyHeader[..dot];
        var machine = await _machines.FindByApiKeyPrefixAsync(prefix, ct);
        if (machine is null)
            return null;

        // SECURITY (Anti-DoS): Verify the fast HMAC-SHA256 request signature FIRST before verifying ApiKeyHash.
        // An unauthenticated caller holding only a leaked ApiKeyPrefix can never trigger legacy Argon2id hashing.
        byte[] hmacKey;
        try
        {
            hmacKey = _protector.Decrypt(new EncryptedPayload(
                machine.EncryptedHmacKeyBase64, machine.HmacNonceBase64, machine.HmacTagBase64, machine.HmacKeyVersion));
        }
        catch (CryptographicException)
        {
            return null;
        }
        try
        {
            string canonical = $"{unixTs}.{httpMethod.ToUpperInvariant()}.{pathAndQuery}.{bodySha256Hex.ToLowerInvariant()}";
            byte[] expected = HMACSHA256.HashData(hmacKey, System.Text.Encoding.UTF8.GetBytes(canonical));
            byte[] provided;
            try
            {
                provided = Convert.FromHexString(hmacSignatureHeader.Trim());
            }
            catch (FormatException)
            {
                return null;
            }

            if (provided.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, provided))
                return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hmacKey);
        }

        // Verify machine API key using fast server-keyed HMAC-SHA256 (with transparent auto-upgrade for legacy Argon2id rows).
        if (_tokenHasher.IsSupportedFormat(machine.ApiKeyHash))
        {
            if (!_tokenHasher.Verify(apiKeyHeader, machine.ApiKeyHash))
                return null;
        }
        else
        {
            if (!_hasher.Verify(apiKeyHeader, machine.ApiKeyHash))
                return null;
            machine.ApiKeyHash = _tokenHasher.Hash(apiKeyHeader);
        }

        machine.LastSeenAtUtc = DateTimeOffset.UtcNow;
        if (validAgentVersion is not null)
            machine.AgentVersion = validAgentVersion;
        await _machines.SaveChangesAsync(ct);
        return machine;
    }

    public sealed record AutoEnrollRequestResult(Guid RegistrationId, string Status, string PickupSecret, DateTimeOffset ExpiresAtUtc);
    public sealed record AutoEnrollPickupResult(string Status, string? ApiKeyPlaintext = null, string? HmacSecretBase64 = null, string? Message = null);

    public async Task<AutoEnrollRequestResult> RequestAutoEnrollmentAsync(
        string domain,
        string machineName,
        string? clientCertThumbprint,
        string clientIp,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normMachine = LogSanitizer.Sanitize(machineName, 128).TrimEnd('$').ToUpperInvariant();
        if (ReservedMachineNames.IsReserved(normMachine))
        {
            await _audit.WriteAsync(new AuditEventEntry(
                Guid.NewGuid().ToString("N")[..12], "MachineAutoEnroll", "ReservedName",
                normDomain, "SYSTEM", normMachine, LogSanitizer.Sanitize(clientIp, 64), LogonScenario.Unknown, null,
                $"Rejected auto-enrollment request for reserved machine name '{normMachine}'."), ct);
            throw new ArgumentException($"Machine name '{normMachine}' is reserved and cannot be enrolled.");
        }
        var normThumb = string.IsNullOrWhiteSpace(clientCertThumbprint)
            ? null
            : clientCertThumbprint.Trim().Replace(" ", "").ToUpperInvariant();

        var existing = await _machines.FindByNameAsync(normDomain, normMachine, ct);
        var now = DateTimeOffset.UtcNow;
        if (existing is not null && existing.IsActive && existing.ApprovalStatus == "Approved")
            throw new InvalidOperationException("This workstation is already registered and active. Rotate its key from the Admin Console if needed.");

        // SECURITY: Never overwrite an active unexpired Pending request (prevents pickup-secret hijacking).
        if (existing is not null
            && existing.ApprovalStatus == "Pending"
            && existing.EnrollmentPickupExpiresAtUtc is not null
            && existing.EnrollmentPickupExpiresAtUtc > now)
        {
            throw new InvalidOperationException("A pending registration request already exists for this workstation. Approve or reject it in the Admin Console first.");
        }

        string pickupSecret = "dgp_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        var expires = now.AddHours(24);
        string pendingPrefix = "pend_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        string safeIp = LogSanitizer.Sanitize(clientIp, 64);

        if (existing is null)
        {
            existing = new RegisteredMachine
            {
                Domain = normDomain,
                MachineName = normMachine,
                ClientCertThumbprint = normThumb,
                ApiKeyPrefix = pendingPrefix,
                ApiKeyHash = string.Empty,
                EncryptedHmacKeyBase64 = string.Empty,
                HmacNonceBase64 = string.Empty,
                HmacTagBase64 = string.Empty,
                IsActive = false,
                ApprovalStatus = "Pending",
                EnrollmentRequestedFromIp = safeIp,
                EnrollmentPickupTokenHash = _tokenHasher.Hash(pickupSecret),
                EnrollmentPickupExpiresAtUtc = expires
            };
            await _machines.AddAsync(existing, ct);
        }
        else
        {
            // Only preserve/set verified mTLS thumbprint; never accept untrusted caller-supplied thumbprint
            existing.ClientCertThumbprint = normThumb;
            existing.IsActive = false;
            existing.ApprovalStatus = "Pending";
            existing.EnrollmentRequestedFromIp = safeIp;
            existing.EnrollmentPickupTokenHash = _tokenHasher.Hash(pickupSecret);
            existing.EnrollmentPickupExpiresAtUtc = expires;
            existing.PendingApiKeyCiphertext = null;
            existing.PendingApiKeyNonce = null;
            existing.PendingApiKeyTag = null;
        }

        await _machines.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "MachineAutoEnrollRequested", "PendingApproval",
            normDomain, "SYSTEM", normMachine, safeIp, LogonScenario.Unknown, null,
            $"Workstation '{normDomain}\\{normMachine}' requested automatic registration from {safeIp} (pending admin approval)."), ct);

        return new AutoEnrollRequestResult(existing.Id, "Pending", pickupSecret, expires);
    }

    public async Task<bool> ApprovePendingMachineAsync(Guid machineId, string approvedByAdmin, DomainGateDbContext db, CancellationToken ct = default)
    {
        var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == machineId, ct);
        if (machine is null || machine.ApprovalStatus != "Pending")
            return false;

        string prefix = "dgm_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        string secretPart = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string apiKeyPlaintext = $"{prefix}.{secretPart}";

        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        string hmacBase64 = Convert.ToBase64String(hmacKey);
        var encHmac = _protector.Encrypt(hmacKey);
        CryptographicOperations.ZeroMemory(hmacKey);

        // Encrypt one-time pickup bundle so the waiting endpoint can retrieve its keys once over TLS
        byte[] pickupJson = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { apiKeyPlaintext, hmacSecretBase64 = hmacBase64 });
        var encPickup = _protector.Encrypt(pickupJson);
        CryptographicOperations.ZeroMemory(pickupJson);

        machine.ApiKeyPrefix = prefix;
        machine.ApiKeyHash = _tokenHasher.Hash(apiKeyPlaintext);
        machine.EncryptedHmacKeyBase64 = encHmac.CiphertextBase64;
        machine.HmacNonceBase64 = encHmac.NonceBase64;
        machine.HmacTagBase64 = encHmac.TagBase64;
        machine.HmacKeyVersion = encHmac.KeyVersion;
        machine.PendingApiKeyCiphertext = encPickup.CiphertextBase64;
        machine.PendingApiKeyNonce = encPickup.NonceBase64;
        machine.PendingApiKeyTag = encPickup.TagBase64;
        machine.ApprovalStatus = "Approved";
        machine.IsActive = true;
        await db.SaveChangesAsync(ct);

        string actor = LogSanitizer.NormalizeUsername(approvedByAdmin);
        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "MachineAutoEnrollApproved", "Approved",
            machine.Domain, actor, machine.MachineName, "CONSOLE", LogonScenario.Unknown, null,
            $"Admin '{actor}' approved auto-enrolled workstation '{machine.Domain}\\{machine.MachineName}' (prefix={prefix})."), ct);
        return true;
    }

    public async Task<bool> RejectPendingMachineAsync(Guid machineId, string rejectedByAdmin, DomainGateDbContext db, CancellationToken ct = default)
    {
        var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == machineId, ct);
        if (machine is null || machine.ApprovalStatus != "Pending")
            return false;

        machine.ApprovalStatus = "Rejected";
        machine.IsActive = false;
        machine.EnrollmentPickupTokenHash = null;
        machine.EnrollmentPickupExpiresAtUtc = null;
        machine.PendingApiKeyCiphertext = null;
        machine.PendingApiKeyNonce = null;
        machine.PendingApiKeyTag = null;
        await db.SaveChangesAsync(ct);

        string actor = LogSanitizer.NormalizeUsername(rejectedByAdmin);
        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "MachineAutoEnrollRejected", "Rejected",
            machine.Domain, actor, machine.MachineName, "CONSOLE", LogonScenario.Unknown, null,
            $"Admin '{actor}' rejected auto-enrolled workstation '{machine.Domain}\\{machine.MachineName}'."), ct);
        return true;
    }

    public async Task<AutoEnrollPickupResult?> PickupAutoEnrollmentAsync(Guid machineId, string pickupSecret, string clientIp, DomainGateDbContext db, CancellationToken ct = default)
    {
        var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == machineId, ct);
        if (machine is null || string.IsNullOrWhiteSpace(machine.EnrollmentPickupTokenHash))
            return null;

        if (machine.EnrollmentPickupExpiresAtUtc is null || machine.EnrollmentPickupExpiresAtUtc <= DateTimeOffset.UtcNow)
            return new AutoEnrollPickupResult("Expired", Message: "Auto-enrollment request expired.");

        if (!_tokenHasher.Verify(pickupSecret, machine.EnrollmentPickupTokenHash))
            return null;

        if (machine.ApprovalStatus == "Pending")
            return new AutoEnrollPickupResult("Pending", Message: "Awaiting administrator approval.");

        if (machine.ApprovalStatus != "Approved" || string.IsNullOrWhiteSpace(machine.PendingApiKeyCiphertext))
            return new AutoEnrollPickupResult(machine.ApprovalStatus, Message: "Credentials already picked up or request rejected.");

        byte[] plainBytes = _protector.Decrypt(new EncryptedPayload(
            machine.PendingApiKeyCiphertext, machine.PendingApiKeyNonce!, machine.PendingApiKeyTag!));
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(plainBytes);
            string apiKey = doc.RootElement.GetProperty("apiKeyPlaintext").GetString()!;
            string hmacKey = doc.RootElement.GetProperty("hmacSecretBase64").GetString()!;

            // Single-use pickup: wipe encrypted bundle & pickup token immediately
            machine.EnrollmentPickupTokenHash = null;
            machine.EnrollmentPickupExpiresAtUtc = null;
            machine.PendingApiKeyCiphertext = null;
            machine.PendingApiKeyNonce = null;
            machine.PendingApiKeyTag = null;
            machine.LastSeenAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);

            await _audit.WriteAsync(new AuditEventEntry(
                Guid.NewGuid().ToString("N")[..12], "MachineAutoEnrollPickedUp", "Succeeded",
                machine.Domain, "SYSTEM", machine.MachineName, LogSanitizer.Sanitize(clientIp, 64), LogonScenario.Unknown, null,
                $"Workstation '{machine.Domain}\\{machine.MachineName}' completed one-time credential pickup."), ct);

            return new AutoEnrollPickupResult("Approved", apiKey, hmacKey, "Credentials delivered.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }
}
