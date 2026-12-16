using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;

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
    private readonly IAuditLogger _audit;
    private readonly IDomainCanonicalizer _domainCanonicalizer;

    public EnrollmentService(
        IUserRepository users,
        ITotpAlgorithm totp,
        ISecretProtector protector,
        IPasswordHasher hasher,
        IAuditLogger audit,
        IDomainCanonicalizer? domainCanonicalizer = null)
    {
        _users = users;
        _totp = totp;
        _protector = protector;
        _hasher = hasher;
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

    public async Task<TotpEnrollmentProvisionResult> BeginTotpEnrollmentAsync(Guid userId, string label, string issuer = "DomainGate", bool autoConfirm = false, CancellationToken ct = default)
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

            await _audit.WriteAsync(new AuditEventEntry(
                Guid.NewGuid().ToString("N")[..12], "TotpEnroll", autoConfirm ? "Confirmed" : "Pending",
                user.Domain, user.SamAccountName, "SERVER", "local", LogonScenario.Unknown, "Totp",
                $"Created TOTP enrollment {enrollment.Id:N}."), ct);

            return new TotpEnrollmentProvisionResult(enrollment.Id, base32, uri);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawSecret);
        }
    }

    public async Task<bool> ConfirmTotpEnrollmentAsync(Guid userId, Guid enrollmentId, string verificationCode, CancellationToken ct = default)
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

            await _audit.WriteAsync(new AuditEventEntry(
                Guid.NewGuid().ToString("N")[..12], "TotpConfirm", "Succeeded",
                user.Domain, user.SamAccountName, "SERVER", "local", LogonScenario.Unknown, "Totp",
                $"Confirmed TOTP enrollment {enrollment.Id:N}."), ct);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>
    /// Initiates a first-time TOTP enrollment directly from the Windows/RDP login screen.
    /// Strictly refuses if the user is disabled or already has ANY confirmed/active MFA factor.
    /// </summary>
    public async Task<TotpEnrollmentProvisionResult> BeginLoginScreenTotpEnrollmentAsync(
        string domain,
        string samAccountName,
        string? displayName,
        string? userPrincipalName,
        string machineName,
        string clientIp,
        LogonScenario scenario,
        string correlationId,
        CancellationToken ct = default)
    {
        var user = await EnsureUserAsync(domain, samAccountName, displayName, isBreakGlass: false, ct, userPrincipalName);

        if (user.IsDisabled ||
            user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) ||
            user.PushDevices.Any(d => d.IsActive) ||
            user.RecoveryCodes.Any(r => !r.IsUsed))
        {
            throw new InvalidOperationException("User already has active MFA factors or is disabled.");
        }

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
                $"Issued first-login TOTP QR enrollment {enrollment.Id:N}."), ct);

            return new TotpEnrollmentProvisionResult(enrollment.Id, base32, uri);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawSecret);
        }
    }

    /// <summary>
    /// Confirms a pending first-time login-screen TOTP enrollment with a live 6-digit code.
    /// Strictly refuses if the user already has confirmed factors or the enrollment is inactive.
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
        if (user is null || user.IsDisabled)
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
            if (!_totp.TryVerify(secret, verificationCode, DateTimeOffset.UtcNow, enrollment.LastUsedTimeStep, out long step, enrollment.Digits, enrollment.PeriodSeconds, 1, enrollment.HashAlgorithm))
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
            user.LastAuthenticatedAtUtc = DateTimeOffset.UtcNow;
            await _users.SaveChangesAsync(ct);

            await _audit.WriteAsync(new AuditEventEntry(
                correlationId, "LoginScreenTotpEnrollConfirm", "Succeeded",
                user.Domain, user.SamAccountName, LogSanitizer.Sanitize(machineName, 128),
                LogSanitizer.Sanitize(clientIp, 64), scenario, "Totp",
                $"Confirmed first-login TOTP enrollment {enrollment.Id:N}."), ct);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public async Task<IReadOnlyList<string>> GenerateRecoveryCodesAsync(Guid userId, int count = 10, CancellationToken ct = default)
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

        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "RecoveryCodesGenerated", "Succeeded",
            user.Domain, user.SamAccountName, "SERVER", "local", LogonScenario.Unknown, "RecoveryCode",
            $"Generated {count} single-use Argon2id-hashed recovery codes."), ct);

        return plaintextCodes;
    }

    public async Task<(PushDevice Device, string DeviceBearerToken)> RegisterPushDeviceAsync(
        Guid userId,
        string deviceName,
        string publicKeySpkiPem,
        CancellationToken ct = default)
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
        var device = new PushDevice
        {
            UserId = user.Id,
            DeviceName = LogSanitizer.Sanitize(string.IsNullOrWhiteSpace(deviceName) ? "Companion Device" : deviceName, 128),
            PublicKeySpkiPem = publicKeySpkiPem.Trim(),
            DeviceTokenHash = _hasher.Hash(bearer),
            IsActive = true
        };

        user.PushDevices.Add(device);
        await _users.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            Guid.NewGuid().ToString("N")[..12], "PushDeviceEnroll", "Succeeded",
            user.Domain, user.SamAccountName, "SERVER", "local", LogonScenario.Unknown, "Push",
            $"Enrolled push device '{device.DeviceName}' ({device.Id:N})."), ct);

        return (device, bearer);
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
    private readonly IMachineRepository _machines;
    private readonly IPasswordHasher _hasher;
    private readonly ISecretProtector _protector;
    private readonly IAuditLogger _audit;
    private readonly IDomainCanonicalizer _domainCanonicalizer;

    public MachineRegistrationService(
        IMachineRepository machines,
        IPasswordHasher hasher,
        ISecretProtector protector,
        IAuditLogger audit,
        IDomainCanonicalizer? domainCanonicalizer = null)
    {
        _machines = machines;
        _hasher = hasher;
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
                ApiKeyHash = _hasher.Hash(apiKeyPlaintext),
                EncryptedHmacKeyBase64 = encHmac.CiphertextBase64,
                HmacNonceBase64 = encHmac.NonceBase64,
                HmacTagBase64 = encHmac.TagBase64,
                IsActive = true
            };
            await _machines.AddAsync(existing, ct);
        }
        else
        {
            existing.ClientCertThumbprint = normThumb ?? existing.ClientCertThumbprint;
            existing.ApiKeyPrefix = prefix;
            existing.ApiKeyHash = _hasher.Hash(apiKeyPlaintext);
            existing.EncryptedHmacKeyBase64 = encHmac.CiphertextBase64;
            existing.HmacNonceBase64 = encHmac.NonceBase64;
            existing.HmacTagBase64 = encHmac.TagBase64;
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
        CancellationToken ct = default)
    {
        // Path 1: mTLS AD CS Client Certificate
        if (!string.IsNullOrWhiteSpace(clientCertThumbprint))
        {
            var thumb = clientCertThumbprint.Trim().Replace(" ", "").ToUpperInvariant();
            var certMachine = await _machines.FindByCertThumbprintAsync(thumb, ct);
            if (certMachine is not null)
            {
                certMachine.LastSeenAtUtc = DateTimeOffset.UtcNow;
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

        if (!_hasher.Verify(apiKeyHeader, machine.ApiKeyHash))
            return null;

        byte[] hmacKey = _protector.Decrypt(new EncryptedPayload(
            machine.EncryptedHmacKeyBase64, machine.HmacNonceBase64, machine.HmacTagBase64));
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

        machine.LastSeenAtUtc = DateTimeOffset.UtcNow;
        await _machines.SaveChangesAsync(ct);
        return machine;
    }
}
