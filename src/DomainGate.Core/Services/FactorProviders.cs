using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Services;

public sealed class TotpFactorProvider : IMfaFactorProvider
{
    private readonly ITotpAlgorithm _totp;
    private readonly ISecretProtector _protector;
    private readonly TimeProvider _timeProvider;

    public TotpFactorProvider(ITotpAlgorithm totp, ISecretProtector protector, TimeProvider? timeProvider = null)
    {
        _totp = totp;
        _protector = protector;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public MfaFactorType FactorType => MfaFactorType.Totp;

    public Task<MfaVerificationResult> VerifyAsync(UserAccount user, MfaVerificationRequest request, CancellationToken ct = default)
    {
        var activeEnrollments = user.TotpEnrollments.Where(t => t.IsActive && t.IsConfirmed).ToList();
        if (activeEnrollments.Count == 0)
        {
            return Task.FromResult(new MfaVerificationResult(
                false, FactorType, user.PreferredCompletionMode, "Verification failed."));
        }

        var now = _timeProvider.GetUtcNow();
        foreach (var enrollment in activeEnrollments)
        {
            byte[]? secret = null;
            try
            {
                secret = _protector.Decrypt(new EncryptedPayload(
                    enrollment.EncryptedSecretBase64,
                    enrollment.NonceBase64,
                    enrollment.TagBase64,
                    enrollment.KeyVersion));

                if (_totp.TryVerify(
                    secret,
                    request.CredentialInput,
                    now,
                    enrollment.LastUsedTimeStep,
                    out long matchedStep,
                    enrollment.Digits,
                    enrollment.PeriodSeconds,
                    allowedDriftSteps: 1,
                    enrollment.HashAlgorithm))
                {
                    enrollment.LastUsedTimeStep = matchedStep;
                    return Task.FromResult(new MfaVerificationResult(
                        true, FactorType, user.PreferredCompletionMode, "TOTP verified."));
                }
            }
            catch (CryptographicException)
            {
                // Do not leak decryption internals to caller
            }
            finally
            {
                if (secret is not null)
                    CryptographicOperations.ZeroMemory(secret);
            }
        }

        return Task.FromResult(new MfaVerificationResult(
            false, FactorType, user.PreferredCompletionMode, "Verification failed."));
    }
}

public sealed class RecoveryCodeFactorProvider : IMfaFactorProvider
{
    private readonly IPasswordHasher _hasher;
    private readonly TimeProvider _timeProvider;

    public RecoveryCodeFactorProvider(IPasswordHasher hasher, TimeProvider? timeProvider = null)
    {
        _hasher = hasher;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public MfaFactorType FactorType => MfaFactorType.RecoveryCode;

    public Task<MfaVerificationResult> VerifyAsync(UserAccount user, MfaVerificationRequest request, CancellationToken ct = default)
    {
        var normalized = (request.CredentialInput ?? string.Empty).Trim().Replace("-", "").Replace(" ", "").ToUpperInvariant();
        if (normalized.Length is < 8 or > 32)
        {
            return Task.FromResult(new MfaVerificationResult(
                false, FactorType, user.PreferredCompletionMode, "Verification failed."));
        }

        var unused = user.RecoveryCodes.Where(r => !r.IsUsed).ToList();
        foreach (var code in unused)
        {
            if (_hasher.Verify(normalized, code.CodeHash))
            {
                code.IsUsed = true;
                code.UsedAtUtc = _timeProvider.GetUtcNow();
                return Task.FromResult(new MfaVerificationResult(
                    true, FactorType, user.PreferredCompletionMode, "Recovery code accepted and consumed."));
            }
        }

        return Task.FromResult(new MfaVerificationResult(
            false, FactorType, user.PreferredCompletionMode, "Verification failed."));
    }
}

/// <summary>
/// Default Phase 1 placeholder for the Phase 2 PKINIT AD CS certificate issuer seam.
/// </summary>
public sealed class UnconfiguredPkinitCertificateIssuer : IPkinitCertificateIssuer
{
    public bool IsConfigured => false;

    public Task<PkinitIssuanceResult> IssueShortLivedLogonCertAsync(PkinitIssuanceRequest request, CancellationToken ct = default)
    {
        return Task.FromResult(new PkinitIssuanceResult(
            false,
            null,
            null,
            "Phase 2 PKINIT certificate issuer is not configured. Configure AD CS Enrollment Agent to enable passwordless PKINIT."));
    }
}
