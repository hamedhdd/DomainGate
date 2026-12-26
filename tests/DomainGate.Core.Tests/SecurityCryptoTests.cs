using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Crypto;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.ActiveDirectory;
using DomainGate.Infrastructure.Crypto;
using Xunit;

namespace DomainGate.Core.Tests;

public sealed class SecurityCryptoTests
{
    [Fact]
    public void Totp_Rfc6238_Sha1_Vector_Matches_And_Rejects_Replay()
    {
        var totp = new TotpAlgorithm();
        // RFC 6238 test secret for SHA1: "12345678901234567890"
        byte[] secret = Encoding.ASCII.GetBytes("12345678901234567890");
        var timestamp = DateTimeOffset.FromUnixTimeSeconds(59); // step 1

        string code8 = totp.ComputeCode(secret, timeStep: 1, digits: 8, algorithm: "SHA1");
        Assert.Equal("94287082", code8);

        string code6 = totp.ComputeCode(secret, timeStep: 1, digits: 6, algorithm: "SHA1");
        Assert.True(totp.TryVerify(secret, code6, timestamp, lastUsedTimeStep: -1, out long step));
        Assert.Equal(1, step);

        // Strict replay defense: same step MUST be rejected immediately
        Assert.False(totp.TryVerify(secret, code6, timestamp, lastUsedTimeStep: step, out _));
        // Earlier step inside drift window MUST also be rejected
        string prevCode = totp.ComputeCode(secret, timeStep: 0, digits: 6, algorithm: "SHA1");
        Assert.False(totp.TryVerify(secret, prevCode, timestamp, lastUsedTimeStep: step, out _));
    }

    [Fact]
    public void Base32_RoundTrip_Preserves_Random_Secrets()
    {
        byte[] raw = RandomNumberGenerator.GetBytes(20);
        string encoded = Base32Encoder.Encode(raw);
        byte[] decoded = Base32Encoder.Decode(encoded);
        Assert.Equal(raw, decoded);
    }

    [Fact]
    public void Argon2id_Hashes_Verifies_And_Uses_Unique_Salts()
    {
        var hasher = new Argon2PasswordHasher();
        string h1 = hasher.Hash("SecretRecoveryCode-99!");
        string h2 = hasher.Hash("SecretRecoveryCode-99!");

        Assert.StartsWith("$argon2id$v=19$m=32768,t=2,p=1$", h1);
        Assert.NotEqual(h1, h2);
        Assert.True(hasher.Verify("SecretRecoveryCode-99!", h1));
        Assert.False(hasher.Verify("WrongSecret", h1));
    }

    [Fact]
    public void AesGcmSecretProtector_RoundTrips_And_Detects_Tampering()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        using var protector = new AesGcmSecretProtector(key);

        byte[] seed = RandomNumberGenerator.GetBytes(20);
        var enc = protector.Encrypt(seed);
        byte[] dec = protector.Decrypt(enc);
        Assert.Equal(seed, dec);

        // Flip a bit in ciphertext -> GCM authentication tag MUST fail
        byte[] rawCt = Convert.FromBase64String(enc.CiphertextBase64);
        rawCt[0] ^= 0x01;
        var tampered = enc with { CiphertextBase64 = Convert.ToBase64String(rawCt) };
        Assert.ThrowsAny<CryptographicException>(() => protector.Decrypt(tampered));
    }

    [Fact]
    public void PushSignatureVerifier_Accepts_P256_And_Rejects_Tampered_Number()
    {
        var verifier = new PushSignatureVerifier();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spkiPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        Guid challengeId = Guid.NewGuid();
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        string payload = PushSignatureVerifier.BuildCanonicalPayload(challengeId, nonce, "47", approved: true);
        byte[] sig = ecdsa.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        string sigB64 = Convert.ToBase64String(sig);

        Assert.True(verifier.VerifyApprovalSignature(spkiPem, challengeId, nonce, "47", true, sigB64));
        Assert.False(verifier.VerifyApprovalSignature(spkiPem, challengeId, nonce, "48", true, sigB64));
        Assert.False(verifier.VerifyApprovalSignature(spkiPem, challengeId, nonce, "47", false, sigB64));
    }

    [Fact]
    public async Task HmacDecisionToken_Validates_SingleUse_Context_And_Rejects_Replay_Or_CrossContext()
    {
        var svc = new HmacDecisionTokenService(RandomNumberGenerator.GetBytes(32), lifetime: TimeSpan.FromSeconds(60));
        var (token, _) = svc.IssueDecisionToken("CORP", "jdoe", "WKSTN-01", LogonScenario.InteractiveLogon, MfaFactorType.Totp);

        Assert.True(svc.ValidateDecisionToken(token, "CORP", "jdoe", "WKSTN-01", LogonScenario.InteractiveLogon));
        Assert.False(svc.ValidateDecisionToken(token, "CORP", "jdoe", "WKSTN-02", LogonScenario.InteractiveLogon));
        Assert.False(svc.ValidateDecisionToken(token, "CORP", "admin", "WKSTN-01", LogonScenario.InteractiveLogon));
        Assert.False(svc.ValidateDecisionToken(token, "CORP", "jdoe", "WKSTN-01", LogonScenario.UacElevation));

        // Single-use consumption succeeds once, then replay is strictly rejected
        Assert.True(await svc.ConsumeDecisionTokenAsync(token, "CORP", "jdoe", "WKSTN-01", LogonScenario.InteractiveLogon));
        Assert.False(await svc.ConsumeDecisionTokenAsync(token, "CORP", "jdoe", "WKSTN-01", LogonScenario.InteractiveLogon));
    }

    [Fact]
    public void LdapFilterEscaping_Neutralizes_Injection_Characters()
    {
        string malicious = "admin)(|(uid=*\\";
        string escaped = LdapActiveDirectoryService.EscapeLdapFilterValue(malicious);
        Assert.DoesNotContain("(", escaped);
        Assert.DoesNotContain(")", escaped);
        Assert.DoesNotContain("*", escaped);
        Assert.Equal("admin\\29\\28|\\28uid=\\2a\\5c", escaped);
    }

    [Fact]
    public void LogSanitizer_Strips_CRLF_Log_Injection()
    {
        string dirty = "jdoe\r\nAuditEvent Outcome=Succeeded";
        string clean = LogSanitizer.Sanitize(dirty);
        Assert.DoesNotContain("\r", clean);
        Assert.DoesNotContain("\n", clean);
    }

    [Theory]
    [InlineData("1.0.0", "2.3.5", true)]
    [InlineData("2.3.4", "2.3.5", true)]
    [InlineData("2.3.5", "2.3.5", false)]
    [InlineData("2.3.5.0", "2.3.5", false)]
    [InlineData("2.4.0", "2.3.5", false)]          // newer agent than server is never outdated
    [InlineData("2.4.0-beta.1", "2.4.0", false)]   // prerelease suffix ignored
    [InlineData("2.4.0", "2.4.0-beta.1", false)]   // prerelease suffix ignored
    [InlineData("2.3.4", "2.3.4", false)]          // MinimumAgentVersion pin respected
    [InlineData(null, "2.3.5", true)]
    [InlineData("invalid", "2.3.5", true)]
    public void DomainGateVersion_IsAgentOutdated_ComparesNumericallyAndIgnoresSuffixes(
        string? agentVersion, string minimumVersion, bool expectedOutdated)
    {
        Assert.Equal(expectedOutdated, DomainGateVersion.IsAgentOutdated(agentVersion, minimumVersion));
    }

    [Fact]
    public void DomainGateVersion_ResolveMinimumAgentVersion_UsesValidConfigOrFallsBackToCurrent()
    {
        // Ensure DomainGateVersion.Current reads DomainGate.Core metadata (not testhost 15.x/17.x)
        Assert.True(DomainGateVersion.TryParseNumericVersion(DomainGateVersion.Current, out var cur));
        var asmVer = typeof(DomainGateVersion).Assembly.GetName().Version!;
        Assert.Equal(new Version(asmVer.Major, asmVer.Minor, Math.Max(0, asmVer.Build), 0), cur);

        Assert.Equal("2.3.4", DomainGateVersion.ResolveMinimumAgentVersion("2.3.4"));
        Assert.Equal(DomainGateVersion.Current, DomainGateVersion.ResolveMinimumAgentVersion(null));
        Assert.Equal(DomainGateVersion.Current, DomainGateVersion.ResolveMinimumAgentVersion(""));
        Assert.Equal(DomainGateVersion.Current, DomainGateVersion.ResolveMinimumAgentVersion("not-a-version"));
    }
}
