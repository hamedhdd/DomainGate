using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Crypto;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Security;
using DomainGate.Infrastructure.Services;
using DomainGate.Relay.Protocol;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Relay;

/// <summary>
/// Executes mobile RPC actions ("pair", "pending", "respond") arriving through the outbound Relay
/// directly against in-process DomainGate C# services — never via loopback HTTP.
/// Strictly requires ECIES P-256 encryption on every challenge (never emits plaintext over the Relay)
/// and signs every response over the phone's fresh clientNonce + action + deviceId so a compromised
/// Relay cannot read, forge, or replay replies.
/// </summary>
public sealed class RelayRpcDispatcher(
    IServiceScopeFactory scopeFactory,
    RelayKeyStore relayKeys,
    RelayClientOptions relayOptions,
    ILogger<RelayRpcDispatcher> logger)
{
    public RelayRpcResponse CreateSignedOverloadResponse(string requestId, RelayRpcRequest? req)
    {
        string tenantId = GetTenantId();
        string clientNonce = RelayCrypto.IsValidClientNonce(req?.ClientNonce) ? req!.ClientNonce.Trim() : requestId;
        string action = string.IsNullOrWhiteSpace(req?.Action) ? "rpc" : req!.Action.Trim().ToLowerInvariant();
        string deviceId = req?.DeviceId?.Trim() ?? string.Empty;
        string bodyJson = JsonSerializer.Serialize(new { message = "Authentication server is busy. Please retry shortly." }, RelayJson.Options);
        string sig = relayKeys.SignServerResponse(tenantId, clientNonce, action, deviceId, StatusCodes.Status429TooManyRequests, bodyJson);
        return new RelayRpcResponse(StatusCodes.Status429TooManyRequests, bodyJson, sig, clientNonce, requestId);
    }

    public async Task<RelayRpcResponse> DispatchAsync(string requestId, RelayRpcRequest req, CancellationToken ct)
    {
        string tenantId = GetTenantId();
        string clientIp = LogSanitizer.Sanitize(string.IsNullOrWhiteSpace(req.ClientIp) ? "relay" : req.ClientIp, 64);
        string correlationId = Guid.NewGuid().ToString("N")[..12];
        string action = (req.Action ?? string.Empty).Trim().ToLowerInvariant();
        string deviceId = (req.DeviceId ?? string.Empty).Trim();

        if (!RelayCrypto.IsValidClientNonce(req.ClientNonce))
        {
            string badJson = JsonSerializer.Serialize(
                new { message = "A fresh random clientNonce (16-128 hex/alphanumeric characters) is required.", correlationId },
                RelayJson.Options);
            string badSig = relayKeys.SignServerResponse(tenantId, requestId, action, deviceId, StatusCodes.Status400BadRequest, badJson);
            return new RelayRpcResponse(StatusCodes.Status400BadRequest, badJson, badSig, requestId, requestId);
        }

        string clientNonce = req.ClientNonce.Trim();

        try
        {
            var (status, bodyObj) = action switch
            {
                "pair" => await HandlePairAsync(req, tenantId, clientNonce, clientIp, correlationId, ct),
                "pending" => await HandlePendingAsync(req, tenantId, clientIp, ct),
                "respond" => await HandleRespondAsync(req, tenantId, clientIp, correlationId, ct),
                _ => (StatusCodes.Status400BadRequest, (object)new { message = "Unsupported RPC action.", correlationId })
            };

            string bodyJson = JsonSerializer.Serialize(bodyObj, RelayJson.Options);
            string sig = relayKeys.SignServerResponse(tenantId, clientNonce, action, deviceId, status, bodyJson);
            return new RelayRpcResponse(status, bodyJson, sig, clientNonce, requestId);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Relay RPC action '{Action}' failed (correlationId={CorrelationId}).", action, correlationId);
            string errJson = JsonSerializer.Serialize(new { message = "Internal authentication server error.", correlationId }, RelayJson.Options);
            string sig = relayKeys.SignServerResponse(tenantId, clientNonce, action, deviceId, StatusCodes.Status500InternalServerError, errJson);
            return new RelayRpcResponse(StatusCodes.Status500InternalServerError, errJson, sig, clientNonce, requestId);
        }
    }

    private string GetTenantId() =>
        string.IsNullOrWhiteSpace(relayOptions.TenantId) ? "default" : relayOptions.TenantId.Trim();

    private async Task<(int Status, object Body)> HandlePairAsync(
        RelayRpcRequest req, string tenantId, string clientNonce, string clientIp, string correlationId, CancellationToken ct)
    {
        using var scope = scopeFactory.CreateScope();
        var enrollment = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
        var canonicalizer = scope.ServiceProvider.GetRequiredService<IDomainCanonicalizer>();
        var rateLimiter = scope.ServiceProvider.GetRequiredService<IRateLimiter>();
        var policyEngine = scope.ServiceProvider.GetRequiredService<IPolicyEngine>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditLogger>();

        var ipRl = rateLimiter.CheckAndConsume($"mobile-pair-ip:{clientIp}", 10, TimeSpan.FromMinutes(15));
        if (!ipRl.Allowed)
            return (StatusCodes.Status429TooManyRequests, new { message = "Too many pairing attempts. Try again later.", correlationId });

        bool pairingWasEncrypted = false;
        RelayPairRequest? body;
        try
        {
            using var outerDoc = JsonDocument.Parse(req.BodyJson);
            if (outerDoc.RootElement.ValueKind == JsonValueKind.Object &&
                outerDoc.RootElement.TryGetProperty("encryptedPairEnvelope", out var envEl) &&
                envEl.ValueKind == JsonValueKind.Object)
            {
                var wrapper = JsonSerializer.Deserialize<RelayEncryptedPairRequest>(req.BodyJson, RelayJson.Options);
                if (wrapper?.EncryptedPairEnvelope is null)
                    return (StatusCodes.Status400BadRequest, new { message = "Invalid encryptedPairEnvelope.", correlationId });

                byte[] aad = RelayCrypto.BuildPairingRequestAad(tenantId, clientNonce);
                byte[] plainBytes;
                try
                {
                    plainBytes = relayKeys.DecryptPairingEnvelope(wrapper.EncryptedPairEnvelope, aad);
                }
                catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
                {
                    await audit.WriteAsync(new AuditEventEntry(
                        correlationId, "SecurityAlert_TamperedPairingRequest", "Rejected",
                        "RELAY", "unknown", "MOBILE", clientIp, LogonScenario.Unknown, "Push",
                        $"SECURITY ALERT: Rejected encrypted pairing request from {clientIp} — ECIES decryption/AAD verification failed (possible Relay tampering or key swap)."), ct);
                    return (StatusCodes.Status400BadRequest,
                        new { message = "Encrypted pairing request failed cryptographic verification.", correlationId });
                }

                body = JsonSerializer.Deserialize<RelayPairRequest>(plainBytes, RelayJson.Options);
                pairingWasEncrypted = true;
            }
            else
            {
                body = JsonSerializer.Deserialize<RelayPairRequest>(req.BodyJson, RelayJson.Options);
            }
        }
        catch
        {
            return (StatusCodes.Status400BadRequest, new { message = "Invalid pairing JSON.", correlationId });
        }

        if (body is null ||
            string.IsNullOrWhiteSpace(body.Username) ||
            string.IsNullOrWhiteSpace(body.PairingCode) ||
            string.IsNullOrWhiteSpace(body.EncryptionPublicKeySpkiB64))
        {
            return (StatusCodes.Status400BadRequest,
                new { message = "Username, pairingCode, and encryptionPublicKeySpkiB64 are strictly required in Relay mode.", correlationId });
        }

        string platform = string.IsNullOrWhiteSpace(body.DevicePlatform)
            ? "android-native"
            : body.DevicePlatform.Trim().ToLowerInvariant();
        if (platform is not ("android-native" or "pwa"))
        {
            return (StatusCodes.Status400BadRequest,
                new { message = "Unsupported devicePlatform. Expected 'android-native' or 'pwa'.", correlationId });
        }

        if (platform == "android-native" && string.IsNullOrWhiteSpace(body.SigningPublicKeySpkiPem))
        {
            return (StatusCodes.Status400BadRequest,
                new { message = "signingPublicKeySpkiPem is required for native device pairing.", correlationId });
        }

        var normDomain = canonicalizer.Canonicalize(body.Domain);
        var normUser = LogSanitizer.NormalizeUsername(body.Username);
        var userRl = await rateLimiter.CheckAndConsumeAsync($"mobile-pair-user:{normDomain}:{normUser}", 5, TimeSpan.FromMinutes(15), ct);
        if (!userRl.Allowed)
            return (StatusCodes.Status429TooManyRequests, new { message = "Too many pairing attempts for this account.", correlationId });

        string effectiveSigningKeyPem = body.SigningPublicKeySpkiPem;
        string? effectiveCredId = body.WebAuthnCredentialId;
        string? expectedRpId = null;
        string? expectedOrigin = null;
        long initialSignCount = 0;
        bool isPrivilegedPwa = false;
        if (platform == "pwa")
        {
            var webAppEval = await policyEngine.EvaluateWebAppAuthenticatorAsync(normDomain, normUser, ct);
            if (webAppEval.IsPrivilegeUnknown)
            {
                return (StatusCodes.Status503ServiceUnavailable,
                    new { message = "Directory unavailable, try again.", correlationId });
            }

            if (!webAppEval.Allowed)
            {
                return (StatusCodes.Status403Forbidden,
                    new { message = "Web-app authenticators are not permitted for this account by policy. Use the native mobile app or TOTP.", correlationId });
            }

            isPrivilegedPwa = webAppEval.IsDefinitelyPrivileged;

            expectedOrigin = relayOptions.GetExpectedPwaOrigin();
            expectedRpId = relayOptions.GetExpectedPwaRpId();
            if (string.IsNullOrEmpty(expectedOrigin) || string.IsNullOrEmpty(expectedRpId))
            {
                return (StatusCodes.Status400BadRequest,
                    new { message = "Server Relay/PWA origin is not configured for WebAuthn verification.", correlationId });
            }

            if (!string.IsNullOrWhiteSpace(body.WebAuthnOrigin))
            {
                string reportedOrigin = WebAuthnAssertionVerifier.NormalizeOrigin(body.WebAuthnOrigin);
                if (!string.Equals(reportedOrigin, expectedOrigin, StringComparison.OrdinalIgnoreCase))
                {
                    return (StatusCodes.Status400BadRequest,
                        new { message = $"PWA pairing requires a valid hardware WebAuthn credential bound to '{expectedOrigin}'.", correlationId });
                }
            }

            // Hardening: Verify WebAuthn create() attestationObject + clientDataJSON on the DC,
            // checking type=="webauthn.create", origin, rpIdHash, UP+UV+AT flags, pairing-code challenge,
            // and extracting the authoritative COSE public key directly from authData.
            string normPairCode = RelayCrypto.NormalizePairingCodeAscii(body.PairingCode);
            string expectedChallengePayload = $"DGv2|PAIR|{tenantId}|{normPairCode}";
            var regVerifier = scope.ServiceProvider.GetService<IWebAuthnRegistrationVerifier>()
                ?? new WebAuthnRegistrationVerifier();
            var regRes = regVerifier.VerifyRegistration(
                expectedRpId,
                expectedOrigin,
                expectedChallengePayload,
                body.WebAuthnAttestationObjectBase64,
                body.WebAuthnClientDataJsonBase64,
                body.WebAuthnCredentialId,
                body.SigningPublicKeySpkiPem);

            if (!regRes.Valid)
            {
                return (StatusCodes.Status400BadRequest,
                    new { message = $"WebAuthn registration verification failed: {regRes.FailureReason}", correlationId });
            }

            effectiveSigningKeyPem = regRes.PublicKeySpkiPem;
            effectiveCredId = regRes.CredentialIdBase64Url;
            initialSignCount = regRes.InitialSignCount;
        }

        try
        {
            var (device, bearer) = await enrollment.RedeemPushPairingCodeAsync(
                normDomain,
                normUser,
                body.PairingCode,
                body.DeviceName ?? "DomainGate Authenticator",
                effectiveSigningKeyPem,
                clientIp,
                correlationId,
                ct,
                body.EncryptionPublicKeySpkiB64,
                platform,
                effectiveCredId,
                expectedRpId,
                expectedOrigin,
                initialSignCount,
                pairingRequestWasEncrypted: pairingWasEncrypted,
                enforceEncryptedRelayPairing: true,
                requireAdminApproval: isPrivilegedPwa);

            string routingSecret = relayKeys.SignPushTokenRegistrationProof(tenantId, device.RelayRoutingId);

            // Compute SHA-256 fingerprints of the exact signing & encryption keys stored on the DC
            // so the phone verifies its own keys were registered (blocks Relay key-swap MITM).
            byte[] storedSignSpkiDer = ExtractAnySigningSpkiDer(device.PublicKeySpkiPem);
            byte[] storedEncSpkiDer = TryExtractSpkiDer(device.EncryptionPublicKeySpkiPem)
                ?? throw new CryptographicException("Stored device encryption key could not be exported.");
            string registeredSignFp = RelayCrypto.ComputePublicKeyFingerprint(storedSignSpkiDer);
            string registeredEncFp = RelayCrypto.ComputePublicKeyFingerprint(storedEncSpkiDer);

            // When paired over E2EE envelope, also encrypt the device bearer token to the device's
            // ECDH key so the untrusted Relay never observes even the bearer token at pairing time.
            EncryptedChallengeEnvelope? encryptedBearer = null;
            string responseBearer = bearer;
            if (pairingWasEncrypted)
            {
                byte[] bearerAad = RelayCrypto.BuildPairingResponseBearerAad(tenantId, device.Id, clientNonce);
                encryptedBearer = RelayCrypto.EciesEncrypt(storedEncSpkiDer, Encoding.UTF8.GetBytes(bearer), bearerAad);
                responseBearer = string.Empty;
            }

            return (StatusCodes.Status200OK, new RelayPairResponse(
                device.Id,
                device.DeviceName,
                responseBearer,
                device.RelayRoutingId,
                routingSecret,
                $"{normDomain}\\{normUser}",
                tenantId,
                relayKeys.ServerSigningPublicKeyB64,
                relayKeys.ServerSigningKeyFingerprint,
                correlationId,
                registeredSignFp,
                registeredEncFp,
                encryptedBearer,
                device.ApprovalStatus));
        }
        catch (UnauthorizedAccessException ex)
        {
            return (StatusCodes.Status401Unauthorized, new { message = ex.Message, correlationId });
        }
        catch (InvalidOperationException ex)
        {
            return (StatusCodes.Status400BadRequest, new { message = ex.Message, correlationId });
        }
        catch (ArgumentException ex)
        {
            return (StatusCodes.Status400BadRequest, new { message = ex.Message, correlationId });
        }
        catch (CryptographicException)
        {
            return (StatusCodes.Status400BadRequest, new { message = "Invalid cryptographic public key format.", correlationId });
        }
        catch (FormatException)
        {
            return (StatusCodes.Status400BadRequest, new { message = "Invalid Base64 public key encoding.", correlationId });
        }
    }

    private async Task<(int Status, object Body)> HandlePendingAsync(
        RelayRpcRequest req, string tenantId, string clientIp, CancellationToken ct)
    {
        using var scope = scopeFactory.CreateScope();
        var (device, rateLimited) = await AuthenticateDeviceAsync(scope.ServiceProvider, req, clientIp, ct);
        if (rateLimited) return (StatusCodes.Status429TooManyRequests, new { message = "Rate limit exceeded." });
        if (device is null) return (StatusCodes.Status401Unauthorized, new { message = "Unauthorized device." });

        // SECURITY: Never transmit plaintext challenge details through the untrusted Relay.
        byte[]? recipientEncSpkiDer = TryExtractSpkiDer(device.EncryptionPublicKeySpkiPem);
        if (recipientEncSpkiDer is null)
        {
            logger.LogWarning("Refusing Relay pending challenge fetch for device {DeviceId} because no ECIES P-256 encryption key is registered; device must re-pair.", device.Id);
            return (StatusCodes.Status426UpgradeRequired, new { message = "Device encryption key is missing. Re-pair this device to enable end-to-end encrypted push approvals." });
        }

        if (device.IsWebAppAuthenticator && device.User is not null)
        {
            var policyEngine = scope.ServiceProvider.GetRequiredService<IPolicyEngine>();
            var gateError = await TryEnforceWebAppPolicyAndApprovalAsync(
                scope.ServiceProvider, device, policyEngine, clientIp, Guid.NewGuid().ToString("N")[..12], isRespondPath: false, ct);
            if (gateError is not null)
                return (gateError.Value.Status, new { message = gateError.Value.Message });
        }

        var challenges = scope.ServiceProvider.GetRequiredService<IPushChallengeRepository>();
        var pending = await challenges.ListPendingForUserAsync(device.UserId, DateTimeOffset.UtcNow, ct);
        var items = new List<RelayPendingChallengeItem>(pending.Count);

        foreach (var c in pending)
        {
            IReadOnlyList<string>? choices = null;
            if (c.RequireNumberMatch)
            {
                var storedChoices = RelayCrypto.ParseMatchNumberChoicesCsv(c.MatchNumberChoicesCsv);
                choices = storedChoices.Count >= 3
                    ? storedChoices
                    : relayKeys.DeriveFallbackMatchNumberChoices(c.Id, c.MatchNumber);
            }

            var details = new DecryptedChallengeDetails(
                c.Id,
                $"{device.User!.Domain}\\{device.User.SamAccountName}",
                c.MachineName,
                c.ClientIp,
                c.Scenario.ToString(),
                c.IsSelfService,
                c.RequireNumberMatch,
                c.ChallengeNonce,
                c.CreatedAtUtc,
                c.ExpiresAtUtc,
                choices);

            byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(details, RelayJson.Options));
            byte[] aad = Encoding.UTF8.GetBytes($"{tenantId}|{c.Id:N}");
            var encrypted = RelayCrypto.EciesEncrypt(recipientEncSpkiDer, plaintext, aad);
            items.Add(new RelayPendingChallengeItem(c.Id, c.ExpiresAtUtc, encrypted));
        }

        return (StatusCodes.Status200OK, new RelayPendingResponse(
            device.Id,
            device.DeviceName,
            $"{device.User!.Domain}\\{device.User.SamAccountName}",
            tenantId,
            items));
    }

    private async Task<(int Status, object Body)> HandleRespondAsync(
        RelayRpcRequest req, string tenantId, string clientIp, string correlationId, CancellationToken ct)
    {
        RelayRespondRequest? body;
        try { body = JsonSerializer.Deserialize<RelayRespondRequest>(req.BodyJson, RelayJson.Options); }
        catch { return (StatusCodes.Status400BadRequest, new { accepted = false, message = "Invalid response JSON.", correlationId }); }

        if (body is null || body.ChallengeId == Guid.Empty)
            return (StatusCodes.Status400BadRequest, new { accepted = false, message = "challengeId is required.", correlationId });

        using var scope = scopeFactory.CreateScope();
        var (device, rateLimited) = await AuthenticateDeviceAsync(scope.ServiceProvider, req, clientIp, ct);
        if (rateLimited) return (StatusCodes.Status429TooManyRequests, new { accepted = false, message = "Rate limit exceeded.", correlationId });
        if (device is null) return (StatusCodes.Status401Unauthorized, new { accepted = false, message = "Unauthorized device.", correlationId });

        // Single-lookup web-app policy & 3-state privilege enforcement:
        // - Unknown (AD outage/incomplete groups): 503 for this request only, NEVER demotes device.
        // - Disallowed by policy/config switch: 403 immediately.
        // - Definitely Privileged without second-admin approval: move to Pending + 403.
        if (device.IsWebAppAuthenticator && device.User is not null)
        {
            var policyEngine = scope.ServiceProvider.GetRequiredService<IPolicyEngine>();
            var gateError = await TryEnforceWebAppPolicyAndApprovalAsync(
                scope.ServiceProvider, device, policyEngine, clientIp, correlationId, isRespondPath: true, ct);
            if (gateError is not null)
            {
                return (gateError.Value.Status,
                    new RelayRespondResponse(false, gateError.Value.Message, correlationId));
            }
        }

        var orchestrator = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
        var (accepted, message) = await orchestrator.RespondToPushAsync(new PushResponseRequest(
            body.ChallengeId,
            device.Id,
            body.Approved,
            body.MatchNumber ?? string.Empty,
            body.SignatureBase64 ?? string.Empty,
            clientIp,
            correlationId,
            body.FraudReported,
            tenantId,
            body.WebAuthnAuthenticatorDataBase64,
            body.WebAuthnClientDataJsonBase64), ct);

        return (accepted ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest,
            new RelayRespondResponse(accepted, message, correlationId));
    }

    /// <summary>
    /// Evaluates web-app policy and 3-state privilege status with ONE single AD lookup:
    /// - PrivilegeStatus.Unknown (AD hiccup / unreadable tokenGroups): returns 503 ("Directory unavailable, try again.")
    ///   and leaves device state completely untouched so normal users are never wrongly demoted to Pending.
    /// - !Allowed: returns 403 immediately.
    /// - Definitely Privileged without second-admin approval: deactivates the device, moves it to Pending
    ///   with its signing-key fingerprint populated, writes SecurityAlert_PrivilegedWebAppRequiresApproval, and returns 403.
    /// </summary>
    private static async Task<(int Status, string Message)?> TryEnforceWebAppPolicyAndApprovalAsync(
        IServiceProvider sp,
        PushDevice device,
        IPolicyEngine policyEngine,
        string clientIp,
        string correlationId,
        bool isRespondPath,
        CancellationToken ct)
    {
        if (!device.IsWebAppAuthenticator || device.User is null)
            return null;

        var eval = await policyEngine.EvaluateWebAppAuthenticatorAsync(device.User.Domain, device.User.SamAccountName, ct);
        if (eval.IsPrivilegeUnknown)
        {
            if (isRespondPath)
            {
                var audit = sp.GetRequiredService<IAuditLogger>();
                await audit.WriteAsync(new AuditEventEntry(
                    correlationId, "PushRespond", "DirectoryUnavailable", device.User.Domain, device.User.SamAccountName,
                    "MOBILE", clientIp, LogonScenario.Unknown, nameof(MfaFactorType.Push),
                    $"Temporarily refused web-app authenticator decision from device {device.Id:N}: directory unavailable; device state preserved."), ct);
            }
            return (StatusCodes.Status503ServiceUnavailable, "Directory unavailable, try again.");
        }

        if (!eval.Allowed)
        {
            if (isRespondPath)
            {
                var audit = sp.GetRequiredService<IAuditLogger>();
                await audit.WriteAsync(new AuditEventEntry(
                    correlationId, "PushRespond", "WebAppAuthenticatorDisallowed", device.User.Domain, device.User.SamAccountName,
                    "MOBILE", clientIp, LogonScenario.Unknown, nameof(MfaFactorType.Push),
                    $"Refused web-app authenticator decision from device {device.Id:N}: policy or server config switch no longer permits web-app authenticators."), ct);
                return (StatusCodes.Status403Forbidden, "Web-app authenticators are not permitted for this account.");
            }
            return (StatusCodes.Status403Forbidden, "Web-app authenticators are not permitted for this account by policy.");
        }

        if (eval.IsDefinitelyPrivileged && !device.HasSecondAdminApproval)
        {
            var db = sp.GetRequiredService<DomainGateDbContext>();
            device.IsActive = false;
            device.ApprovalStatus = "Pending";
            if (string.IsNullOrWhiteSpace(device.SigningKeyFingerprint) && !string.IsNullOrWhiteSpace(device.PublicKeySpkiPem))
            {
                try { device.SigningKeyFingerprint = EnrollmentService.ComputeSigningKeyFingerprint(device.PublicKeySpkiPem); }
                catch { /* keep existing */ }
            }
            await db.SaveChangesAsync(ct);

            var audit = sp.GetRequiredService<IAuditLogger>();
            await audit.WriteAsync(new AuditEventEntry(
                correlationId, "SecurityAlert_PrivilegedWebAppRequiresApproval", "PendingApproval",
                device.User.Domain, device.User.SamAccountName,
                "MOBILE", clientIp, LogonScenario.Unknown, nameof(MfaFactorType.Push),
                $"Account became privileged; web-app device '{LogSanitizer.Sanitize(device.DeviceName, 64)}' ({device.Id:N}, key {device.SigningKeyFingerprint ?? "n/a"}) needs second-admin approval and has been set to Pending."), ct);

            return (StatusCodes.Status403Forbidden, "This device needs administrator approval.");
        }

        return null;
    }

    private static async Task<(PushDevice? Device, bool RateLimited)> AuthenticateDeviceAsync(
        IServiceProvider sp, RelayRpcRequest req, string clientIp, CancellationToken ct)
    {
        var rateLimiter = sp.GetRequiredService<IRateLimiter>();
        var ipRate = rateLimiter.CheckAndConsume($"mobile-auth-ip:{clientIp}", 120, TimeSpan.FromMinutes(1));
        if (!ipRate.Allowed)
            return (null, true);

        if (!Guid.TryParse(req.DeviceId, out Guid deviceId) || string.IsNullOrWhiteSpace(req.BearerToken))
            return (null, false);

        var db = sp.GetRequiredService<DomainGateDbContext>();
        var tokenHasher = sp.GetRequiredService<ITokenHasher>();
        var hasher = sp.GetRequiredService<IPasswordHasher>();

        var device = await db.PushDevices
            .Include(d => d.User)
            .FirstOrDefaultAsync(d => d.Id == deviceId && d.IsActive, ct);
        if (device is null)
            return (null, false);

        string token = req.BearerToken.Trim();
        if (tokenHasher.IsSupportedFormat(device.DeviceTokenHash))
        {
            if (!tokenHasher.Verify(token, device.DeviceTokenHash))
                return (null, false);
        }
        else
        {
            if (!hasher.Verify(token, device.DeviceTokenHash))
                return (null, false);
            device.DeviceTokenHash = tokenHasher.Hash(token);
            await db.SaveChangesAsync(ct);
        }

        return (device, false);
    }

    private static byte[] ExtractAnySigningSpkiDer(string pem)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(pem);
            return ecdsa.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException) { }

        using var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return rsa.ExportSubjectPublicKeyInfo();
    }

    private static byte[]? TryExtractSpkiDer(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem)) return null;
        try
        {
            using var ecdh = ECDiffieHellman.Create();
            ecdh.ImportFromPem(pem);
            return ecdh.ExportSubjectPublicKeyInfo();
        }
        catch
        {
            return null;
        }
    }
}
