using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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
/// Encrypts pending challenge details via ECIES to each device's hardware P-256 key and signs every
/// response with the server's P-256 ServerSigningKey so a compromised Relay cannot read or forge anything.
/// </summary>
public sealed class RelayRpcDispatcher(
    IServiceScopeFactory scopeFactory,
    RelayKeyStore relayKeys,
    RelayClientOptions relayOptions,
    ILogger<RelayRpcDispatcher> logger)
{
    public async Task<RelayRpcResponse> DispatchAsync(string requestId, RelayRpcRequest req, CancellationToken ct)
    {
        string tenantId = string.IsNullOrWhiteSpace(relayOptions.TenantId) ? "default" : relayOptions.TenantId.Trim();
        string clientIp = LogSanitizer.Sanitize(string.IsNullOrWhiteSpace(req.ClientIp) ? "relay" : req.ClientIp, 64);
        string correlationId = Guid.NewGuid().ToString("N")[..12];

        try
        {
            var (status, bodyObj) = req.Action switch
            {
                "pair" => await HandlePairAsync(req, tenantId, clientIp, correlationId, ct),
                "pending" => await HandlePendingAsync(req, tenantId, clientIp, ct),
                "respond" => await HandleRespondAsync(req, tenantId, clientIp, correlationId, ct),
                _ => (StatusCodes.Status400BadRequest, (object)new { message = "Unsupported RPC action.", correlationId })
            };

            string bodyJson = JsonSerializer.Serialize(bodyObj, RelayJson.Options);
            string sig = relayKeys.SignServerResponse(tenantId, requestId, status, bodyJson);
            return new RelayRpcResponse(status, bodyJson, sig, requestId);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Relay RPC action '{Action}' failed (correlationId={CorrelationId}).", req.Action, correlationId);
            string errJson = JsonSerializer.Serialize(new { message = "Internal authentication server error.", correlationId }, RelayJson.Options);
            string sig = relayKeys.SignServerResponse(tenantId, requestId, StatusCodes.Status500InternalServerError, errJson);
            return new RelayRpcResponse(StatusCodes.Status500InternalServerError, errJson, sig, requestId);
        }
    }

    private async Task<(int Status, object Body)> HandlePairAsync(
        RelayRpcRequest req, string tenantId, string clientIp, string correlationId, CancellationToken ct)
    {
        RelayPairRequest? body;
        try { body = JsonSerializer.Deserialize<RelayPairRequest>(req.BodyJson, RelayJson.Options); }
        catch { return (StatusCodes.Status400BadRequest, new { message = "Invalid pairing JSON.", correlationId }); }

        if (body is null ||
            string.IsNullOrWhiteSpace(body.Username) ||
            string.IsNullOrWhiteSpace(body.PairingCode) ||
            string.IsNullOrWhiteSpace(body.SigningPublicKeySpkiPem))
        {
            return (StatusCodes.Status400BadRequest, new { message = "Username, pairingCode, and signingPublicKeySpkiPem are required.", correlationId });
        }

        using var scope = scopeFactory.CreateScope();
        var enrollment = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
        var canonicalizer = scope.ServiceProvider.GetRequiredService<IDomainCanonicalizer>();
        var rateLimiter = scope.ServiceProvider.GetRequiredService<IRateLimiter>();

        var ipRl = rateLimiter.CheckAndConsume($"mobile-pair-ip:{clientIp}", 10, TimeSpan.FromMinutes(15));
        if (!ipRl.Allowed)
            return (StatusCodes.Status429TooManyRequests, new { message = "Too many pairing attempts. Try again later.", correlationId });

        var normDomain = canonicalizer.Canonicalize(body.Domain);
        var normUser = LogSanitizer.NormalizeUsername(body.Username);
        var userRl = await rateLimiter.CheckAndConsumeAsync($"mobile-pair-user:{normDomain}:{normUser}", 5, TimeSpan.FromMinutes(15), ct);
        if (!userRl.Allowed)
            return (StatusCodes.Status429TooManyRequests, new { message = "Too many pairing attempts for this account.", correlationId });

        try
        {
            var (device, bearer) = await enrollment.RedeemPushPairingCodeAsync(
                normDomain,
                normUser,
                body.PairingCode,
                body.DeviceName ?? "DomainGate Authenticator",
                body.SigningPublicKeySpkiPem,
                clientIp,
                correlationId,
                ct,
                body.EncryptionPublicKeySpkiB64);

            string routingSecret = relayKeys.SignPushTokenRegistrationProof(tenantId, device.RelayRoutingId);

            return (StatusCodes.Status200OK, new RelayPairResponse(
                device.Id,
                device.DeviceName,
                bearer,
                device.RelayRoutingId,
                routingSecret,
                $"{normDomain}\\{normUser}",
                tenantId,
                relayKeys.ServerSigningPublicKeyB64,
                relayKeys.ServerSigningKeyFingerprint,
                correlationId));
        }
        catch (UnauthorizedAccessException ex)
        {
            return (StatusCodes.Status401Unauthorized, new { message = ex.Message, correlationId });
        }
        catch (ArgumentException ex)
        {
            return (StatusCodes.Status400BadRequest, new { message = ex.Message, correlationId });
        }
        catch (CryptographicException)
        {
            return (StatusCodes.Status400BadRequest, new { message = "Invalid cryptographic public key format.", correlationId });
        }
    }

    private async Task<(int Status, object Body)> HandlePendingAsync(
        RelayRpcRequest req, string tenantId, string clientIp, CancellationToken ct)
    {
        using var scope = scopeFactory.CreateScope();
        var (device, rateLimited) = await AuthenticateDeviceAsync(scope.ServiceProvider, req, clientIp, ct);
        if (rateLimited) return (StatusCodes.Status429TooManyRequests, new { message = "Rate limit exceeded." });
        if (device is null) return (StatusCodes.Status401Unauthorized, new { message = "Unauthorized device." });

        var challenges = scope.ServiceProvider.GetRequiredService<IPushChallengeRepository>();
        var pending = await challenges.ListPendingForUserAsync(device.UserId, DateTimeOffset.UtcNow, ct);

        byte[]? recipientEncSpkiDer = TryExtractSpkiDer(device.EncryptionPublicKeySpkiPem);
        var items = new List<RelayPendingChallengeItem>(pending.Count);

        foreach (var c in pending)
        {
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
                c.ExpiresAtUtc);

            if (recipientEncSpkiDer is not null)
            {
                byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(details, RelayJson.Options));
                byte[] aad = Encoding.UTF8.GetBytes($"{tenantId}|{c.Id:N}");
                var encrypted = RelayCrypto.EciesEncrypt(recipientEncSpkiDer, plaintext, aad);
                items.Add(new RelayPendingChallengeItem(c.Id, c.ExpiresAtUtc, EncryptedDetails: encrypted));
            }
            else
            {
                items.Add(new RelayPendingChallengeItem(c.Id, c.ExpiresAtUtc, PlaintextDetails: details));
            }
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
            tenantId), ct);

        return (accepted ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest,
            new RelayRespondResponse(accepted, message, correlationId));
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
