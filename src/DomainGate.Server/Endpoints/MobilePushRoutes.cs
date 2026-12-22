using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Endpoints;

public static class MobilePushRoutes
{
    public sealed record MobileRespondHttpRequest(bool Approved, string MatchNumber, string SignatureBase64);
    public sealed record MobilePairHttpRequest(string Domain, string Username, string PairingCode, string? DeviceName, string PublicKeySpkiPem);

    public static void MapMobilePushRoutes(this WebApplication app)
    {
        var mobile = app.MapGroup("/api/v1/mobile");

        // Self-service phone pairing using a one-time admin-issued pairing code.
        // Requires NO admin cookie on the user's phone and works even when /api/v1/admin/* is restricted by AdminAllowedCidrs.
        mobile.MapPost("/pair", async (
            MobilePairHttpRequest body,
            HttpContext http,
            EnrollmentService enrollment,
            IDomainCanonicalizer canonicalizer,
            IRateLimiter rateLimiter,
            CancellationToken ct) =>
        {
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];

            var ipRl = rateLimiter.CheckAndConsume($"mobile-pair-ip:{clientIp}", 10, TimeSpan.FromMinutes(15));
            if (!ipRl.Allowed)
                return Results.Json(new { message = "Too many pairing attempts. Try again later.", correlationId }, statusCode: StatusCodes.Status429TooManyRequests);

            if (string.IsNullOrWhiteSpace(body.Username) ||
                string.IsNullOrWhiteSpace(body.PairingCode) ||
                string.IsNullOrWhiteSpace(body.PublicKeySpkiPem))
            {
                return Results.BadRequest(new { message = "Username, pairingCode, and publicKeySpkiPem are required.", correlationId });
            }

            var normDomain = canonicalizer.Canonicalize(body.Domain);
            var normUser = LogSanitizer.NormalizeUsername(body.Username);
            var userRl = await rateLimiter.CheckAndConsumeAsync($"mobile-pair-user:{normDomain}:{normUser}", 5, TimeSpan.FromMinutes(15), ct);
            if (!userRl.Allowed)
                return Results.Json(new { message = "Too many pairing attempts for this account.", correlationId }, statusCode: StatusCodes.Status429TooManyRequests);

            try
            {
                var (device, bearer) = await enrollment.RedeemPushPairingCodeAsync(
                    normDomain,
                    normUser,
                    body.PairingCode,
                    body.DeviceName ?? "Companion PWA",
                    body.PublicKeySpkiPem,
                    clientIp,
                    correlationId,
                    ct);

                return Results.Ok(new
                {
                    deviceId = device.Id,
                    deviceName = device.DeviceName,
                    deviceBearerToken = bearer,
                    user = $"{normDomain}\\{normUser}",
                    correlationId
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return Results.Json(new { message = ex.Message, correlationId }, statusCode: StatusCodes.Status401Unauthorized);
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { message = ex.Message, correlationId });
            }
        });

        mobile.MapGet("/challenges/pending", async (
            HttpContext http,
            DomainGateDbContext db,
            ITokenHasher tokenHasher,
            IPasswordHasher hasher,
            IRateLimiter rateLimiter,
            IPushChallengeRepository challenges,
            CancellationToken ct) =>
        {
            var (device, rateLimited) = await AuthenticateDeviceAsync(http, db, tokenHasher, hasher, rateLimiter, ct);
            if (rateLimited)
                return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            if (device is null)
                return Results.Unauthorized();

            var pending = await challenges.ListPendingForUserAsync(device.UserId, DateTimeOffset.UtcNow, ct);
            // SECURITY: Never send MatchNumber to the mobile device! User must read it from the Windows login screen.
            return Results.Ok(new
            {
                deviceId = device.Id,
                deviceName = device.DeviceName,
                user = $"{device.User!.Domain}\\{device.User.SamAccountName}",
                challenges = pending.Select(c => new
                {
                    challengeId = c.Id,
                    machineName = c.MachineName,
                    isSelfService = c.IsSelfService,
                    clientIp = c.ClientIp,
                    scenario = c.Scenario.ToString(),
                    challengeNonce = c.ChallengeNonce,
                    createdAtUtc = c.CreatedAtUtc,
                    expiresAtUtc = c.ExpiresAtUtc
                })
            });
        });

        mobile.MapPost("/challenges/{challengeId:guid}/respond", async (
            Guid challengeId,
            MobileRespondHttpRequest body,
            HttpContext http,
            DomainGateDbContext db,
            ITokenHasher tokenHasher,
            IPasswordHasher hasher,
            IRateLimiter rateLimiter,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var (device, rateLimited) = await AuthenticateDeviceAsync(http, db, tokenHasher, hasher, rateLimiter, ct);
            if (rateLimited)
                return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            if (device is null)
                return Results.Unauthorized();

            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var (accepted, message) = await orchestrator.RespondToPushAsync(new PushResponseRequest(
                challengeId,
                device.Id,
                body.Approved,
                body.MatchNumber ?? string.Empty,
                body.SignatureBase64 ?? string.Empty,
                clientIp,
                correlationId), ct);

            if (!accepted)
                return Results.BadRequest(new { accepted = false, message, correlationId });

            return Results.Ok(new { accepted = true, message, correlationId });
        });
    }

    private static async Task<(PushDevice? Device, bool RateLimited)> AuthenticateDeviceAsync(
        HttpContext http,
        DomainGateDbContext db,
        ITokenHasher tokenHasher,
        IPasswordHasher hasher,
        IRateLimiter rateLimiter,
        CancellationToken ct)
    {
        var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var ipRate = rateLimiter.CheckAndConsume($"mobile-auth-ip:{clientIp}", 120, TimeSpan.FromMinutes(1));
        if (!ipRate.Allowed)
            return (null, true);

        var deviceIdHeader = http.Request.Headers["X-DomainGate-Device-Id"].FirstOrDefault();
        var authHeader = http.Request.Headers.Authorization.FirstOrDefault();

        if (!Guid.TryParse(deviceIdHeader, out Guid deviceId))
            return (null, false);

        if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return (null, false);

        string token = authHeader["Bearer ".Length..].Trim();
        var device = await db.PushDevices
            .Include(d => d.User)
            .FirstOrDefaultAsync(d => d.Id == deviceId && d.IsActive, ct);

        if (device is null)
            return (null, false);

        if (tokenHasher.IsSupportedFormat(device.DeviceTokenHash))
        {
            if (!tokenHasher.Verify(token, device.DeviceTokenHash))
                return (null, false);
        }
        else
        {
            if (!hasher.Verify(token, device.DeviceTokenHash))
                return (null, false);
            // Transparently upgrade legacy Argon2id device token hash to fast HMAC-SHA256
            device.DeviceTokenHash = tokenHasher.Hash(token);
            await db.SaveChangesAsync(ct);
        }

        return (device, false);
    }
}
