using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Endpoints;

public static class MobilePushRoutes
{
    public sealed record MobileRespondHttpRequest(bool Approved, string MatchNumber, string SignatureBase64);

    public static void MapMobilePushRoutes(this WebApplication app)
    {
        var mobile = app.MapGroup("/api/v1/mobile");

        mobile.MapGet("/challenges/pending", async (
            HttpContext http,
            DomainGateDbContext db,
            IPasswordHasher hasher,
            IPushChallengeRepository challenges,
            CancellationToken ct) =>
        {
            var device = await AuthenticateDeviceAsync(http, db, hasher, ct);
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
            IPasswordHasher hasher,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var device = await AuthenticateDeviceAsync(http, db, hasher, ct);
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

    private static async Task<PushDevice?> AuthenticateDeviceAsync(
        HttpContext http,
        DomainGateDbContext db,
        IPasswordHasher hasher,
        CancellationToken ct)
    {
        var deviceIdHeader = http.Request.Headers["X-DomainGate-Device-Id"].FirstOrDefault();
        var authHeader = http.Request.Headers.Authorization.FirstOrDefault();

        if (!Guid.TryParse(deviceIdHeader, out Guid deviceId))
            return null;

        if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return null;

        string token = authHeader["Bearer ".Length..].Trim();
        var device = await db.PushDevices
            .Include(d => d.User)
            .FirstOrDefaultAsync(d => d.Id == deviceId && d.IsActive, ct);

        if (device is null || !hasher.Verify(token, device.DeviceTokenHash))
            return null;

        return device;
    }
}
