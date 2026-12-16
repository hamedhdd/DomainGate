using System.Collections.Concurrent;
using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Endpoints;

/// <summary>
/// Opt-in self-service portal (/self-service.html + /api/v1/self-service/*), gated behind
/// DomainGate:EnableSelfServicePortal=true (default false). Requires AD password + current MFA
/// verification before allowing users to regenerate recovery codes, issue a one-time phone pairing
/// code for device replacement, or revoke active trusted-machine sessions.
/// </summary>
public static class SelfServiceRoutes
{
    private const string CookieName = "dg_self_session";
    private sealed record SelfSession(Guid UserId, string Domain, string SamAccountName, DateTimeOffset ExpiresAtUtc);
    private static readonly ConcurrentDictionary<string, SelfSession> Sessions = new();

    public sealed record SelfServiceAuthRequest(string Domain, string Username, string Password, string Code);

    public static void MapSelfServiceRoutes(this WebApplication app)
    {
        var ss = app.MapGroup("/api/v1/self-service");

        ss.AddEndpointFilter(async (ctx, next) =>
        {
            var cfg = ctx.HttpContext.RequestServices.GetRequiredService<IConfiguration>();
            bool enabled = bool.TryParse(cfg["DomainGate:EnableSelfServicePortal"], out bool on) && on;
            if (!enabled)
                return Results.Problem("Self-service portal is disabled on this server (set DomainGate:EnableSelfServicePortal=true to enable).", statusCode: StatusCodes.Status404NotFound);

            if (!HttpMethods.IsGet(ctx.HttpContext.Request.Method) && !HttpMethods.IsHead(ctx.HttpContext.Request.Method))
            {
                if (!ctx.HttpContext.Request.Headers.TryGetValue("X-DomainGate-Csrf", out var csrf) || csrf != "1")
                    return Results.Problem("Missing CSRF header.", statusCode: StatusCodes.Status403Forbidden);
            }
            return await next(ctx);
        });

        ss.MapPost("/authenticate", async (
            SelfServiceAuthRequest body,
            HttpContext http,
            IActiveDirectoryService adService,
            IDomainCanonicalizer canonicalizer,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            MfaOrchestrator orchestrator,
            IUserRepository users,
            IRateLimiter rateLimiter,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var rl = rateLimiter.CheckAndConsume($"self-service-auth:{ip}", 10, TimeSpan.FromMinutes(5));
            if (!rl.Allowed)
                return Results.Problem("Too many self-service login attempts.", statusCode: StatusCodes.Status429TooManyRequests);

            string rawDomain = string.IsNullOrWhiteSpace(body.Domain) ? adOptions.DefaultDomain : body.Domain.Trim();
            if (!adOptions.IsManagedDomain(rawDomain))
                return Results.Unauthorized();

            // SECURITY: Use the exact same canonical domain for AD credential validation, TOTP verification, and user lookup.
            string canonicalDomain = canonicalizer.Canonicalize(rawDomain);
            string username = LogSanitizer.NormalizeUsername(body.Username);
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(body.Password) || string.IsNullOrWhiteSpace(body.Code))
                return Results.BadRequest(new { error = "Domain, username, password, and current 6-digit MFA code are required." });

            bool adOk = await adService.ValidateCredentialsAsync(canonicalDomain, username, body.Password, ct);
            if (!adOk)
                return Results.Unauthorized();

            var corr = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var mfaRes = await orchestrator.VerifyFactorAsync(new MfaVerificationRequest(
                canonicalDomain, username, MfaFactorType.Totp, body.Code.Trim(), "SELF-SERVICE", ip, LogonScenario.InteractiveLogon, corr), ct);
            if (!mfaRes.Succeeded)
                return Results.Json(new { error = mfaRes.Message }, statusCode: StatusCodes.Status401Unauthorized);

            var user = await users.FindByDomainUserAsync(canonicalDomain, username, ct);
            if (user is null || user.IsDisabled)
                return Results.Unauthorized();

            string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            string hash = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)));
            var exp = DateTimeOffset.UtcNow.AddMinutes(10);
            Sessions[hash] = new SelfSession(user.Id, user.Domain, user.SamAccountName, exp);

            http.Response.Cookies.Append(CookieName, token, new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Strict,
                Secure = http.Request.IsHttps,
                Path = "/api/v1/self-service",
                MaxAge = TimeSpan.FromMinutes(10)
            });

            await audit.WriteAsync(new AuditEventEntry(
                corr, "SelfServiceLogin", "Succeeded", user.Domain, user.SamAccountName, "SELF-SERVICE", ip,
                LogonScenario.InteractiveLogon, "Totp", "User authenticated to Self-Service Portal with AD password + TOTP."), ct);

            return Results.Ok(new { domain = user.Domain, username = user.SamAccountName, expiresAtUtc = exp });
        });

        ss.MapPost("/logout", (HttpContext http) =>
        {
            if (http.Request.Cookies.TryGetValue(CookieName, out var token) && !string.IsNullOrWhiteSpace(token))
            {
                string hash = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)));
                Sessions.TryRemove(hash, out _);
            }
            http.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/api/v1/self-service" });
            return Results.Ok(new { loggedOut = true });
        });

        ss.MapGet("/me", async (
            HttpContext http,
            IUserRepository users,
            DomainGateDbContext db,
            ISmsNotificationProvider sms,
            CancellationToken ct) =>
        {
            var sess = TryGetSession(http);
            if (sess is null) return Results.Unauthorized();

            var user = await users.FindByIdAsync(sess.UserId, ct);
            if (user is null || user.IsDisabled) return Results.Unauthorized();

            var now = DateTimeOffset.UtcNow;
            var trusted = await db.TrustedMachineSessions.AsNoTracking()
                .Where(t => t.UserId == user.Id && t.TrustedUntilUtc > now)
                .OrderByDescending(t => t.TrustedUntilUtc)
                .Select(t => new { t.MachineName, t.TrustedUntilUtc })
                .ToListAsync(ct);

            return Results.Ok(new
            {
                domain = user.Domain,
                username = user.SamAccountName,
                displayName = user.DisplayName,
                totpCount = user.TotpEnrollments.Count(t => t.IsActive && t.IsConfirmed),
                pushDeviceCount = user.PushDevices.Count(d => d.IsActive),
                unusedRecoveryCodes = user.RecoveryCodes.Count(r => !r.IsUsed),
                trustedMachines = trusted,
                smsConfigured = sms.IsConfigured
            });
        });

        ss.MapPost("/recovery-codes", async (
            HttpContext http,
            EnrollmentService enrollment,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var sess = TryGetSession(http);
            if (sess is null) return Results.Unauthorized();

            var codes = await enrollment.GenerateRecoveryCodesAsync(sess.UserId, 10, ct, performedByAdmin: $"self:{sess.SamAccountName}");
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_SelfServiceRecoveryCodes", "Succeeded",
                sess.Domain, sess.SamAccountName, "SELF-SERVICE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "RecoveryCode", "User regenerated 10 single-use recovery codes via Self-Service Portal."), ct);

            return Results.Ok(new { codes });
        });

        ss.MapPost("/phone-pairing-code", async (
            HttpContext http,
            EnrollmentService enrollment,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var sess = TryGetSession(http);
            if (sess is null) return Results.Unauthorized();

            var pair = await enrollment.IssuePushPairingCodeAsync(sess.UserId, 15, $"self:{sess.SamAccountName}", ct);
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_SelfServicePhoneChange", "Succeeded",
                sess.Domain, sess.SamAccountName, "SELF-SERVICE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Push", "User issued a one-time phone pairing code via Self-Service Portal."), ct);

            return Results.Ok(new
            {
                domain = sess.Domain,
                username = sess.SamAccountName,
                pairingCode = pair.PairingCode,
                expiresAtUtc = pair.ExpiresAtUtc
            });
        });

        ss.MapDelete("/trusted-machines", async (
            HttpContext http,
            ITrustedMachineSessionRepository trustedSessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var sess = TryGetSession(http);
            if (sess is null) return Results.Unauthorized();

            await trustedSessions.RevokeForUserAsync(sess.UserId, ct);
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SelfServiceTrustedMachinesRevoked", "Revoked",
                sess.Domain, sess.SamAccountName, "SELF-SERVICE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null, "User revoked all active trusted-machine sessions."), ct);

            return Results.Ok(new { revoked = true });
        });
    }

    private static SelfSession? TryGetSession(HttpContext http)
    {
        if (!http.Request.Cookies.TryGetValue(CookieName, out var token) || string.IsNullOrWhiteSpace(token))
            return null;
        string hash = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)));
        if (!Sessions.TryGetValue(hash, out var sess))
            return null;
        if (sess.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            Sessions.TryRemove(hash, out _);
            return null;
        }
        return sess;
    }
}
