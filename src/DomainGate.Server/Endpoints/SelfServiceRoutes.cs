using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Endpoints;

/// <summary>
/// Opt-in self-service portal (/self-service.html + /api/v1/self-service/*), gated behind
/// DomainGate:EnableSelfServicePortal=true (default false) and optional DomainGate:SelfServiceAllowedCidrs.
/// Uses database-backed sessions, uniform generic 401 responses (no password oracle), DB-backed per-account
/// rate limiting, live user.IsDisabled checks, push step-up for factor changes when a push device is enrolled,
/// and out-of-band notification via ISmsNotificationProvider / SIEM audit alerts.
/// </summary>
public static class SelfServiceRoutes
{
    private const string CookieName = "dg_self_session";
    private const string GenericAuthError = "Invalid credentials or code.";
    private static readonly TimeSpan PushStepUpValidity = TimeSpan.FromMinutes(5);

    public sealed record SelfServiceAuthRequest(string Domain, string Username, string Password, string Code);
    public sealed record SelfServicePushConfirmRequest(Guid ChallengeId);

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
            DomainGateDbContext db,
            IRateLimiter rateLimiter,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var corr = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];

            var rl = rateLimiter.CheckAndConsume($"self-service-auth:{ip}", 10, TimeSpan.FromMinutes(5));
            if (!rl.Allowed)
                return Results.Problem("Too many self-service login attempts.", statusCode: StatusCodes.Status429TooManyRequests);

            string rawDomain = string.IsNullOrWhiteSpace(body.Domain) ? adOptions.DefaultDomain : body.Domain.Trim();
            string canonicalDomain = canonicalizer.Canonicalize(rawDomain);
            string username = LogSanitizer.NormalizeUsername(body.Username);
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(body.Password) || string.IsNullOrWhiteSpace(body.Code))
                return Results.BadRequest(new { error = "Domain, username, password, and current 6-digit MFA code are required." });

            // DB-backed per-account rate limit BEFORE AD bind to prevent password-guessing floods across servers.
            var userRl = await rateLimiter.CheckAndConsumeAsync($"self-service-user:{canonicalDomain}\\{username}", 5, TimeSpan.FromMinutes(15), ct);
            if (!userRl.Allowed)
                return Results.Problem("Too many self-service login attempts for this account.", statusCode: StatusCodes.Status429TooManyRequests);

            if (!adOptions.IsManagedDomain(rawDomain))
            {
                await audit.WriteAsync(new AuditEventEntry(
                    corr, "SelfServiceLogin", "Failed", canonicalDomain, username, ReservedMachineNames.SelfService, ip,
                    LogonScenario.InteractiveLogon, "Totp", "Rejected: unmanaged domain."), ct);
                return Results.Json(new { error = GenericAuthError }, statusCode: StatusCodes.Status401Unauthorized);
            }

            bool adOk = await adService.ValidateCredentialsAsync(canonicalDomain, username, body.Password, ct);
            if (!adOk)
            {
                await audit.WriteAsync(new AuditEventEntry(
                    corr, "SelfServiceLogin", "Failed", canonicalDomain, username, ReservedMachineNames.SelfService, ip,
                    LogonScenario.InteractiveLogon, "Totp", "Rejected: invalid AD password."), ct);
                return Results.Json(new { error = GenericAuthError }, statusCode: StatusCodes.Status401Unauthorized);
            }

            var mfaRes = await orchestrator.VerifyFactorAsync(new MfaVerificationRequest(
                canonicalDomain, username, MfaFactorType.Totp, body.Code.Trim(), ReservedMachineNames.SelfService, ip,
                LogonScenario.InteractiveLogon, corr, MachineId: null, SkipMachineLimitsAndSpray: true), ct);
            if (!mfaRes.Succeeded)
            {
                // Keep detailed failure reason in audit log only; return identical generic 401 to browser.
                await audit.WriteAsync(new AuditEventEntry(
                    corr, "SelfServiceLogin", "Failed", canonicalDomain, username, ReservedMachineNames.SelfService, ip,
                    LogonScenario.InteractiveLogon, "Totp", $"Rejected MFA: {mfaRes.Message}"), ct);
                return Results.Json(new { error = GenericAuthError }, statusCode: StatusCodes.Status401Unauthorized);
            }

            var user = await users.FindByDomainUserAsync(canonicalDomain, username, ct);
            if (user is null || user.IsDisabled)
            {
                await audit.WriteAsync(new AuditEventEntry(
                    corr, "SelfServiceLogin", "Failed", canonicalDomain, username, ReservedMachineNames.SelfService, ip,
                    LogonScenario.InteractiveLogon, "Totp", "Rejected: user not found or disabled."), ct);
                return Results.Json(new { error = GenericAuthError }, statusCode: StatusCodes.Status401Unauthorized);
            }

            string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            string hash = HashToken(token);
            var exp = DateTimeOffset.UtcNow.AddMinutes(10);

            db.SelfServiceSessions.Add(new SelfServiceSession
            {
                TokenHash = hash,
                UserId = user.Id,
                Domain = user.Domain,
                SamAccountName = user.SamAccountName,
                ExpiresAtUtc = exp
            });
            await db.SaveChangesAsync(ct);

            http.Response.Cookies.Append(CookieName, token, new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Strict,
                Secure = http.Request.IsHttps,
                Path = "/api/v1/self-service",
                MaxAge = TimeSpan.FromMinutes(10)
            });

            await audit.WriteAsync(new AuditEventEntry(
                corr, "SelfServiceLogin", "Succeeded", user.Domain, user.SamAccountName, ReservedMachineNames.SelfService, ip,
                LogonScenario.InteractiveLogon, "Totp", "User authenticated to Self-Service Portal with AD password + TOTP."), ct);

            return Results.Ok(new
            {
                domain = user.Domain,
                username = user.SamAccountName,
                expiresAtUtc = exp,
                requiresPushStepUpForFactorChanges = user.PushDevices.Any(d => d.IsActive)
            });
        });

        ss.MapPost("/logout", async (HttpContext http, DomainGateDbContext db, CancellationToken ct) =>
        {
            if (http.Request.Cookies.TryGetValue(CookieName, out var token) && !string.IsNullOrWhiteSpace(token))
            {
                string hash = HashToken(token);
                await db.SelfServiceSessions.Where(s => s.TokenHash == hash).ExecuteDeleteAsync(ct);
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
            var (sess, user) = await TryGetActiveSessionAndUserAsync(http, db, users, ct);
            if (sess is null || user is null) return Results.Unauthorized();

            var now = DateTimeOffset.UtcNow;
            var trusted = await db.TrustedMachineSessions.AsNoTracking()
                .Where(t => t.UserId == user.Id && t.TrustedUntilUtc > now)
                .OrderByDescending(t => t.TrustedUntilUtc)
                .Select(t => new { t.MachineName, t.TrustedUntilUtc })
                .ToListAsync(ct);

            bool hasActivePush = user.PushDevices.Any(d => d.IsActive);
            bool pushStepUpActive = sess.StepUpPushVerifiedAtUtc is not null && (now - sess.StepUpPushVerifiedAtUtc.Value) <= PushStepUpValidity;

            return Results.Ok(new
            {
                domain = user.Domain,
                username = user.SamAccountName,
                displayName = user.DisplayName,
                totpCount = user.TotpEnrollments.Count(t => t.IsActive && t.IsConfirmed),
                pushDeviceCount = user.PushDevices.Count(d => d.IsActive),
                unusedRecoveryCodes = user.RecoveryCodes.Count(r => !r.IsUsed),
                trustedMachines = trusted,
                smsConfigured = sms.IsConfigured,
                requiresPushStepUpForFactorChanges = hasActivePush,
                pushStepUpVerified = pushStepUpActive
            });
        });

        // Push step-up initiation for factor modifications when the user already has an enrolled push device.
        ss.MapPost("/step-up/push", async (
            HttpContext http,
            DomainGateDbContext db,
            IUserRepository users,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var (sess, user) = await TryGetActiveSessionAndUserAsync(http, db, users, ct);
            if (sess is null || user is null) return Results.Unauthorized();
            if (!user.PushDevices.Any(d => d.IsActive))
                return Results.BadRequest(new { error = "No active push device is enrolled for this account." });

            var corr = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var init = await orchestrator.InitiatePushAsync(new PushInitiationRequest(
                user.Domain, user.SamAccountName, ReservedMachineNames.SelfService, ip, LogonScenario.InteractiveLogon, corr, SkipMachineRateLimit: true, IsSelfService: true), ct);
            if (!init.Succeeded)
                return Results.BadRequest(new { error = init.Message });

            sess.PendingStepUpChallengeId = init.ChallengeId;
            await db.SaveChangesAsync(ct);

            return Results.Ok(new { challengeId = init.ChallengeId, matchNumber = init.MatchNumber, expiresAtUtc = init.ExpiresAtUtc });
        });

        // Push step-up confirmation: verifies the push challenge was approved by the user's enrolled device.
        ss.MapPost("/step-up/confirm", async (
            SelfServicePushConfirmRequest body,
            HttpContext http,
            DomainGateDbContext db,
            IUserRepository users,
            IPushChallengeRepository challenges,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var (sess, user) = await TryGetActiveSessionAndUserAsync(http, db, users, ct);
            if (sess is null || user is null) return Results.Unauthorized();

            var now = DateTimeOffset.UtcNow;
            if (sess.PendingStepUpChallengeId is null || sess.PendingStepUpChallengeId.Value != body.ChallengeId)
                return Results.BadRequest(new { error = "Push challenge does not belong to this self-service session." });

            var ch = await challenges.FindByIdAsync(body.ChallengeId, ct);
            if (ch is null || ch.UserId != user.Id || !ch.IsSelfService || ch.ExpiresAtUtc < now)
                return Results.BadRequest(new { error = "Push challenge not found or expired." });

            if (ch.Status != PushChallengeStatus.Approved)
                return Results.Ok(new { approved = false, status = ch.Status.ToString() });

            bool claimed = await challenges.TryClaimDecisionTokenAsync(ch.Id, now, ct);
            if (!claimed)
                return Results.BadRequest(new { error = "Push approval was already consumed. Initiate a new push." });

            sess.StepUpPushVerifiedAtUtc = now;
            sess.PendingStepUpChallengeId = null;
            await db.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SelfServicePushStepUp", "Approved",
                user.Domain, user.SamAccountName, ReservedMachineNames.SelfService, http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.InteractiveLogon, "Push", "User completed push step-up on enrolled device for self-service factor changes."), ct);

            return Results.Ok(new { approved = true, status = "Approved" });
        });

        ss.MapPost("/recovery-codes", async (
            HttpContext http,
            IConfiguration config,
            DomainGateDbContext db,
            IUserRepository users,
            EnrollmentService enrollment,
            ISmsNotificationProvider sms,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var (sess, user) = await TryGetActiveSessionAndUserAsync(http, db, users, ct);
            if (sess is null || user is null) return Results.Unauthorized();

            var (allowed, errMsg, reqPush) = CheckFactorChangeGate(sess, user, config, DateTimeOffset.UtcNow);
            if (!allowed)
            {
                return Results.Json(new
                {
                    error = errMsg,
                    requirePushStepUp = reqPush
                }, statusCode: StatusCodes.Status403Forbidden);
            }

            var codes = await enrollment.GenerateRecoveryCodesAsync(user.Id, 10, ct, performedByAdmin: $"self:{user.SamAccountName}");
            await NotifyOutOfBandFactorChangeAsync(user, "10 single-use recovery codes regenerated", sms, audit, http, ct);

            return Results.Ok(new { codes });
        });

        ss.MapPost("/phone-pairing-code", async (
            HttpContext http,
            IConfiguration config,
            DomainGateDbContext db,
            IUserRepository users,
            EnrollmentService enrollment,
            ISmsNotificationProvider sms,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var (sess, user) = await TryGetActiveSessionAndUserAsync(http, db, users, ct);
            if (sess is null || user is null) return Results.Unauthorized();

            var (allowed, errMsg, reqPush) = CheckFactorChangeGate(sess, user, config, DateTimeOffset.UtcNow);
            if (!allowed)
            {
                return Results.Json(new
                {
                    error = errMsg,
                    requirePushStepUp = reqPush
                }, statusCode: StatusCodes.Status403Forbidden);
            }

            var pair = await enrollment.IssuePushPairingCodeAsync(user.Id, 15, $"self:{user.SamAccountName}", ct);
            await NotifyOutOfBandFactorChangeAsync(user, "one-time phone pairing code issued", sms, audit, http, ct);

            return Results.Ok(new
            {
                domain = user.Domain,
                username = user.SamAccountName,
                pairingCode = pair.PairingCode,
                expiresAtUtc = pair.ExpiresAtUtc
            });
        });

        ss.MapDelete("/trusted-machines", async (
            HttpContext http,
            DomainGateDbContext db,
            IUserRepository users,
            ITrustedMachineSessionRepository trustedSessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var (sess, user) = await TryGetActiveSessionAndUserAsync(http, db, users, ct);
            if (sess is null || user is null) return Results.Unauthorized();

            await trustedSessions.RevokeForUserAsync(user.Id, ct);
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SelfServiceTrustedMachinesRevoked", "Revoked",
                user.Domain, user.SamAccountName, ReservedMachineNames.SelfService, http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null, "User revoked all active trusted-machine sessions."), ct);

            return Results.Ok(new { revoked = true });
        });
    }

    private static (bool Allowed, string Error, bool RequirePushStepUp) CheckFactorChangeGate(
        SelfServiceSession sess,
        UserAccount user,
        IConfiguration config,
        DateTimeOffset now)
    {
        // When the user has an active enrolled push device, require a fresh push approval on that device
        // bound to THIS session. When the user has only TOTP (no push device), allow factor changes only
        // when DomainGate:SelfServiceAllowedCidrs restricts the portal to internal networks.
        bool hasActivePush = user.PushDevices.Any(d => d.IsActive);
        if (hasActivePush)
        {
            bool ok = sess.StepUpPushVerifiedAtUtc is not null && (now - sess.StepUpPushVerifiedAtUtc.Value) <= PushStepUpValidity;
            return ok
                ? (true, string.Empty, false)
                : (false, "Approve a push notification on an already-enrolled device before modifying MFA factors.", true);
        }

        var allowedCidrs = config.GetSection("DomainGate:SelfServiceAllowedCidrs").Get<string[]>();
        bool cidrConfigured = allowedCidrs is { Length: > 0 } && allowedCidrs.Any(c => !string.IsNullOrWhiteSpace(c));
        return cidrConfigured
            ? (true, string.Empty, false)
            : (false, "Factor changes for TOTP-only accounts require DomainGate:SelfServiceAllowedCidrs to restrict the Self-Service Portal to internal networks.", false);
    }

    private static async Task NotifyOutOfBandFactorChangeAsync(
        UserAccount user,
        string actionSummary,
        ISmsNotificationProvider sms,
        IAuditLogger audit,
        HttpContext http,
        CancellationToken ct)
    {
        bool oobNotified = false;
        if (sms.IsConfigured)
        {
            string recipient = !string.IsNullOrWhiteSpace(user.UserPrincipalName) ? user.UserPrincipalName : $"{user.Domain}\\{user.SamAccountName}";
            try
            {
                oobNotified = await sms.SendOtpAsync(recipient, $"DomainGate Security Alert: {actionSummary} for {user.Domain}\\{user.SamAccountName}.", ct);
            }
            catch
            {
                oobNotified = false;
            }
        }

        await audit.WriteAsync(new AuditEventEntry(
            http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_SelfServiceFactorChanged", "Succeeded",
            user.Domain, user.SamAccountName, ReservedMachineNames.SelfService, http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            LogonScenario.Unknown, "SelfService", $"Self-service factor change: {actionSummary} (oobNotified={oobNotified})."), ct);
    }

    private static async Task<(SelfServiceSession? Session, UserAccount? User)> TryGetActiveSessionAndUserAsync(
        HttpContext http,
        DomainGateDbContext db,
        IUserRepository users,
        CancellationToken ct)
    {
        if (!http.Request.Cookies.TryGetValue(CookieName, out var token) || string.IsNullOrWhiteSpace(token))
            return (null, null);

        string hash = HashToken(token);
        var sess = await db.SelfServiceSessions.FirstOrDefaultAsync(s => s.TokenHash == hash, ct);
        if (sess is null)
            return (null, null);

        if (sess.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            db.SelfServiceSessions.Remove(sess);
            await db.SaveChangesAsync(ct);
            return (null, null);
        }

        var user = await users.FindByIdAsync(sess.UserId, ct);
        if (user is null || user.IsDisabled)
        {
            db.SelfServiceSessions.Remove(sess);
            await db.SaveChangesAsync(ct);
            return (null, null);
        }

        return (sess, user);
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
