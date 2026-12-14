using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Services;
using DomainGate.Server.Security;
using Microsoft.EntityFrameworkCore;
using QRCoder;

namespace DomainGate.Server.Endpoints;

public static class AdminRoutes
{
    public sealed record AdminLoginRequest(string Username, string Password);
    public sealed record CreateUserRequest(string Domain, string SamAccountName, string? DisplayName, bool IsBreakGlass);
    public sealed record UpdateUserRequest(bool? IsBreakGlass, bool? IsDisabled, bool? UnlockAccount, AuthCompletionMode? PreferredCompletionMode);
    public sealed record BeginTotpRequest(string? Label, bool AutoConfirm = false);
    public sealed record ConfirmTotpRequest(string Code);
    public sealed record RegisterPushDeviceRequest(string DeviceName, string PublicKeySpkiPem);
    public sealed record PolicyUpsertRequest(
        string Name,
        int Priority,
        string TargetAdGroup,
        string? TargetOuDn,
        bool RequireForLogon,
        bool RequireForUnlock,
        bool RequireForRdp,
        bool RequireForUac,
        bool AllowUnenrolledGrace,
        bool BypassBreakGlass,
        FailBehavior FailBehavior,
        bool IsEnabled);
    public sealed record RegisterMachineRequest(string Domain, string MachineName, string? ClientCertThumbprint);

    public static void MapAdminRoutes(this WebApplication app)
    {
        app.MapPost("/api/v1/admin/login", async (
            AdminLoginRequest body,
            HttpContext http,
            DomainGateDbContext db,
            IPasswordHasher hasher,
            AdminSessionStore sessions,
            IRateLimiter rateLimiter,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var rl = rateLimiter.CheckAndConsume($"admin-login:{ip}", 8, TimeSpan.FromMinutes(1));
            if (!rl.Allowed)
                return Results.Problem("Too many login attempts.", statusCode: StatusCodes.Status429TooManyRequests);

            var normUser = LogSanitizer.NormalizeUsername(body.Username);
            var admin = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Username == normUser && a.IsActive, ct);
            if (admin is null || !hasher.Verify(body.Password ?? string.Empty, admin.PasswordHash))
            {
                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "AdminLogin", "Failed",
                    "ADMIN", normUser, "CONSOLE", ip, LogonScenario.Unknown, null, "Invalid admin credentials."), ct);
                return Results.Unauthorized();
            }

            admin.LastLoginAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);

            string token = sessions.CreateSession(admin.Id, admin.Username, admin.Role);
            http.Response.Cookies.Append(AdminSessionStore.CookieName, token, new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Strict,
                Secure = http.Request.IsHttps,
                Path = "/",
                MaxAge = TimeSpan.FromHours(8)
            });

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminLogin", "Succeeded",
                "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, null, "Admin session established."), ct);

            return Results.Ok(new { username = admin.Username, role = admin.Role });
        });

        app.MapPost("/api/v1/admin/logout", (HttpContext http, AdminSessionStore sessions) =>
        {
            if (http.Request.Cookies.TryGetValue(AdminSessionStore.CookieName, out var token))
                sessions.Revoke(token);

            http.Response.Cookies.Delete(AdminSessionStore.CookieName, new CookieOptions { Path = "/" });
            return Results.Ok(new { loggedOut = true });
        });

        var admin = app.MapGroup("/api/v1/admin")
            .AddEndpointFilter<AdminAuthEndpointFilter>();

        admin.MapGet("/me", (HttpContext http) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            return Results.Ok(new { username = session.Username, role = session.Role, expiresAtUtc = session.ExpiresAtUtc });
        });

        admin.MapGet("/dashboard", async (
            IUserRepository users,
            IMachineRepository machines,
            IPolicyRepository policies,
            IAuditRepository audits,
            IPushChallengeRepository pushes,
            IPkinitCertificateIssuer pkinit,
            CancellationToken ct) =>
        {
            var allUsers = await users.ListAllAsync(ct);
            var allMachines = await machines.ListAllAsync(ct);
            var allPolicies = await policies.ListAllOrderedAsync(ct);
            var stats = await audits.GetLast24hStatsAsync(DateTimeOffset.UtcNow, ct);
            var recentAudit = await audits.QueryRecentAsync(null, null, null, 25, ct);
            var recentPush = await pushes.ListRecentAsync(10, ct);

            return Results.Ok(new
            {
                metrics = new
                {
                    totalUsers = allUsers.Count,
                    enrolledUsers = allUsers.Count(u => u.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) || u.PushDevices.Any(d => d.IsActive)),
                    breakGlassUsers = allUsers.Count(u => u.IsBreakGlass),
                    activeMachines = allMachines.Count(m => m.IsActive),
                    enabledPolicies = allPolicies.Count(p => p.IsEnabled),
                    authTotal24h = stats.Total24h,
                    authSucceeded24h = stats.Succeeded24h,
                    authFailed24h = stats.Failed24h,
                    pushApproved24h = stats.PushApproved24h,
                    pkinitEnabled = pkinit.IsConfigured
                },
                recentAudit,
                recentChallenges = recentPush.Select(c => new
                {
                    c.Id,
                    user = c.User is null ? "-" : $"{c.User.Domain}\\{c.User.SamAccountName}",
                    c.MachineName,
                    scenario = c.Scenario.ToString(),
                    status = c.Status.ToString(),
                    c.CreatedAtUtc,
                    c.ExpiresAtUtc
                })
            });
        });

        // Users
        admin.MapGet("/users", async (IUserRepository users, CancellationToken ct) =>
        {
            var list = await users.ListAllAsync(ct);
            return Results.Ok(list.Select(u => new
            {
                u.Id,
                u.Domain,
                u.SamAccountName,
                u.DisplayName,
                u.IsBreakGlass,
                u.IsDisabled,
                u.FailedAttempts,
                u.LockoutUntilUtc,
                preferredCompletionMode = u.PreferredCompletionMode.ToString(),
                u.LastAuthenticatedAtUtc,
                totpCount = u.TotpEnrollments.Count(t => t.IsActive && t.IsConfirmed),
                pendingTotpCount = u.TotpEnrollments.Count(t => t.IsActive && !t.IsConfirmed),
                pushDeviceCount = u.PushDevices.Count(d => d.IsActive),
                unusedRecoveryCodes = u.RecoveryCodes.Count(r => !r.IsUsed),
                totpEnrollments = u.TotpEnrollments.Where(t => t.IsActive).Select(t => new { t.Id, t.Label, t.IsConfirmed, t.CreatedAtUtc }),
                pushDevices = u.PushDevices.Where(d => d.IsActive).Select(d => new { d.Id, d.DeviceName, d.CreatedAtUtc, d.LastSeenAtUtc })
            }));
        });

        admin.MapPost("/users", async (CreateUserRequest body, EnrollmentService enrollment, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Domain) || string.IsNullOrWhiteSpace(body.SamAccountName))
                return Results.BadRequest(new { error = "Domain and SamAccountName are required." });

            var user = await enrollment.EnsureUserAsync(body.Domain, body.SamAccountName, body.DisplayName, body.IsBreakGlass, ct);
            return Results.Created($"/api/v1/admin/users/{user.Id}", new { user.Id, user.Domain, user.SamAccountName, user.DisplayName, user.IsBreakGlass });
        });

        admin.MapPatch("/users/{id:guid}", async (Guid id, UpdateUserRequest body, IUserRepository users, CancellationToken ct) =>
        {
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            if (body.IsBreakGlass.HasValue) user.IsBreakGlass = body.IsBreakGlass.Value;
            if (body.IsDisabled.HasValue) user.IsDisabled = body.IsDisabled.Value;
            if (body.UnlockAccount == true) { user.FailedAttempts = 0; user.LockoutUntilUtc = null; }
            if (body.PreferredCompletionMode.HasValue) user.PreferredCompletionMode = body.PreferredCompletionMode.Value;

            await users.SaveChangesAsync(ct);
            return Results.Ok(new { user.Id, user.IsBreakGlass, user.IsDisabled, user.LockoutUntilUtc });
        });

        admin.MapPost("/users/{id:guid}/totp", async (Guid id, BeginTotpRequest body, EnrollmentService enrollment, CancellationToken ct) =>
        {
            try
            {
                var prov = await enrollment.BeginTotpEnrollmentAsync(id, body.Label ?? "Authenticator", "DomainGate", body.AutoConfirm, ct);
                using var qrGen = new QRCodeGenerator();
                using var qrData = qrGen.CreateQrCode(prov.OtpAuthUri, QRCodeGenerator.ECCLevel.M);
                var svgQr = new SvgQRCode(qrData).GetGraphic(5, "#111827", "#ffffff", drawQuietZones: true);
                var qrDataUri = "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svgQr));

                return Results.Ok(new
                {
                    enrollmentId = prov.EnrollmentId,
                    base32Secret = prov.Base32Secret,
                    otpAuthUri = prov.OtpAuthUri,
                    qrDataUri
                });
            }
            catch (KeyNotFoundException)
            {
                return Results.NotFound();
            }
        });

        admin.MapPost("/users/{id:guid}/totp/{enrollmentId:guid}/confirm", async (Guid id, Guid enrollmentId, ConfirmTotpRequest body, EnrollmentService enrollment, CancellationToken ct) =>
        {
            bool ok = await enrollment.ConfirmTotpEnrollmentAsync(id, enrollmentId, body.Code ?? string.Empty, ct);
            return ok ? Results.Ok(new { confirmed = true }) : Results.BadRequest(new { confirmed = false, error = "Invalid TOTP verification code." });
        });

        admin.MapDelete("/users/{id:guid}/totp/{enrollmentId:guid}", async (Guid id, Guid enrollmentId, IUserRepository users, CancellationToken ct) =>
        {
            var user = await users.FindByIdAsync(id, ct);
            var item = user?.TotpEnrollments.FirstOrDefault(e => e.Id == enrollmentId);
            if (item is null) return Results.NotFound();
            item.IsActive = false;
            await users.SaveChangesAsync(ct);
            return Results.Ok(new { revoked = true });
        });

        admin.MapPost("/users/{id:guid}/recovery-codes", async (Guid id, EnrollmentService enrollment, CancellationToken ct) =>
        {
            try
            {
                var codes = await enrollment.GenerateRecoveryCodesAsync(id, 10, ct);
                return Results.Ok(new { codes });
            }
            catch (KeyNotFoundException)
            {
                return Results.NotFound();
            }
        });

        admin.MapPost("/users/{id:guid}/push-devices", async (Guid id, RegisterPushDeviceRequest body, EnrollmentService enrollment, CancellationToken ct) =>
        {
            try
            {
                var (device, bearer) = await enrollment.RegisterPushDeviceAsync(id, body.DeviceName, body.PublicKeySpkiPem, ct);
                return Results.Ok(new
                {
                    deviceId = device.Id,
                    deviceName = device.DeviceName,
                    deviceBearerToken = bearer
                });
            }
            catch (KeyNotFoundException)
            {
                return Results.NotFound();
            }
            catch (Exception ex) when (ex is ArgumentException or System.Security.Cryptography.CryptographicException)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        admin.MapDelete("/users/{id:guid}/push-devices/{deviceId:guid}", async (Guid id, Guid deviceId, IUserRepository users, CancellationToken ct) =>
        {
            var user = await users.FindByIdAsync(id, ct);
            var dev = user?.PushDevices.FirstOrDefault(d => d.Id == deviceId);
            if (dev is null) return Results.NotFound();
            dev.IsActive = false;
            await users.SaveChangesAsync(ct);
            return Results.Ok(new { revoked = true });
        });

        // Policies
        admin.MapGet("/policies", async (IPolicyRepository policies, CancellationToken ct) =>
            Results.Ok(await policies.ListAllOrderedAsync(ct)));

        admin.MapPost("/policies", async (PolicyUpsertRequest body, IPolicyRepository policies, CancellationToken ct) =>
        {
            var rule = new DomainPolicyRule
            {
                Name = LogSanitizer.Sanitize(body.Name, 128),
                Priority = body.Priority,
                TargetAdGroup = LogSanitizer.Sanitize(body.TargetAdGroup, 256),
                TargetOuDn = string.IsNullOrWhiteSpace(body.TargetOuDn) ? null : LogSanitizer.Sanitize(body.TargetOuDn, 512),
                RequireForLogon = body.RequireForLogon,
                RequireForUnlock = body.RequireForUnlock,
                RequireForRdp = body.RequireForRdp,
                RequireForUac = body.RequireForUac,
                AllowUnenrolledGrace = body.AllowUnenrolledGrace,
                BypassBreakGlass = body.BypassBreakGlass,
                FailBehavior = body.FailBehavior,
                IsEnabled = body.IsEnabled,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };
            await policies.AddAsync(rule, ct);
            await policies.SaveChangesAsync(ct);
            return Results.Created($"/api/v1/admin/policies/{rule.Id}", rule);
        });

        admin.MapPut("/policies/{id:guid}", async (Guid id, PolicyUpsertRequest body, IPolicyRepository policies, CancellationToken ct) =>
        {
            var rule = await policies.FindByIdAsync(id, ct);
            if (rule is null) return Results.NotFound();

            rule.Name = LogSanitizer.Sanitize(body.Name, 128);
            rule.Priority = body.Priority;
            rule.TargetAdGroup = LogSanitizer.Sanitize(body.TargetAdGroup, 256);
            rule.TargetOuDn = string.IsNullOrWhiteSpace(body.TargetOuDn) ? null : LogSanitizer.Sanitize(body.TargetOuDn, 512);
            rule.RequireForLogon = body.RequireForLogon;
            rule.RequireForUnlock = body.RequireForUnlock;
            rule.RequireForRdp = body.RequireForRdp;
            rule.RequireForUac = body.RequireForUac;
            rule.AllowUnenrolledGrace = body.AllowUnenrolledGrace;
            rule.BypassBreakGlass = body.BypassBreakGlass;
            rule.FailBehavior = body.FailBehavior;
            rule.IsEnabled = body.IsEnabled;
            rule.UpdatedAtUtc = DateTimeOffset.UtcNow;

            await policies.SaveChangesAsync(ct);
            return Results.Ok(rule);
        });

        // Machines
        admin.MapGet("/machines", async (IMachineRepository machines, CancellationToken ct) =>
        {
            var list = await machines.ListAllAsync(ct);
            return Results.Ok(list.Select(m => new
            {
                m.Id,
                m.Domain,
                m.MachineName,
                m.ClientCertThumbprint,
                m.ApiKeyPrefix,
                m.IsActive,
                m.AgentVersion,
                m.CreatedAtUtc,
                m.LastSeenAtUtc
            }));
        });

        admin.MapPost("/machines", async (RegisterMachineRequest body, MachineRegistrationService svc, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Domain) || string.IsNullOrWhiteSpace(body.MachineName))
                return Results.BadRequest(new { error = "Domain and MachineName are required." });

            var reg = await svc.RegisterOrRotateMachineAsync(body.Domain, body.MachineName, body.ClientCertThumbprint, ct);
            return Results.Ok(new
            {
                machineId = reg.MachineId,
                apiKeyPrefix = reg.ApiKeyPrefix,
                apiKeyPlaintext = reg.ApiKeyPlaintext,
                hmacSecretBase64 = reg.HmacSecretBase64
            });
        });

        admin.MapDelete("/machines/{id:guid}", async (Guid id, DomainGateDbContext db, CancellationToken ct) =>
        {
            var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (machine is null) return Results.NotFound();
            machine.IsActive = false;
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { revoked = true });
        });

        // Audit log
        admin.MapGet("/audit", async (string? username, string? machineName, string? outcome, int? limit, IAuditRepository audits, CancellationToken ct) =>
            Results.Ok(await audits.QueryRecentAsync(username, machineName, outcome, limit ?? 100, ct)));
    }
}
