using System.Security.Cryptography;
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
    private const int MaxAdminFailures = 5;
    private static readonly TimeSpan AdminLockoutDuration = TimeSpan.FromMinutes(15);

    public sealed record AdminLoginRequest(string Username, string Password);
    public sealed record AdminMfaVerifyRequest(string Code);
    public sealed record CreateAdminAccountRequest(string Username, string Password, string Role);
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
        bool IsEnabled,
        bool AllowLoginScreenEnrollment = false);
    public sealed record IssueLoginInviteRequest(int TtlHours = 24);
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
            var rl = rateLimiter.CheckAndConsume($"admin-login:{ip}", 10, TimeSpan.FromMinutes(1));
            if (!rl.Allowed)
                return Results.Problem("Too many login attempts.", statusCode: StatusCodes.Status429TooManyRequests);

            var normUser = LogSanitizer.NormalizeUsername(body.Username);
            var now = DateTimeOffset.UtcNow;
            var admin = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Username == normUser && a.IsActive, ct);

            if (admin is not null && admin.LockoutUntilUtc is not null && admin.LockoutUntilUtc > now)
            {
                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "AdminLogin", "LockedOut",
                    "ADMIN", normUser, "CONSOLE", ip, LogonScenario.Unknown, null, "Admin account is locked out."), ct);
                return Results.Problem("Account temporarily locked.", statusCode: StatusCodes.Status423Locked);
            }

            if (admin is null || !hasher.Verify(body.Password ?? string.Empty, admin.PasswordHash))
            {
                if (admin is not null)
                {
                    admin.FailedAttempts++;
                    if (admin.FailedAttempts >= MaxAdminFailures)
                    {
                        admin.LockoutUntilUtc = now.Add(AdminLockoutDuration);
                        admin.FailedAttempts = 0;
                    }
                    await db.SaveChangesAsync(ct);
                }

                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "AdminLogin", "Failed",
                    "ADMIN", normUser, "CONSOLE", ip, LogonScenario.Unknown, null, "Invalid admin credentials."), ct);
                return Results.Unauthorized();
            }

            admin.FailedAttempts = 0;
            admin.LockoutUntilUtc = null;
            await db.SaveChangesAsync(ct);

            // Admin MFA is mandatory: always establish a short-lived pre-MFA session first until TOTP is verified/enrolled.
            string preToken = sessions.CreateSession(admin.Id, admin.Username, admin.Role, mfaVerified: false);
            AppendSessionCookie(http, preToken, TimeSpan.FromMinutes(10));

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminLoginPassword", "PendingMfa",
                "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, null,
                admin.IsMfaEnrolled ? "Password verified; awaiting admin TOTP step-up." : "Password verified; admin TOTP enrollment required."), ct);

            return Results.Ok(new
            {
                username = admin.Username,
                role = admin.Role,
                mfaRequired = admin.IsMfaEnrolled,
                mfaEnrollmentRequired = !admin.IsMfaEnrolled
            });
        });

        app.MapPost("/api/v1/admin/logout", (HttpContext http, AdminSessionStore sessions) =>
        {
            if (http.Request.Cookies.TryGetValue(AdminSessionStore.CookieName, out var token))
                sessions.Revoke(token);

            http.Response.Cookies.Delete(AdminSessionStore.CookieName, new CookieOptions { Path = "/" });
            return Results.Ok(new { loggedOut = true });
        });

        // Pre-MFA / Onboarding endpoints (allow unverified sessions ONLY for me + MFA enroll/confirm/verify)
        var adminPreMfa = app.MapGroup("/api/v1/admin")
            .AddEndpointFilter(new AdminAuthEndpointFilter(requireMfaVerified: false));

        adminPreMfa.MapGet("/me", (HttpContext http, DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            return Results.Ok(new
            {
                username = session.Username,
                role = session.Role,
                mfaVerified = session.MfaVerified,
                expiresAtUtc = session.ExpiresAtUtc,
                defaultDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain),
                dnsDomainName = adOptions.DnsDomainName
            });
        });

        adminPreMfa.MapPost("/mfa/enroll", async (
            HttpContext http,
            DomainGateDbContext db,
            ITotpAlgorithm totp,
            ISecretProtector protector,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var admin = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Id == session.AdminId && a.IsActive, ct);
            if (admin is null) return Results.Unauthorized();
            if (admin.IsMfaEnrolled) return Results.BadRequest(new { error = "Admin MFA is already enrolled." });

            byte[] rawSecret = totp.GenerateSecret(20);
            try
            {
                string base32 = totp.EncodeBase32(rawSecret);
                var enc = protector.Encrypt(rawSecret);
                admin.EncryptedTotpSecretBase64 = enc.CiphertextBase64;
                admin.TotpNonceBase64 = enc.NonceBase64;
                admin.TotpTagBase64 = enc.TagBase64;
                await db.SaveChangesAsync(ct);

                string uri = $"otpauth://totp/DomainGate-Admin:{Uri.EscapeDataString(admin.Username)}?secret={base32}&issuer=DomainGate-Admin&algorithm=SHA1&digits=6&period=30";
                using var qrGen = new QRCodeGenerator();
                using var qrData = qrGen.CreateQrCode(uri, QRCodeGenerator.ECCLevel.M);
                var svgQr = new SvgQRCode(qrData).GetGraphic(5, "#111827", "#ffffff", drawQuietZones: true);
                var qrDataUri = "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svgQr));

                return Results.Ok(new { base32Secret = base32, otpAuthUri = uri, qrDataUri });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawSecret);
            }
        });

        adminPreMfa.MapPost("/mfa/confirm", async (
            AdminMfaVerifyRequest body,
            HttpContext http,
            DomainGateDbContext db,
            ITotpAlgorithm totp,
            ISecretProtector protector,
            AdminSessionStore sessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            return await VerifyAndUpgradeAdminMfaAsync(body.Code, isEnrollmentConfirm: true, http, db, totp, protector, sessions, audit, ct);
        });

        adminPreMfa.MapPost("/login/mfa", async (
            AdminMfaVerifyRequest body,
            HttpContext http,
            DomainGateDbContext db,
            ITotpAlgorithm totp,
            ISecretProtector protector,
            AdminSessionStore sessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            return await VerifyAndUpgradeAdminMfaAsync(body.Code, isEnrollmentConfirm: false, http, db, totp, protector, sessions, audit, ct);
        });

        // Privileged Admin Routes (MANDATORY MFA verified + CSRF + RBAC Role checks)
        var adminAnyRole = app.MapGroup("/api/v1/admin")
            .AddEndpointFilter(new AdminAuthEndpointFilter(requireMfaVerified: true))
            .AddEndpointFilter(new RequireAdminRoleFilter("SuperAdmin", "Operator", "Auditor"));

        var adminOperator = app.MapGroup("/api/v1/admin")
            .AddEndpointFilter(new AdminAuthEndpointFilter(requireMfaVerified: true))
            .AddEndpointFilter(new RequireAdminRoleFilter("SuperAdmin", "Operator"));

        var adminSuper = app.MapGroup("/api/v1/admin")
            .AddEndpointFilter(new AdminAuthEndpointFilter(requireMfaVerified: true))
            .AddEndpointFilter(new RequireAdminRoleFilter("SuperAdmin"));

        // Read-only views (SuperAdmin | Operator | Auditor)
        adminAnyRole.MapGet("/dashboard", async (
            IUserRepository users,
            IMachineRepository machines,
            IPolicyRepository policies,
            IAuditRepository audits,
            IPushChallengeRepository pushes,
            IPkinitCertificateIssuer pkinit,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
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
                directory = new
                {
                    defaultDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain),
                    dnsDomainName = adOptions.DnsDomainName
                },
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

        // Operator + SuperAdmin only (read-only Auditors cannot enumerate Active Directory; raw exception text is never returned)
        adminOperator.MapGet("/ad/users", async (
            string? q,
            int? limit,
            IActiveDirectoryService adService,
            IUserRepository users,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            string canonicalDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
            try
            {
                var adUsers = await adService.SearchUsersAsync(q, Math.Clamp(limit ?? 25, 1, 50), ct);
                var tracked = await users.ListAllAsync(ct);
                var trackedBySam = tracked
                    .Where(u => u.Domain.Equals(canonicalDomain, StringComparison.OrdinalIgnoreCase))
                    .ToDictionary(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase);

                var items = adUsers.Select(a =>
                {
                    trackedBySam.TryGetValue(a.SamAccountName, out var existing);
                    return new
                    {
                        domain = a.Domain,
                        samAccountName = a.SamAccountName,
                        userPrincipalName = a.UserPrincipalName,
                        displayName = a.DisplayName,
                        isEnabled = a.IsEnabled,
                        alreadyTracked = existing is not null,
                        userId = existing?.Id,
                        totpCount = existing?.TotpEnrollments.Count(t => t.IsActive && t.IsConfirmed) ?? 0,
                        isBreakGlass = existing?.IsBreakGlass ?? false
                    };
                });

                return Results.Ok(new
                {
                    domain = canonicalDomain,
                    dnsDomainName = adOptions.DnsDomainName,
                    adMode = adOptions.Mode,
                    users = items
                });
            }
            catch (Exception ex)
            {
                loggerFactory.CreateLogger("DomainGate.AdminAdSearch").LogWarning(ex, "Active Directory user search failed.");
                return Results.Json(new
                {
                    error = "Unable to query Active Directory. Check server logs for details.",
                    domain = canonicalDomain,
                    dnsDomainName = adOptions.DnsDomainName,
                    adMode = adOptions.Mode,
                    users = Array.Empty<object>()
                }, statusCode: StatusCodes.Status502BadGateway);
            }
        });

        adminAnyRole.MapGet("/users", async (IUserRepository users, CancellationToken ct) =>
        {
            var list = await users.ListAllAsync(ct);
            var now = DateTimeOffset.UtcNow;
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
                hasActiveLoginInvite = u.HasActiveLoginEnrollmentInvite(now),
                loginInviteExpiresAtUtc = u.HasActiveLoginEnrollmentInvite(now) ? u.LoginEnrollmentCodeExpiresAtUtc : null,
                totpEnrollments = u.TotpEnrollments.Where(t => t.IsActive).Select(t => new { t.Id, t.Label, t.IsConfirmed, t.CreatedAtUtc }),
                pushDevices = u.PushDevices.Where(d => d.IsActive).Select(d => new { d.Id, d.DeviceName, d.CreatedAtUtc, d.LastSeenAtUtc })
            }));
        });

        adminAnyRole.MapGet("/policies", async (IPolicyRepository policies, CancellationToken ct) =>
            Results.Ok(await policies.ListAllOrderedAsync(ct)));

        adminAnyRole.MapGet("/machines", async (IMachineRepository machines, CancellationToken ct) =>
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

        adminAnyRole.MapGet("/audit", async (string? username, string? machineName, string? outcome, int? limit, IAuditRepository audits, CancellationToken ct) =>
            Results.Ok(await audits.QueryRecentAsync(username, machineName, outcome, limit ?? 100, ct)));

        // Operator + SuperAdmin routes (user enrollment & endpoint registration)
        adminOperator.MapPost("/users", async (
            CreateUserRequest body,
            HttpContext http,
            EnrollmentService enrollment,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.SamAccountName))
                return Results.BadRequest(new { error = "SamAccountName is required." });

            string canonicalDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
            if (!string.IsNullOrWhiteSpace(body.Domain) && !adOptions.IsManagedDomain(body.Domain))
                return Results.BadRequest(new { error = $"Domain must match the configured Active Directory domain '{canonicalDomain}'." });

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            if (body.IsBreakGlass && !session.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
                return Results.Problem("Only SuperAdmin may assign Break-Glass exemptions.", statusCode: StatusCodes.Status403Forbidden);

            var adUser = await adService.ResolveUserAsync(canonicalDomain, body.SamAccountName.Trim(), ct);
            if (adUser is null)
                return Results.BadRequest(new { error = $"User '{canonicalDomain}\\{LogSanitizer.NormalizeUsername(body.SamAccountName)}' was not found in Active Directory." });

            string resolvedDisplay = !string.IsNullOrWhiteSpace(body.DisplayName) ? body.DisplayName : adUser.DisplayName;
            var user = await enrollment.EnsureUserAsync(canonicalDomain, adUser.SamAccountName, resolvedDisplay, body.IsBreakGlass, ct, adUser.UserPrincipalName);
            return Results.Created($"/api/v1/admin/users/{user.Id}", new { user.Id, user.Domain, user.SamAccountName, user.DisplayName, user.IsBreakGlass });
        });

        adminOperator.MapPatch("/users/{id:guid}", async (Guid id, UpdateUserRequest body, HttpContext http, IUserRepository users, CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            if (body.IsBreakGlass.HasValue && !session.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
                return Results.Problem("Only SuperAdmin may modify Break-Glass exemptions.", statusCode: StatusCodes.Status403Forbidden);

            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            if (body.IsBreakGlass.HasValue) user.IsBreakGlass = body.IsBreakGlass.Value;
            if (body.IsDisabled.HasValue) user.IsDisabled = body.IsDisabled.Value;
            if (body.UnlockAccount == true) { user.FailedAttempts = 0; user.LockoutUntilUtc = null; }
            if (body.PreferredCompletionMode.HasValue) user.PreferredCompletionMode = body.PreferredCompletionMode.Value;

            await users.SaveChangesAsync(ct);
            return Results.Ok(new { user.Id, user.IsBreakGlass, user.IsDisabled, user.LockoutUntilUtc });
        });

        adminOperator.MapPost("/users/{id:guid}/totp", async (Guid id, BeginTotpRequest body, EnrollmentService enrollment, CancellationToken ct) =>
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
            catch (KeyNotFoundException) { return Results.NotFound(); }
        });

        adminOperator.MapPost("/users/{id:guid}/totp/{enrollmentId:guid}/confirm", async (Guid id, Guid enrollmentId, ConfirmTotpRequest body, EnrollmentService enrollment, CancellationToken ct) =>
        {
            bool ok = await enrollment.ConfirmTotpEnrollmentAsync(id, enrollmentId, body.Code ?? string.Empty, ct);
            return ok ? Results.Ok(new { confirmed = true }) : Results.BadRequest(new { confirmed = false, error = "Invalid TOTP verification code." });
        });

        adminOperator.MapDelete("/users/{id:guid}/totp/{enrollmentId:guid}", async (Guid id, Guid enrollmentId, IUserRepository users, CancellationToken ct) =>
        {
            var user = await users.FindByIdAsync(id, ct);
            var item = user?.TotpEnrollments.FirstOrDefault(e => e.Id == enrollmentId);
            if (item is null) return Results.NotFound();
            item.IsActive = false;
            await users.SaveChangesAsync(ct);
            return Results.Ok(new { revoked = true });
        });

        adminOperator.MapPost("/users/{id:guid}/login-enrollment-invite", async (Guid id, IssueLoginInviteRequest? body, HttpContext http, EnrollmentService enrollment, CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            try
            {
                var invite = await enrollment.IssueLoginEnrollmentInviteAsync(id, body?.TtlHours ?? 24, session.Username, ct);
                return Results.Ok(new { inviteCode = invite.InviteCode, expiresAtUtc = invite.ExpiresAtUtc });
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });

        adminOperator.MapDelete("/users/{id:guid}/login-enrollment-invite", async (Guid id, HttpContext http, EnrollmentService enrollment, CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            bool ok = await enrollment.RevokeLoginEnrollmentInviteAsync(id, session.Username, ct);
            return ok ? Results.Ok(new { revoked = true }) : Results.NotFound();
        });

        adminOperator.MapPost("/users/{id:guid}/recovery-codes", async (Guid id, EnrollmentService enrollment, CancellationToken ct) =>
        {
            try
            {
                var codes = await enrollment.GenerateRecoveryCodesAsync(id, 10, ct);
                return Results.Ok(new { codes });
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        });

        adminOperator.MapPost("/users/{id:guid}/push-devices", async (Guid id, RegisterPushDeviceRequest body, EnrollmentService enrollment, CancellationToken ct) =>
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
            catch (KeyNotFoundException) { return Results.NotFound(); }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        adminOperator.MapDelete("/users/{id:guid}/push-devices/{deviceId:guid}", async (Guid id, Guid deviceId, IUserRepository users, CancellationToken ct) =>
        {
            var user = await users.FindByIdAsync(id, ct);
            var dev = user?.PushDevices.FirstOrDefault(d => d.Id == deviceId);
            if (dev is null) return Results.NotFound();
            dev.IsActive = false;
            await users.SaveChangesAsync(ct);
            return Results.Ok(new { revoked = true });
        });

        adminOperator.MapPost("/machines", async (
            RegisterMachineRequest body,
            MachineRegistrationService svc,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.MachineName))
                return Results.BadRequest(new { error = "MachineName is required." });

            string canonicalDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
            if (!string.IsNullOrWhiteSpace(body.Domain) && !adOptions.IsManagedDomain(body.Domain))
                return Results.BadRequest(new { error = $"Domain must match the configured Active Directory domain '{canonicalDomain}'." });

            var reg = await svc.RegisterOrRotateMachineAsync(canonicalDomain, body.MachineName, body.ClientCertThumbprint, ct);
            return Results.Ok(new
            {
                machineId = reg.MachineId,
                apiKeyPrefix = reg.ApiKeyPrefix,
                apiKeyPlaintext = reg.ApiKeyPlaintext,
                hmacSecretBase64 = reg.HmacSecretBase64
            });
        });

        // SuperAdmin-only routes (domain policies, machine revocation, admin accounts)
        adminSuper.MapPost("/policies", async (PolicyUpsertRequest body, IPolicyRepository policies, CancellationToken ct) =>
        {
            string rawGroup = LogSanitizer.Sanitize(body.TargetAdGroup, 256);
            if (!PolicyEngine.IsValidGroupTarget(rawGroup))
            {
                return Results.BadRequest(new
                {
                    error = "TargetAdGroup must be '*', an AD security group SID (S-1-5-...), or a full Distinguished Name (CN=...,OU=...,DC=...). Bare group names are rejected to prevent OU group-name spoofing."
                });
            }

            string normalizedGroup = PolicyEngine.NormalizeGroupTarget(rawGroup);
            string? normalizedOu = string.IsNullOrWhiteSpace(body.TargetOuDn)
                ? null
                : PolicyEngine.NormalizeDistinguishedName(LogSanitizer.Sanitize(body.TargetOuDn, 512));

            var rule = new DomainPolicyRule
            {
                Name = LogSanitizer.Sanitize(body.Name, 128),
                Priority = body.Priority,
                TargetAdGroup = normalizedGroup,
                TargetOuDn = normalizedOu,
                RequireForLogon = body.RequireForLogon,
                RequireForUnlock = body.RequireForUnlock,
                RequireForRdp = body.RequireForRdp,
                RequireForUac = body.RequireForUac,
                AllowUnenrolledGrace = body.AllowUnenrolledGrace,
                AllowLoginScreenEnrollment = body.AllowLoginScreenEnrollment,
                BypassBreakGlass = body.BypassBreakGlass,
                FailBehavior = body.FailBehavior,
                IsEnabled = body.IsEnabled,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };
            await policies.AddAsync(rule, ct);
            await policies.SaveChangesAsync(ct);
            return Results.Created($"/api/v1/admin/policies/{rule.Id}", rule);
        });

        adminSuper.MapPut("/policies/{id:guid}", async (Guid id, PolicyUpsertRequest body, IPolicyRepository policies, CancellationToken ct) =>
        {
            string rawGroup = LogSanitizer.Sanitize(body.TargetAdGroup, 256);
            if (!PolicyEngine.IsValidGroupTarget(rawGroup))
            {
                return Results.BadRequest(new
                {
                    error = "TargetAdGroup must be '*', an AD security group SID (S-1-5-...), or a full Distinguished Name (CN=...,OU=...,DC=...). Bare group names are rejected to prevent OU group-name spoofing."
                });
            }

            var rule = await policies.FindByIdAsync(id, ct);
            if (rule is null) return Results.NotFound();

            rule.Name = LogSanitizer.Sanitize(body.Name, 128);
            rule.Priority = body.Priority;
            rule.TargetAdGroup = PolicyEngine.NormalizeGroupTarget(rawGroup);
            rule.TargetOuDn = string.IsNullOrWhiteSpace(body.TargetOuDn)
                ? null
                : PolicyEngine.NormalizeDistinguishedName(LogSanitizer.Sanitize(body.TargetOuDn, 512));
            rule.RequireForLogon = body.RequireForLogon;
            rule.RequireForUnlock = body.RequireForUnlock;
            rule.RequireForRdp = body.RequireForRdp;
            rule.RequireForUac = body.RequireForUac;
            rule.AllowUnenrolledGrace = body.AllowUnenrolledGrace;
            rule.AllowLoginScreenEnrollment = body.AllowLoginScreenEnrollment;
            rule.BypassBreakGlass = body.BypassBreakGlass;
            rule.FailBehavior = body.FailBehavior;
            rule.IsEnabled = body.IsEnabled;
            rule.UpdatedAtUtc = DateTimeOffset.UtcNow;

            await policies.SaveChangesAsync(ct);
            return Results.Ok(rule);
        });

        adminSuper.MapDelete("/machines/{id:guid}", async (Guid id, DomainGateDbContext db, CancellationToken ct) =>
        {
            var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (machine is null) return Results.NotFound();
            machine.IsActive = false;
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { revoked = true });
        });

        adminSuper.MapPost("/accounts", async (CreateAdminAccountRequest body, DomainGateDbContext db, IPasswordHasher hasher, CancellationToken ct) =>
        {
            var role = body.Role?.Trim();
            if (role is not ("SuperAdmin" or "Operator" or "Auditor"))
                return Results.BadRequest(new { error = "Role must be SuperAdmin, Operator, or Auditor." });

            if (string.IsNullOrWhiteSpace(body.Username) || string.IsNullOrWhiteSpace(body.Password) || body.Password.Length < 12)
                return Results.BadRequest(new { error = "Username and password (minimum 12 characters) are required." });

            var normUser = LogSanitizer.NormalizeUsername(body.Username);
            if (await db.AdminAccounts.AnyAsync(a => a.Username == normUser, ct))
                return Results.Conflict(new { error = "Admin account already exists." });

            var acct = new AdminAccount
            {
                Username = normUser,
                PasswordHash = hasher.Hash(body.Password),
                Role = role,
                IsActive = true
            };
            db.AdminAccounts.Add(acct);
            await db.SaveChangesAsync(ct);
            return Results.Created($"/api/v1/admin/accounts/{acct.Id}", new { acct.Id, acct.Username, acct.Role });
        });
    }

    private static async Task<IResult> VerifyAndUpgradeAdminMfaAsync(
        string? code,
        bool isEnrollmentConfirm,
        HttpContext http,
        DomainGateDbContext db,
        ITotpAlgorithm totp,
        ISecretProtector protector,
        AdminSessionStore sessions,
        IAuditLogger audit,
        CancellationToken ct)
    {
        var session = (AdminSessionInfo)http.Items["AdminSession"]!;
        var oldToken = (string)http.Items["AdminSessionToken"]!;
        var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        var admin = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Id == session.AdminId && a.IsActive, ct);
        if (admin is null) return Results.Unauthorized();
        if (admin.LockoutUntilUtc is not null && admin.LockoutUntilUtc > now)
            return Results.Problem("Account temporarily locked.", statusCode: StatusCodes.Status423Locked);

        if (!isEnrollmentConfirm && !admin.IsMfaEnrolled)
            return Results.BadRequest(new { error = "Admin MFA enrollment is required before step-up login." });

        if (string.IsNullOrWhiteSpace(admin.EncryptedTotpSecretBase64) ||
            string.IsNullOrWhiteSpace(admin.TotpNonceBase64) ||
            string.IsNullOrWhiteSpace(admin.TotpTagBase64))
        {
            return Results.BadRequest(new { error = "No pending admin TOTP secret found. Call /mfa/enroll first." });
        }

        byte[] secret = protector.Decrypt(new EncryptedPayload(
            admin.EncryptedTotpSecretBase64, admin.TotpNonceBase64, admin.TotpTagBase64));

        bool verified;
        long matchedStep;
        try
        {
            verified = totp.TryVerify(secret, code ?? string.Empty, now, admin.TotpLastUsedTimeStep, out matchedStep);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }

        if (!verified)
        {
            admin.FailedAttempts++;
            if (admin.FailedAttempts >= MaxAdminFailures)
            {
                admin.LockoutUntilUtc = now.Add(AdminLockoutDuration);
                admin.FailedAttempts = 0;
            }
            await db.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminMfa", "Failed",
                "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, "Totp", "Invalid admin TOTP code."), ct);
            return Results.Unauthorized();
        }

        admin.IsMfaEnrolled = true;
        admin.TotpLastUsedTimeStep = matchedStep;
        admin.FailedAttempts = 0;
        admin.LockoutUntilUtc = null;
        admin.LastLoginAtUtc = now;
        await db.SaveChangesAsync(ct);

        string? upgraded = sessions.UpgradeToMfaVerified(oldToken);
        if (upgraded is null) return Results.Unauthorized();
        AppendSessionCookie(http, upgraded, TimeSpan.FromHours(8));

        await audit.WriteAsync(new AuditEventEntry(
            http.Items["CorrelationId"]?.ToString() ?? "-", "AdminMfa", "Succeeded",
            "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, "Totp",
            isEnrollmentConfirm ? "Admin MFA enrolled and session upgraded." : "Admin MFA step-up succeeded."), ct);

        return Results.Ok(new { username = admin.Username, role = admin.Role, mfaVerified = true });
    }

    private static void AppendSessionCookie(HttpContext http, string token, TimeSpan maxAge)
    {
        http.Response.Cookies.Append(AdminSessionStore.CookieName, token, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = http.Request.IsHttps,
            Path = "/",
            MaxAge = maxAge
        });
    }
}
