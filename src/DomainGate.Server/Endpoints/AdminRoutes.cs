using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Security;
using DomainGate.Infrastructure.Services;
using DomainGate.Relay.Protocol;
using DomainGate.Server.Relay;
using DomainGate.Server.Security;
using Microsoft.EntityFrameworkCore;
using QRCoder;

namespace DomainGate.Server.Endpoints;

public static class AdminRoutes
{
    private const int MaxAdminFailures = 5;
    private static readonly TimeSpan AdminLockoutDuration = TimeSpan.FromMinutes(15);
    private static string? _dummyPasswordHash;

    public sealed record AdminLoginRequest(string Username, string Password);
    public sealed record AdminMfaVerifyRequest(string Code);
    public sealed record ChangeMyPasswordRequest(string CurrentPassword, string NewPassword);
    public sealed record CreateAdminAccountRequest(string Username, string Password, string Role);
    public sealed record UpdateAdminAccountRequest(string? Role, bool? IsActive, bool? UnlockAccount);
    public sealed record CreateUserRequest(string Domain, string SamAccountName, string? DisplayName, bool IsBreakGlass);
    public sealed record UpdateUserRequest(bool? IsBreakGlass, bool? IsDisabled, bool? UnlockAccount, AuthCompletionMode? PreferredCompletionMode, string? Reason = null);
    public sealed record BeginTotpRequest(string? Label);
    public sealed record ConfirmTotpRequest(string Code);
    public sealed record RegisterPushDeviceRequest(string DeviceName, string PublicKeySpkiPem);
    public sealed record RevokeAllWebAppDevicesRequest(string Reason);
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
        bool AllowLoginScreenEnrollment = false,
        int TrustedMachineWindowMinutes = 0,
        bool TrustedWindowIncludeLogon = false,
        bool RequirePushNumberMatching = true,
        bool AllowWebAppAuthenticators = false,
        bool AllowPrivilegedWebAppAuthenticators = false);
    public sealed record IssueLoginInviteRequest(int TtlHours = 24);
    public sealed record IssuePushPairingCodeRequest(int ValidMinutes = 15);
    public sealed record TemporaryBypassRequest(int DurationMinutes = 30, int? MaxUses = 1, string Reason = "");
    public sealed record BulkOnboardGroupRequest(string GroupNameOrDn, int TtlHours = 24);
    public sealed record RegisterMachineRequest(string Domain, string MachineName, string? ClientCertThumbprint);
    public sealed record TestPolicyRequest(string? Domain, string Username, string? MachineName, LogonScenario Scenario = LogonScenario.InteractiveLogon);

    public static void MapAdminRoutes(this WebApplication app)
    {
        app.MapPost("/api/v1/admin/login", async (
            AdminLoginRequest body,
            HttpContext http,
            DomainGateDbContext db,
            IUserRepository users,
            IPasswordHasher hasher,
            AdminSessionStore sessions,
            IRateLimiter rateLimiter,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            DomainGate.Infrastructure.ActiveDirectory.AdAdminAuthOptions adAdminAuth,
            IDomainCanonicalizer domainCanonicalizer,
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

            bool passwordOk = false;

            // Path A: AD-backed Admin Console authentication with AD-group role mapping (re-evaluates AD group membership on every login)
            if (adAdminAuth.Enabled && (admin is null || admin.AuthSource == "ActiveDirectory"))
            {
                string adDomain = adOptions.DefaultDomain;
                string adSam = normUser;
                int slash = normUser.IndexOf('\\');
                if (slash > 0 && slash < normUser.Length - 1)
                {
                    adDomain = normUser[..slash].ToUpperInvariant();
                    adSam = normUser[(slash + 1)..];
                }

                bool adCredOk = await adService.ValidateCredentialsAsync(adDomain, adSam, body.Password ?? string.Empty, ct);
                // Always perform ResolveUserAsync even when adCredOk is false to avoid a timing oracle
                // between "valid AD password with no admin role" and "invalid AD password".
                var adUser = await adService.ResolveUserAsync(adDomain, adSam, ct);
                if (adCredOk)
                {
                    string? mappedRole = adUser is not null && adUser.IsEnabled
                        ? ResolveAdAdminRole(adUser, adAdminAuth)
                        : null;

                    if (mappedRole is not null)
                    {
                        if (admin is null || !admin.IsMfaEnrolled)
                        {
                            // SECURITY: Never allow password-only first-time (or post-revocation) admin TOTP enrollment (anti-TOFU).
                            // Require an already-confirmed DomainGate user TOTP (reused as the admin second factor)
                            // or prior provisioning by an existing SuperAdmin.
                            string canonicalAdDomain = domainCanonicalizer.Canonicalize(adDomain);
                            var dgUser = await users.FindByDomainUserAsync(canonicalAdDomain, adSam, ct);
                            var confirmedTotp = dgUser?.TotpEnrollments.FirstOrDefault(t => t.IsActive && t.IsConfirmed);
                            if (confirmedTotp is null)
                            {
                                await audit.WriteAsync(new AuditEventEntry(
                                    http.Items["CorrelationId"]?.ToString() ?? "-", "AdminLogin", "DeniedNoMfa",
                                    "ADMIN", normUser, "CONSOLE", ip, LogonScenario.Unknown, null,
                                    "Blocked AD admin login: no confirmed DomainGate user TOTP enrolled (anti-TOFU)."), ct);
                                return Results.Problem(
                                    "AD administrator accounts must already have a confirmed DomainGate 2FA authenticator enrolled before signing in to the Admin Console.",
                                    statusCode: StatusCodes.Status403Forbidden);
                            }

                            if (admin is null)
                            {
                                admin = new AdminAccount
                                {
                                    Username = normUser,
                                    PasswordHash = "AD_MANAGED",
                                    Role = mappedRole,
                                    AuthSource = "ActiveDirectory",
                                    IsActive = true,
                                    IsMfaEnrolled = true,
                                    EncryptedTotpSecretBase64 = confirmedTotp.EncryptedSecretBase64,
                                    TotpNonceBase64 = confirmedTotp.NonceBase64,
                                    TotpTagBase64 = confirmedTotp.TagBase64,
                                    TotpKeyVersion = confirmedTotp.KeyVersion,
                                    TotpLastUsedTimeStep = confirmedTotp.LastUsedTimeStep
                                };
                                db.AdminAccounts.Add(admin);
                            }
                            else
                            {
                                admin.Role = mappedRole;
                                admin.IsMfaEnrolled = true;
                                admin.EncryptedTotpSecretBase64 = confirmedTotp.EncryptedSecretBase64;
                                admin.TotpNonceBase64 = confirmedTotp.NonceBase64;
                                admin.TotpTagBase64 = confirmedTotp.TagBase64;
                                admin.TotpKeyVersion = confirmedTotp.KeyVersion;
                                admin.TotpLastUsedTimeStep = Math.Max(admin.TotpLastUsedTimeStep, confirmedTotp.LastUsedTimeStep);
                            }
                            await db.SaveChangesAsync(ct);
                        }
                        else if (!admin.Role.Equals(mappedRole, StringComparison.OrdinalIgnoreCase))
                        {
                            admin.Role = mappedRole;
                            await db.SaveChangesAsync(ct);
                        }
                        passwordOk = true;
                    }
                }
            }

            // Path B: Local break-glass / local AdminAccount password verification (constant-time Argon2id guard)
            if (!passwordOk)
            {
                string dummyHash = _dummyPasswordHash ??= hasher.Hash("DomainGate-Dummy-Timing-Guard-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
                passwordOk = admin is not null && admin.AuthSource == "Local"
                    ? hasher.Verify(body.Password ?? string.Empty, admin.PasswordHash)
                    : hasher.Verify(body.Password ?? string.Empty, dummyHash) && false;
            }

            if (admin is null || !passwordOk)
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

        adminPreMfa.MapGet("/me", async (
            HttpContext http,
            DomainGateDbContext db,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var admin = await db.AdminAccounts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == session.AdminId, ct);
            return Results.Ok(new
            {
                username = session.Username,
                role = session.Role,
                authSource = admin?.AuthSource ?? "Local",
                mustChangePassword = admin?.MustChangePassword ?? false,
                mfaVerified = session.MfaVerified,
                expiresAtUtc = session.ExpiresAtUtc,
                defaultDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain),
                dnsDomainName = adOptions.DnsDomainName,
                serverVersion = DomainGate.Core.DomainGateVersion.Current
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
                admin.TotpKeyVersion = enc.KeyVersion;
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

        // Any MFA-verified local admin can change their own password (also clears bootstrap MustChangePassword flag).
        adminAnyRole.MapPost("/me/change-password", async (
            ChangeMyPasswordRequest body,
            HttpContext http,
            DomainGateDbContext db,
            IPasswordHasher hasher,
            AdminSessionStore sessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var ip = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var admin = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Id == session.AdminId && a.IsActive, ct);
            if (admin is null) return Results.Unauthorized();
            if (!string.Equals(admin.AuthSource, "Local", StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new { error = "Active Directory administrator passwords must be changed in Active Directory." });

            if (string.IsNullOrWhiteSpace(body.CurrentPassword) || !hasher.Verify(body.CurrentPassword, admin.PasswordHash))
                return Results.BadRequest(new { error = "Current password is incorrect." });

            if (string.IsNullOrWhiteSpace(body.NewPassword) || body.NewPassword.Length < 12)
                return Results.BadRequest(new { error = "New password must be at least 12 characters." });

            if (string.Equals(body.CurrentPassword, body.NewPassword, StringComparison.Ordinal))
                return Results.BadRequest(new { error = "New password must differ from the current password." });

            admin.PasswordHash = hasher.Hash(body.NewPassword);
            admin.MustChangePassword = false;
            await db.SaveChangesAsync(ct);

            // Revoke all other active sessions for this admin and rotate the caller's session token.
            sessions.RevokeAllForAdmin(admin.Id);
            string rotatedToken = sessions.CreateSession(admin.Id, admin.Username, admin.Role, mfaVerified: true);
            AppendSessionCookie(http, rotatedToken, TimeSpan.FromHours(8));

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminPasswordChanged", "Succeeded",
                "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, null,
                $"Admin '{admin.Username}' changed their console password (other sessions revoked)."), ct);

            return Results.Ok(new { changed = true, mustChangePassword = false });
        });

        // Read-only views (SuperAdmin | Operator | Auditor)
        adminAnyRole.MapGet("/dashboard", async (
            IUserRepository users,
            IMachineRepository machines,
            IPolicyRepository policies,
            IAuditRepository audits,
            IPushChallengeRepository pushes,
            IPkinitCertificateIssuer pkinit,
            DomainGateDbContext db,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IConfiguration config,
            RelayConnectorHostedService relayConnector,
            DomainGateSecurityOptions securityOpts,
            CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            var allUsers = await users.ListAllAsync(ct);
            var allMachines = await machines.ListAllAsync(ct);
            var allPolicies = await policies.ListAllOrderedAsync(ct);
            var stats = await audits.GetLast24hStatsAsync(now, ct);
            var recentAudit = await audits.QueryRecentAsync(null, null, null, 25, ct);
            var recentPush = await pushes.ListRecentAsync(10, ct);

            int enrolledCount = allUsers.Count(u => u.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) || u.PushDevices.Any(d => d.IsActive));
            int enrollmentPct = allUsers.Count == 0 ? 0 : (int)Math.Round(enrolledCount * 100.0 / allUsers.Count);
            var silentThreshold = now.AddHours(-24);
            var silentMachines = allMachines
                .Where(m => m.IsActive && m.ApprovalStatus == "Approved" && (m.LastSeenAtUtc is null || m.LastSeenAtUtc < silentThreshold))
                .OrderBy(m => m.LastSeenAtUtc ?? DateTimeOffset.MinValue)
                .Take(25)
                .Select(m => new { m.Id, m.Domain, m.MachineName, m.LastSeenAtUtc, m.CreatedAtUtc })
                .ToList();

            var lockedUsers = allUsers
                .Where(u => u.LockoutUntilUtc is not null && u.LockoutUntilUtc > now)
                .Select(u => new
                {
                    id = u.Id,
                    kind = "User",
                    account = $"{u.Domain}\\{u.SamAccountName}",
                    lockoutUntilUtc = u.LockoutUntilUtc,
                    remainingSeconds = Math.Max(1, (int)Math.Ceiling((u.LockoutUntilUtc!.Value - now).TotalSeconds))
                });

            var lockedAdmins = (await db.AdminAccounts.AsNoTracking()
                .Where(a => a.LockoutUntilUtc != null && a.LockoutUntilUtc > now)
                .ToListAsync(ct))
                .Select(a => new
                {
                    id = a.Id,
                    kind = "Admin",
                    account = a.Username,
                    lockoutUntilUtc = a.LockoutUntilUtc,
                    remainingSeconds = Math.Max(1, (int)Math.Ceiling((a.LockoutUntilUtc!.Value - now).TotalSeconds))
                });

            var serverVer = DomainGate.Core.DomainGateVersion.Current;
            var expectedAgentVer = DomainGate.Core.DomainGateVersion.ResolveMinimumAgentVersion(config["DomainGate:MinimumAgentVersion"]);
            int outdatedMachinesCount = allMachines.Count(m =>
                m.IsActive && m.ApprovalStatus == "Approved" &&
                DomainGate.Core.DomainGateVersion.IsAgentOutdated(m.AgentVersion, expectedAgentVer));

            var pendingPwaDevices = allUsers
                .SelectMany(u => u.PushDevices
                    .Where(d => string.Equals(d.ApprovalStatus, "Pending", StringComparison.OrdinalIgnoreCase))
                    .Select(d => new
                    {
                        id = d.Id,
                        userId = u.Id,
                        account = $"{u.Domain}\\{u.SamAccountName}",
                        deviceName = d.DeviceName,
                        platform = d.Platform,
                        signingKeyFingerprint = !string.IsNullOrWhiteSpace(d.SigningKeyFingerprint)
                            ? d.SigningKeyFingerprint
                            : SafeComputeDeviceKeyFingerprint(d.PublicKeySpkiPem),
                        createdAtUtc = d.CreatedAtUtc
                    }))
                .OrderByDescending(x => x.createdAtUtc)
                .ToList();

            return Results.Ok(new
            {
                systemHealth = new
                {
                    serverVersion = serverVer,
                    databaseProvider = DatabaseSchemaUpgrader.DetectProvider(db).ToString(),
                    schemaStatus = "Verified",
                    adMode = adOptions.Mode,
                    adDomain = $"{LogSanitizer.NormalizeDomain(adOptions.DefaultDomain)} ({adOptions.DnsDomainName})",
                    serverUtc = now,
                    expectedAgentVersion = expectedAgentVer,
                    outdatedMachinesCount
                },
                security = new
                {
                    allowPrivilegedWebAppAuthenticators = securityOpts.AllowPrivilegedWebAppAuthenticators,
                    pwaHostedSeparately = securityOpts.PwaHostedSeparately
                },
                relay = relayConnector.GetStatusSnapshot(),
                directory = new
                {
                    defaultDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain),
                    dnsDomainName = adOptions.DnsDomainName
                },
                metrics = new
                {
                    totalUsers = allUsers.Count,
                    enrolledUsers = enrolledCount,
                    unenrolledUsers = Math.Max(0, allUsers.Count - enrolledCount),
                    enrollmentPercent = enrollmentPct,
                    activeInvites = allUsers.Count(u => u.HasActiveLoginEnrollmentInvite(now)),
                    activeBypasses = allUsers.Count(u => u.HasActiveTemporaryBypass(now)),
                    breakGlassUsers = allUsers.Count(u => u.IsBreakGlass),
                    activeWebAppDevices = allUsers.Sum(u => u.PushDevices.Count(d => d.IsActive && d.IsWebAppAuthenticator)),
                    pendingPushDeviceApprovals = pendingPwaDevices.Count,
                    activeMachines = allMachines.Count(m => m.IsActive),
                    pendingMachineApprovals = allMachines.Count(m => m.ApprovalStatus == "Pending"),
                    silentMachineCount = silentMachines.Count,
                    enabledPolicies = allPolicies.Count(p => p.IsEnabled),
                    authTotal24h = stats.Total24h,
                    authSucceeded24h = stats.Succeeded24h,
                    authFailed24h = stats.Failed24h,
                    pushApproved24h = stats.PushApproved24h,
                    pkinitEnabled = pkinit.IsConfigured
                },
                silentMachines,
                pendingPushDeviceApprovals = pendingPwaDevices,
                lockedAccounts = lockedUsers.Concat(lockedAdmins).OrderByDescending(x => x.remainingSeconds).ToList(),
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

        adminAnyRole.MapGet("/users", async (
            string? q,
            string? filter,
            int? page,
            int? pageSize,
            HttpContext http,
            IUserRepository users,
            CancellationToken ct) =>
        {
            var list = await users.ListAllAsync(ct);
            var now = DateTimeOffset.UtcNow;
            IEnumerable<UserAccount> filtered = list;
            if (!string.IsNullOrWhiteSpace(q))
            {
                string term = q.Trim();
                filtered = filtered.Where(u =>
                    u.SamAccountName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    u.DisplayName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    u.Domain.Contains(term, StringComparison.OrdinalIgnoreCase));
            }
            if (!string.IsNullOrWhiteSpace(filter))
            {
                filtered = filter.Trim().ToLowerInvariant() switch
                {
                    "not-enrolled" => filtered.Where(u => !u.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) && !u.PushDevices.Any(d => d.IsActive)),
                    "locked-out" => filtered.Where(u => u.LockoutUntilUtc is not null && u.LockoutUntilUtc > now),
                    "break-glass" => filtered.Where(u => u.IsBreakGlass),
                    "bypass-active" => filtered.Where(u => u.HasActiveTemporaryBypass(now)),
                    _ => filtered
                };
            }
            var materialized = filtered.ToList();
            http.Response.Headers["X-Total-Count"] = materialized.Count.ToString();
            if (page.HasValue || pageSize.HasValue)
            {
                int p = Math.Max(1, page ?? 1);
                int ps = Math.Clamp(pageSize ?? 25, 1, 200);
                materialized = materialized.Skip((p - 1) * ps).Take(ps).ToList();
            }
            return Results.Ok(materialized.Select(u => new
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
                pushDevices = u.PushDevices.Where(d => d.IsActive || d.ApprovalStatus == "Pending").Select(d => new
                {
                    d.Id,
                    d.DeviceName,
                    d.Platform,
                    d.ApprovalStatus,
                    d.IsActive,
                    signingKeyFingerprint = !string.IsNullOrWhiteSpace(d.SigningKeyFingerprint) ? d.SigningKeyFingerprint : SafeComputeDeviceKeyFingerprint(d.PublicKeySpkiPem),
                    d.ApprovedByAdmin,
                    d.ApprovedAtUtc,
                    d.CreatedAtUtc,
                    d.LastSeenAtUtc
                }),
                hasActivePushPairingCode = u.HasActivePushPairingCode(now),
                pushPairingCodeExpiresAtUtc = u.HasActivePushPairingCode(now) ? u.PushPairingCodeExpiresAtUtc : null,
                hasActiveTemporaryBypass = u.HasActiveTemporaryBypass(now),
                temporaryBypassUntilUtc = u.HasActiveTemporaryBypass(now) ? u.TemporaryBypassUntilUtc : null,
                temporaryBypassRemainingUses = u.HasActiveTemporaryBypass(now) ? u.TemporaryBypassRemainingUses : null
            }));
        });

        adminAnyRole.MapGet("/users/{id:guid}", async (Guid id, IUserRepository users, IAuditRepository audits, CancellationToken ct) =>
        {
            var u = await users.FindByIdAsync(id, ct);
            if (u is null) return Results.NotFound();
            var now = DateTimeOffset.UtcNow;
            var recent = await audits.QueryRecentAsync(u.SamAccountName, null, null, 20, ct);
            return Results.Ok(new
            {
                u.Id,
                u.Domain,
                u.SamAccountName,
                u.DisplayName,
                u.IsBreakGlass,
                u.IsDisabled,
                u.FailedAttempts,
                u.LockoutCount,
                u.LockoutUntilUtc,
                preferredCompletionMode = u.PreferredCompletionMode.ToString(),
                u.CreatedAtUtc,
                u.LastAuthenticatedAtUtc,
                totpCount = u.TotpEnrollments.Count(t => t.IsActive && t.IsConfirmed),
                pendingTotpCount = u.TotpEnrollments.Count(t => t.IsActive && !t.IsConfirmed),
                pushDeviceCount = u.PushDevices.Count(d => d.IsActive),
                unusedRecoveryCodes = u.RecoveryCodes.Count(r => !r.IsUsed),
                hasActiveLoginInvite = u.HasActiveLoginEnrollmentInvite(now),
                loginInviteExpiresAtUtc = u.HasActiveLoginEnrollmentInvite(now) ? u.LoginEnrollmentCodeExpiresAtUtc : null,
                hasActivePushPairingCode = u.HasActivePushPairingCode(now),
                pushPairingCodeExpiresAtUtc = u.HasActivePushPairingCode(now) ? u.PushPairingCodeExpiresAtUtc : null,
                hasActiveTemporaryBypass = u.HasActiveTemporaryBypass(now),
                temporaryBypassUntilUtc = u.HasActiveTemporaryBypass(now) ? u.TemporaryBypassUntilUtc : null,
                temporaryBypassRemainingUses = u.HasActiveTemporaryBypass(now) ? u.TemporaryBypassRemainingUses : null,
                temporaryBypassReason = u.HasActiveTemporaryBypass(now) ? u.TemporaryBypassReason : null,
                temporaryBypassGrantedBy = u.HasActiveTemporaryBypass(now) ? u.TemporaryBypassGrantedBy : null,
                totpEnrollments = u.TotpEnrollments.Where(t => t.IsActive).Select(t => new { t.Id, t.Label, t.IsConfirmed, t.CreatedAtUtc }),
                pushDevices = u.PushDevices.Where(d => d.IsActive || d.ApprovalStatus == "Pending").Select(d => new
                {
                    d.Id,
                    d.DeviceName,
                    d.Platform,
                    d.ApprovalStatus,
                    d.IsActive,
                    signingKeyFingerprint = !string.IsNullOrWhiteSpace(d.SigningKeyFingerprint) ? d.SigningKeyFingerprint : SafeComputeDeviceKeyFingerprint(d.PublicKeySpkiPem),
                    d.ApprovedByAdmin,
                    d.ApprovedAtUtc,
                    d.CreatedAtUtc,
                    d.LastSeenAtUtc
                }),
                recentActivity = recent
            });
        });

        adminAnyRole.MapGet("/policies", async (IPolicyRepository policies, CancellationToken ct) =>
            Results.Ok(await policies.ListAllOrderedAsync(ct)));

        adminAnyRole.MapPost("/policies/test", async (
            TestPolicyRequest body,
            HttpContext http,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IPolicyEngine policyEngine,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username))
                return Results.BadRequest(new { error = "Username is required." });

            string domain = string.IsNullOrWhiteSpace(body.Domain)
                ? LogSanitizer.NormalizeDomain(adOptions.DefaultDomain)
                : LogSanitizer.NormalizeDomain(body.Domain);
            string machine = string.IsNullOrWhiteSpace(body.MachineName) ? "TEST-HOST" : body.MachineName.Trim().ToUpperInvariant();
            string normUser = LogSanitizer.NormalizeUsername(body.Username);
            var eval = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest(
                domain, normUser, machine, "127.0.0.1", body.Scenario, "policy-test", DryRun: true), ct);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminPolicyTest", "Succeeded",
                domain, normUser, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                body.Scenario, null,
                $"Admin '{session.Username}' ({session.Role}) tested policy for {domain}\\{normUser} ({body.Scenario}) -> {eval.Decision} (rule={eval.MatchedRuleName ?? "none"})."), ct);

            return Results.Ok(new
            {
                domain,
                username = normUser,
                scenario = body.Scenario.ToString(),
                decision = eval.Decision.ToString(),
                matchedRuleName = eval.MatchedRuleName ?? "(no matching rule)",
                failBehavior = "FailClosed",
                allowLoginScreenEnrollment = eval.LoginEnrollmentEligible,
                trustedMachineWindowMinutes = eval.TrustedMachineWindowMinutes,
                reason = eval.Message
            });
        });

        adminAnyRole.MapGet("/machines", async (
            string? q,
            string? filter,
            int? page,
            int? pageSize,
            HttpContext http,
            IMachineRepository machines,
            IConfiguration config,
            CancellationToken ct) =>
        {
            var list = await machines.ListAllAsync(ct);
            var now = DateTimeOffset.UtcNow;
            var silentCutoff = now.AddHours(-24);
            IEnumerable<RegisteredMachine> filtered = list;
            if (!string.IsNullOrWhiteSpace(q))
            {
                string term = q.Trim();
                filtered = filtered.Where(m =>
                    m.MachineName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    m.Domain.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    m.ApiKeyPrefix.Contains(term, StringComparison.OrdinalIgnoreCase));
            }
            if (!string.IsNullOrWhiteSpace(filter))
            {
                filtered = filter.Trim().ToLowerInvariant() switch
                {
                    "quarantined" => filtered.Where(m => !m.IsActive && m.ApprovalStatus == "Approved" && m.QuarantinedAtUtc is not null),
                    "pending" => filtered.Where(m => m.ApprovalStatus == "Pending"),
                    "silent" => filtered.Where(m => m.IsActive && m.ApprovalStatus == "Approved" && (m.LastSeenAtUtc is null || m.LastSeenAtUtc < silentCutoff)),
                    _ => filtered
                };
            }
            var materialized = filtered.ToList();
            http.Response.Headers["X-Total-Count"] = materialized.Count.ToString();
            if (page.HasValue || pageSize.HasValue)
            {
                int p = Math.Max(1, page ?? 1);
                int ps = Math.Clamp(pageSize ?? 25, 1, 200);
                materialized = materialized.Skip((p - 1) * ps).Take(ps).ToList();
            }
            string expectedAgent = DomainGate.Core.DomainGateVersion.ResolveMinimumAgentVersion(config["DomainGate:MinimumAgentVersion"]);
            return Results.Ok(materialized.Select(m => new
            {
                m.Id,
                m.Domain,
                m.MachineName,
                m.ClientCertThumbprint,
                m.ApiKeyPrefix,
                m.IsActive,
                m.ApprovalStatus,
                m.QuarantinedAtUtc,
                m.QuarantineReason,
                m.EnrollmentRequestedFromIp,
                m.AgentVersion,
                isAgentOutdated = m.IsActive && m.ApprovalStatus == "Approved" && DomainGate.Core.DomainGateVersion.IsAgentOutdated(m.AgentVersion, expectedAgent),
                m.CreatedAtUtc,
                m.LastSeenAtUtc
            }));
        });

        adminAnyRole.MapGet("/audit", async (
            string? username,
            string? machineName,
            string? outcome,
            string? eventType,
            DateTimeOffset? from,
            DateTimeOffset? to,
            bool? securityAlertsOnly,
            int? page,
            int? pageSize,
            int? limit,
            HttpContext http,
            DomainGateDbContext db,
            CancellationToken ct) =>
        {
            var q = BuildAuditQuery(db, username, machineName, outcome, eventType, from, to, securityAlertsOnly == true);
            int total = await q.CountAsync(ct);
            http.Response.Headers["X-Total-Count"] = total.ToString();

            int take = Math.Clamp(pageSize ?? limit ?? 100, 1, 500);
            int skip = page.HasValue ? (Math.Max(1, page.Value) - 1) * take : 0;
            var items = await q.OrderByDescending(e => e.TimestampUtc).Skip(skip).Take(take).ToListAsync(ct);
            return Results.Ok(items);
        });

        adminAnyRole.MapGet("/audit/export", async (
            string? username,
            string? machineName,
            string? outcome,
            string? eventType,
            DateTimeOffset? from,
            DateTimeOffset? to,
            bool? securityAlertsOnly,
            DomainGateDbContext db,
            CancellationToken ct) =>
        {
            var q = BuildAuditQuery(db, username, machineName, outcome, eventType, from, to, securityAlertsOnly == true);
            var items = await q.OrderByDescending(e => e.TimestampUtc).Take(5000).ToListAsync(ct);

            var sb = new StringBuilder();
            sb.AppendLine("TimestampUtc,CorrelationId,EventType,Domain,Username,MachineName,ClientIp,Scenario,FactorUsed,Outcome,Detail");
            foreach (var e in items)
            {
                sb.AppendLine(string.Join(",",
                    CsvCell(e.TimestampUtc.ToString("O")),
                    CsvCell(e.CorrelationId),
                    CsvCell(e.EventType),
                    CsvCell(e.Domain),
                    CsvCell(e.Username),
                    CsvCell(e.MachineName),
                    CsvCell(e.ClientIp),
                    CsvCell(e.Scenario.ToString()),
                    CsvCell(e.FactorUsed ?? string.Empty),
                    CsvCell(e.Outcome),
                    CsvCell(e.Detail)));
            }
            return Results.File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"domaingate-audit-{DateTime.UtcNow:yyyyMMdd-HHmmss}.csv");
        });

        // Operator + SuperAdmin routes (user onboarding & endpoint registration; Operators restricted from already-enrolled & Tier-0 users)
        adminOperator.MapPost("/users", async (
            CreateUserRequest body,
            HttpContext http,
            EnrollmentService enrollment,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IAuditLogger audit,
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
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminUserCreated", "Succeeded",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' ({session.Role}) added/enabled user (breakGlass={user.IsBreakGlass})."), ct);
            return Results.Created($"/api/v1/admin/users/{user.Id}", new { user.Id, user.Domain, user.SamAccountName, user.DisplayName, user.IsBreakGlass });
        });

        adminOperator.MapPost("/users/bulk-onboard", async (
            BulkOnboardGroupRequest body,
            HttpContext http,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            IPolicyRepository policies,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.GroupNameOrDn))
                return Results.BadRequest(new { error = "AD group Distinguished Name (CN=...,DC=...) is required." });

            string rawGroup = body.GroupNameOrDn.Trim();
            if (!rawGroup.Contains("CN=", StringComparison.OrdinalIgnoreCase) || !rawGroup.Contains("DC=", StringComparison.OrdinalIgnoreCase))
            {
                return Results.BadRequest(new { error = "Bulk onboarding requires a full AD group Distinguished Name (e.g. CN=Finance,OU=Groups,DC=corp,DC=local) to prevent ambiguous bare-CN matches." });
            }

            string normalizedGroupDn = PolicyEngine.NormalizeDistinguishedName(rawGroup);
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var members = await adService.ListGroupMembersAsync(normalizedGroupDn, 500, ct);
            if (members.Count == 0)
                return Results.Ok(new { onboarded = Array.Empty<object>(), skipped = Array.Empty<object>(), message = "No enabled AD users found in that group." });

            var onboarded = new List<object>();
            var skipped = new List<object>();
            string canonicalDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
            int ttl = Math.Clamp(body.TtlHours, 1, 168);

            foreach (var m in members)
            {
                try
                {
                    var user = await enrollment.EnsureUserAsync(canonicalDomain, m.SamAccountName, m.DisplayName, isBreakGlass: false, ct, m.UserPrincipalName);
                    var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
                    if (deny is not null)
                    {
                        skipped.Add(new { samAccountName = m.SamAccountName, displayName = m.DisplayName, reason = "Skipped (privileged or already enrolled; SuperAdmin required)." });
                        continue;
                    }

                    bool alreadyEnrolled = user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) || user.PushDevices.Any(d => d.IsActive);
                    if (alreadyEnrolled)
                    {
                        skipped.Add(new { samAccountName = m.SamAccountName, displayName = m.DisplayName, reason = "Already enrolled in 2FA." });
                        continue;
                    }

                    var invite = await enrollment.IssueLoginEnrollmentInviteAsync(user.Id, ttl, session.Username, ct);
                    onboarded.Add(new
                    {
                        userId = user.Id,
                        domain = user.Domain,
                        samAccountName = user.SamAccountName,
                        displayName = user.DisplayName,
                        inviteCode = invite.InviteCode,
                        expiresAtUtc = invite.ExpiresAtUtc
                    });
                }
                catch (Exception ex)
                {
                    skipped.Add(new { samAccountName = m.SamAccountName, displayName = m.DisplayName, reason = LogSanitizer.Sanitize(ex.Message, 128) });
                }
            }

            var enabledRules = await policies.ListEnabledOrderedAsync(ct);
            bool anyPolicyAllowsLoginEnrollment = enabledRules.Any(r => r.AllowLoginScreenEnrollment);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "BulkGroupOnboard", "Succeeded",
                canonicalDomain, session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' bulk-onboarded AD group '{LogSanitizer.Sanitize(body.GroupNameOrDn, 128)}': {onboarded.Count} onboarded, {skipped.Count} skipped."), ct);

            return Results.Ok(new { onboarded, skipped, anyPolicyAllowsLoginEnrollment });
        });

        adminOperator.MapPatch("/users/{id:guid}", async (
            Guid id,
            UpdateUserRequest body,
            HttpContext http,
            IUserRepository users,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            if (body.IsBreakGlass.HasValue && !session.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
                return Results.Problem("Only SuperAdmin may modify Break-Glass exemptions.", statusCode: StatusCodes.Status403Forbidden);

            string cleanReason = LogSanitizer.Sanitize(body.Reason ?? string.Empty, 256);
            if (body.IsBreakGlass == true && string.IsNullOrWhiteSpace(cleanReason))
                return Results.BadRequest(new { error = "A justification reason or ticket number is required when enabling Break-Glass MFA exemption." });

            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            if (body.IsBreakGlass.HasValue) user.IsBreakGlass = body.IsBreakGlass.Value;
            if (body.IsDisabled.HasValue) user.IsDisabled = body.IsDisabled.Value;
            if (body.UnlockAccount == true) { user.FailedAttempts = 0; user.LockoutUntilUtc = null; }
            if (body.PreferredCompletionMode.HasValue) user.PreferredCompletionMode = body.PreferredCompletionMode.Value;

            await users.SaveChangesAsync(ct);
            string reasonSuffix = string.IsNullOrWhiteSpace(cleanReason) ? string.Empty : $", reason='{cleanReason}'";
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminUserUpdated", "Succeeded",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' ({session.Role}) updated user (disabled={user.IsDisabled}, breakGlass={user.IsBreakGlass}, unlocked={body.UnlockAccount == true}{reasonSuffix})."), ct);
            return Results.Ok(new { user.Id, user.IsBreakGlass, user.IsDisabled, user.LockoutUntilUtc });
        });

        adminOperator.MapPost("/users/{id:guid}/totp", async (
            Guid id,
            BeginTotpRequest body,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            var prov = await enrollment.BeginTotpEnrollmentAsync(id, body.Label ?? "Authenticator", "DomainGate", autoConfirm: false, ct, session.Username);
            var auditLogger = http.RequestServices.GetRequiredService<IAuditLogger>();
            await auditLogger.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "TotpAdminProvisioned", "PendingConfirm",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Totp",
                $"Admin '{session.Username}' ({session.Role}) admin-provisioned TOTP secret (enrollmentId={prov.EnrollmentId:N}, secret visible to admin)."), ct);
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
        });

        adminOperator.MapPost("/users/{id:guid}/totp/{enrollmentId:guid}/confirm", async (
            Guid id,
            Guid enrollmentId,
            ConfirmTotpRequest body,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            bool ok = await enrollment.ConfirmTotpEnrollmentAsync(id, enrollmentId, body.Code ?? string.Empty, ct, session.Username);
            return ok ? Results.Ok(new { confirmed = true }) : Results.BadRequest(new { confirmed = false, error = "Invalid TOTP verification code." });
        });

        // Factor revocation is strictly SuperAdmin-only so Operators cannot strip a user's existing factor to take over MFA.
        adminSuper.MapDelete("/users/{id:guid}/totp/{enrollmentId:guid}", async (
            Guid id,
            Guid enrollmentId,
            HttpContext http,
            IUserRepository users,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            var item = user?.TotpEnrollments.FirstOrDefault(e => e.Id == enrollmentId);
            if (user is null || item is null) return Results.NotFound();
            item.IsActive = false;
            await users.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "TotpRevoked", "Revoked",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Totp",
                $"Admin '{session.Username}' ({session.Role}) revoked TOTP enrollment {enrollmentId:N}."), ct);
            return Results.Ok(new { revoked = true });
        });

        adminOperator.MapPost("/users/{id:guid}/login-enrollment-invite", async (
            Guid id,
            IssueLoginInviteRequest? body,
            HttpContext http,
            IUserRepository users,
            IPolicyRepository policies,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            try
            {
                var invite = await enrollment.IssueLoginEnrollmentInviteAsync(id, body?.TtlHours ?? 24, session.Username, ct);
                var enabledRules = await policies.ListEnabledOrderedAsync(ct);
                bool anyPolicyAllowsLoginEnrollment = enabledRules.Any(r => r.AllowLoginScreenEnrollment);
                return Results.Ok(new
                {
                    inviteCode = invite.InviteCode,
                    expiresAtUtc = invite.ExpiresAtUtc,
                    anyPolicyAllowsLoginEnrollment
                });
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

        adminOperator.MapPost("/users/{id:guid}/push-pairing-code", async (
            Guid id,
            IssuePushPairingCodeRequest? body,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IPolicyEngine policyEngine,
            EnrollmentService enrollment,
            RelayClientOptions relayOptions,
            RelayKeyStore relayKeys,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            try
            {
                var result = await enrollment.IssuePushPairingCodeAsync(id, body?.ValidMinutes ?? 15, session.Username, ct);
                bool pwaAllowed = await policyEngine.ShouldAllowWebAppAuthenticatorAsync(user.Domain, user.SamAccountName, ct);
                var qrPayload = new PairingQrPayload(
                    V: 2,
                    RelayUrl: relayOptions.NormalizedHttpBaseUrl,
                    TenantId: relayOptions.TenantId,
                    Domain: user.Domain,
                    Username: user.SamAccountName,
                    PairingCode: result.PairingCode,
                    ServerSignPubKeyB64: relayKeys.ServerSigningPublicKeyB64,
                    ServerKeyFingerprint: relayKeys.ServerSigningKeyFingerprint,
                    ServerEncryptionPublicKeySpkiB64: relayKeys.ServerPairingEncryptionPublicKeyB64);
                string qrUri = RelayCrypto.EncodePairingQrUri(qrPayload);
                string? pwaBase = !string.IsNullOrWhiteSpace(relayOptions.PwaOrigin)
                    ? relayOptions.PwaOrigin.Trim().TrimEnd('/')
                    : (!string.IsNullOrWhiteSpace(relayOptions.NormalizedHttpBaseUrl)
                        ? $"{relayOptions.NormalizedHttpBaseUrl.TrimEnd('/')}/app"
                        : null);
                string? pwaPairUrl = pwaAllowed && !string.IsNullOrWhiteSpace(pwaBase)
                    ? $"{pwaBase}/#pair={Uri.EscapeDataString(qrUri)}"
                    : null;

                using var qrGen = new QRCodeGenerator();
                using var qrData = qrGen.CreateQrCode(qrUri, QRCodeGenerator.ECCLevel.M);
                var qrPng = new PngByteQRCode(qrData).GetGraphic(6);

                return Results.Ok(new
                {
                    pairingCode = result.PairingCode,
                    expiresAtUtc = result.ExpiresAtUtc,
                    domain = user.Domain,
                    username = user.SamAccountName,
                    relayUrl = relayOptions.NormalizedHttpBaseUrl,
                    tenantId = relayOptions.TenantId,
                    serverKeyFingerprint = relayKeys.ServerSigningKeyFingerprint,
                    pairingQrUri = qrUri,
                    pwaAllowed,
                    pwaPairingUrl = pwaPairUrl,
                    pairingQrDataUri = $"data:image/png;base64,{Convert.ToBase64String(qrPng)}"
                });
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        });

        adminOperator.MapDelete("/users/{id:guid}/push-pairing-code", async (
            Guid id,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            await enrollment.RevokePushPairingCodeAsync(id, session.Username, ct);
            return Results.Ok(new { revoked = true });
        });

        adminOperator.MapPost("/users/{id:guid}/temporary-bypass", async (
            Guid id,
            TemporaryBypassRequest body,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            // Helpdesk Operators may grant/revoke short (<= 60 min) temporary bypasses for enrolled, non-privileged users
            // (e.g. lost/dead phone), while break-glass and Tier-0 privileged accounts remain strictly SuperAdmin-only.
            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct, allowEnrolledForOperator: true);
            if (deny is not null) return deny;

            string reason = LogSanitizer.Sanitize(body.Reason, 256);
            if (string.IsNullOrWhiteSpace(reason))
                return Results.BadRequest(new { error = "A ticket or reason is required when granting a temporary MFA bypass." });

            bool isSuper = session.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase);
            int maxAllowedMinutes = isSuper ? 1440 : 60;
            int duration = Math.Clamp(body.DurationMinutes, 5, maxAllowedMinutes);
            int? maxUses = body.MaxUses.HasValue ? Math.Clamp(body.MaxUses.Value, 1, 20) : null;

            user.TemporaryBypassUntilUtc = DateTimeOffset.UtcNow.AddMinutes(duration);
            user.TemporaryBypassRemainingUses = maxUses;
            user.TemporaryBypassReason = reason;
            user.TemporaryBypassGrantedBy = session.Username;
            await users.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_TemporaryBypassGranted", "Granted",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' ({session.Role}) granted temporary MFA bypass for {duration}m (maxUses={(maxUses?.ToString() ?? "unlimited")}). Reason: {reason}"), ct);

            return Results.Ok(new
            {
                userId = user.Id,
                expiresAtUtc = user.TemporaryBypassUntilUtc,
                remainingUses = user.TemporaryBypassRemainingUses,
                grantedBy = user.TemporaryBypassGrantedBy,
                reason = user.TemporaryBypassReason
            });
        });

        adminOperator.MapDelete("/users/{id:guid}/temporary-bypass", async (
            Guid id,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct, allowEnrolledForOperator: true);
            if (deny is not null) return deny;

            user.TemporaryBypassUntilUtc = null;
            user.TemporaryBypassRemainingUses = null;
            user.TemporaryBypassReason = null;
            user.TemporaryBypassGrantedBy = null;
            await users.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "TemporaryBypassRevoked", "Revoked",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' ({session.Role}) revoked active temporary MFA bypass."), ct);
            return Results.Ok(new { revoked = true });
        });

        adminOperator.MapPost("/users/{id:guid}/recovery-codes", async (
            Guid id,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            var codes = await enrollment.GenerateRecoveryCodesAsync(id, 10, ct, session.Username);
            return Results.Ok(new { codes });
        });

        adminOperator.MapPost("/users/{id:guid}/push-devices", async (
            Guid id,
            RegisterPushDeviceRequest body,
            HttpContext http,
            IUserRepository users,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            EnrollmentService enrollment,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            if (user is null) return Results.NotFound();

            var deny = await EnforceFactorModificationRbacAsync(session, user, adService, adOptions, ct);
            if (deny is not null) return deny;

            try
            {
                var (device, bearer) = await enrollment.RegisterPushDeviceAsync(id, body.DeviceName, body.PublicKeySpkiPem, ct, session.Username);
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

        adminSuper.MapDelete("/users/{id:guid}/push-devices/{deviceId:guid}", async (
            Guid id,
            Guid deviceId,
            HttpContext http,
            IUserRepository users,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var user = await users.FindByIdAsync(id, ct);
            var dev = user?.PushDevices.FirstOrDefault(d => d.Id == deviceId);
            if (user is null || dev is null) return Results.NotFound();
            dev.IsActive = false;
            await users.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "PushDeviceRevoked", "Revoked",
                user.Domain, user.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Push",
                $"Admin '{session.Username}' ({session.Role}) revoked push device '{dev.DeviceName}' ({deviceId:N})."), ct);
            return Results.Ok(new { revoked = true });
        });

        // Incident response: one-click SuperAdmin revocation of every active web-app (PWA) push device.
        // Native Android devices remain untouched. Requires an explicit incident reason/ticket for the audit log.
        adminSuper.MapPost("/push-devices/revoke-web-apps", async (
            RevokeAllWebAppDevicesRequest body,
            HttpContext http,
            DomainGateDbContext db,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            string reason = LogSanitizer.Sanitize(body?.Reason, 256);
            if (reason.Length < 3)
                return Results.BadRequest(new { error = "A reason or incident ticket (at least 3 characters) is required." });

            var pwaDevices = await db.PushDevices
                .Where(d => d.IsActive && d.Platform == "pwa")
                .ToListAsync(ct);

            foreach (var d in pwaDevices)
                d.IsActive = false;

            if (pwaDevices.Count > 0)
                await db.SaveChangesAsync(ct);

            int affectedUsers = pwaDevices.Select(d => d.UserId).Distinct().Count();
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_AllWebAppDevicesRevoked", "Revoked",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Push",
                $"INCIDENT ACTION: SuperAdmin '{session.Username}' revoked all {pwaDevices.Count} active web-app (PWA) device(s) across {affectedUsers} user(s). Reason: {reason}"), ct);

            return Results.Ok(new { revokedCount = pwaDevices.Count, affectedUsers, reason });
        });

        // Dual-control out-of-band approval for privileged web-app devices (SuperAdmin only; self-approval strictly blocked).
        adminSuper.MapPost("/push-devices/{deviceId:guid}/approve", async (
            Guid deviceId,
            HttpContext http,
            DomainGateDbContext db,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IDomainCanonicalizer domainCanonicalizer,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var dev = await db.PushDevices
                .Include(d => d.User)
                .FirstOrDefaultAsync(d => d.Id == deviceId, ct);
            if (dev is null || dev.User is null)
                return Results.NotFound(new { error = "Push device not found." });

            if (!string.Equals(dev.ApprovalStatus, "Pending", StringComparison.OrdinalIgnoreCase))
                return Results.Conflict(new { error = $"Device cannot be approved (current status: {dev.ApprovalStatus})." });

            if (await IsSelfApprovalAsync(session, dev.User, db, adService, adOptions, domainCanonicalizer, ct))
            {
                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_SelfApprovalBlocked", "Denied",
                    dev.User.Domain, dev.User.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    LogonScenario.Unknown, "Push",
                    $"SECURITY ALERT: Admin '{session.Username}' attempted to self-approve their own privileged web-app device '{dev.DeviceName}' ({dev.Id:N}). Blocked by dual-control policy."), ct);
                return Results.Json(new
                {
                    error = "You cannot approve your own privileged web-app device. A second SuperAdmin must compare the signing-key fingerprint with you out-of-band and approve it."
                }, statusCode: StatusCodes.Status403Forbidden);
            }

            string fp = !string.IsNullOrWhiteSpace(dev.SigningKeyFingerprint)
                ? dev.SigningKeyFingerprint
                : SafeComputeDeviceKeyFingerprint(dev.PublicKeySpkiPem);

            dev.IsActive = true;
            dev.ApprovalStatus = "Approved";
            dev.ApprovedByAdmin = session.Username;
            dev.ApprovedAtUtc = DateTimeOffset.UtcNow;
            if (string.IsNullOrWhiteSpace(dev.SigningKeyFingerprint))
                dev.SigningKeyFingerprint = fp;
            await db.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_PrivilegedWebAppApproved", "Approved",
                dev.User.Domain, dev.User.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Push",
                $"SuperAdmin '{session.Username}' verified fingerprint {fp} and approved privileged web-app device '{dev.DeviceName}' ({dev.Id:N}) for '{dev.User.Domain}\\{dev.User.SamAccountName}'."), ct);

            return Results.Ok(new
            {
                approved = true,
                deviceId = dev.Id,
                approvalStatus = dev.ApprovalStatus,
                approvedBy = session.Username,
                signingKeyFingerprint = fp
            });
        });

        adminSuper.MapPost("/push-devices/{deviceId:guid}/reject", async (
            Guid deviceId,
            HttpContext http,
            DomainGateDbContext db,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            var dev = await db.PushDevices
                .Include(d => d.User)
                .FirstOrDefaultAsync(d => d.Id == deviceId, ct);
            if (dev is null || dev.User is null)
                return Results.NotFound(new { error = "Push device not found." });

            if (!string.Equals(dev.ApprovalStatus, "Pending", StringComparison.OrdinalIgnoreCase))
                return Results.Conflict(new { error = $"Device cannot be rejected (current status: {dev.ApprovalStatus})." });

            dev.IsActive = false;
            dev.ApprovalStatus = "Rejected";
            dev.ApprovedByAdmin = session.Username;
            dev.ApprovedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);

            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_PrivilegedWebAppRejected", "Rejected",
                dev.User.Domain, dev.User.SamAccountName, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Push",
                $"SuperAdmin '{session.Username}' rejected pending privileged web-app device '{dev.DeviceName}' ({dev.Id:N}) for '{dev.User.Domain}\\{dev.User.SamAccountName}'."), ct);

            return Results.Ok(new { rejected = true, deviceId = dev.Id, approvalStatus = dev.ApprovalStatus });
        });

        adminOperator.MapPost("/machines", async (
            RegisterMachineRequest body,
            HttpContext http,
            MachineRegistrationService svc,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.MachineName))
                return Results.BadRequest(new { error = "MachineName is required." });

            string canonicalDomain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
            if (!string.IsNullOrWhiteSpace(body.Domain) && !adOptions.IsManagedDomain(body.Domain))
                return Results.BadRequest(new { error = $"Domain must match the configured Active Directory domain '{canonicalDomain}'." });

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            MachineRegistrationResult reg;
            try
            {
                reg = await svc.RegisterOrRotateMachineAsync(canonicalDomain, body.MachineName, body.ClientCertThumbprint, ct);
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "MachineRegistered", "Succeeded",
                canonicalDomain, session.Username, LogSanitizer.Sanitize(body.MachineName, 128),
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown", LogonScenario.Unknown, null,
                $"Admin '{session.Username}' ({session.Role}) registered/rotated workstation '{LogSanitizer.Sanitize(body.MachineName, 128)}' (prefix={reg.ApiKeyPrefix})."), ct);

            return Results.Ok(new
            {
                machineId = reg.MachineId,
                apiKeyPrefix = reg.ApiKeyPrefix,
                apiKeyPlaintext = reg.ApiKeyPlaintext,
                hmacSecretBase64 = reg.HmacSecretBase64
            });
        });

        // SuperAdmin-only routes (domain policies, machine revocation, admin accounts)
        adminSuper.MapPost("/policies", async (PolicyUpsertRequest body, HttpContext http, IPolicyRepository policies, IAuditLogger audit, CancellationToken ct) =>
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
                TrustedMachineWindowMinutes = Math.Clamp(body.TrustedMachineWindowMinutes, 0, 1440),
                TrustedWindowIncludeLogon = body.TrustedWindowIncludeLogon,
                RequirePushNumberMatching = body.RequirePushNumberMatching,
                AllowWebAppAuthenticators = body.AllowWebAppAuthenticators,
                AllowPrivilegedWebAppAuthenticators = body.AllowPrivilegedWebAppAuthenticators,
                BypassBreakGlass = body.BypassBreakGlass,
                FailBehavior = body.FailBehavior,
                IsEnabled = body.IsEnabled,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };
            await policies.AddAsync(rule, ct);
            await policies.SaveChangesAsync(ct);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "PolicyCreated", "Succeeded",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' created policy '{rule.Name}' (priority={rule.Priority}, group={rule.TargetAdGroup}, loginEnroll={rule.AllowLoginScreenEnrollment}, allowWebApp={rule.AllowWebAppAuthenticators}, allowPrivWebApp={rule.AllowPrivilegedWebAppAuthenticators})."), ct);
            if (rule.AllowPrivilegedWebAppAuthenticators)
            {
                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_PrivilegedWebAppPolicyChanged", "Enabled",
                    "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    LogonScenario.Unknown, null,
                    $"SECURITY ALERT: SuperAdmin '{session.Username}' enabled AllowPrivilegedWebAppAuthenticators on new policy '{rule.Name}' ({rule.Id:N})."), ct);
            }
            return Results.Created($"/api/v1/admin/policies/{rule.Id}", rule);
        });

        adminSuper.MapPut("/policies/{id:guid}", async (Guid id, PolicyUpsertRequest body, HttpContext http, IPolicyRepository policies, IAuditLogger audit, CancellationToken ct) =>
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
            bool prevAllowPrivWebApp = rule.AllowPrivilegedWebAppAuthenticators;
            rule.TrustedMachineWindowMinutes = Math.Clamp(body.TrustedMachineWindowMinutes, 0, 1440);
            rule.TrustedWindowIncludeLogon = body.TrustedWindowIncludeLogon;
            rule.RequirePushNumberMatching = body.RequirePushNumberMatching;
            rule.AllowWebAppAuthenticators = body.AllowWebAppAuthenticators;
            rule.AllowPrivilegedWebAppAuthenticators = body.AllowPrivilegedWebAppAuthenticators;
            rule.BypassBreakGlass = body.BypassBreakGlass;
            rule.FailBehavior = body.FailBehavior;
            rule.IsEnabled = body.IsEnabled;
            rule.UpdatedAtUtc = DateTimeOffset.UtcNow;

            await policies.SaveChangesAsync(ct);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "PolicyUpdated", "Succeeded",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' updated policy '{rule.Name}' ({rule.Id:N}, enabled={rule.IsEnabled}, loginEnroll={rule.AllowLoginScreenEnrollment}, allowWebApp={rule.AllowWebAppAuthenticators}, allowPrivWebApp={rule.AllowPrivilegedWebAppAuthenticators})."), ct);
            if (prevAllowPrivWebApp != rule.AllowPrivilegedWebAppAuthenticators)
            {
                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "SecurityAlert_PrivilegedWebAppPolicyChanged",
                    rule.AllowPrivilegedWebAppAuthenticators ? "Enabled" : "Disabled",
                    "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    LogonScenario.Unknown, null,
                    $"SECURITY ALERT: SuperAdmin '{session.Username}' changed AllowPrivilegedWebAppAuthenticators from {prevAllowPrivWebApp} to {rule.AllowPrivilegedWebAppAuthenticators} on policy '{rule.Name}' ({rule.Id:N})."), ct);
            }
            return Results.Ok(rule);
        });

        adminSuper.MapDelete("/policies/{id:guid}", async (Guid id, HttpContext http, IPolicyRepository policies, IAuditLogger audit, CancellationToken ct) =>
        {
            var rule = await policies.FindByIdAsync(id, ct);
            if (rule is null) return Results.NotFound();
            rule.IsEnabled = false;
            rule.UpdatedAtUtc = DateTimeOffset.UtcNow;
            await policies.SaveChangesAsync(ct);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "PolicySoftDeleted", "Succeeded",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' soft-deleted (disabled) policy '{rule.Name}' ({rule.Id:N})."), ct);
            return Results.Ok(new { disabled = true, id = rule.Id });
        });

        adminSuper.MapPost("/machines/{id:guid}/approve", async (Guid id, HttpContext http, DomainGateDbContext db, MachineRegistrationService machineSvc, CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            bool ok = await machineSvc.ApprovePendingMachineAsync(id, session.Username, db, ct);
            return ok ? Results.Ok(new { approved = true }) : Results.NotFound();
        });

        adminSuper.MapPost("/machines/{id:guid}/reject", async (Guid id, HttpContext http, DomainGateDbContext db, MachineRegistrationService machineSvc, CancellationToken ct) =>
        {
            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            bool ok = await machineSvc.RejectPendingMachineAsync(id, session.Username, db, ct);
            return ok ? Results.Ok(new { rejected = true }) : Results.NotFound();
        });

        adminSuper.MapPost("/machines/{id:guid}/reactivate", async (Guid id, HttpContext http, DomainGateDbContext db, IUserMachineFailureTracker failureTracker, IAuditLogger audit, CancellationToken ct) =>
        {
            var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (machine is null) return Results.NotFound();
            if (machine.QuarantinedAtUtc is null || !string.Equals(machine.ApprovalStatus, "Approved", StringComparison.Ordinal))
            {
                return Results.Conflict(new
                {
                    error = "Only spray-quarantined approved machines can be reactivated. Revoked, pending, or rejected machines cannot be reactivated."
                });
            }

            machine.IsActive = true;
            machine.QuarantinedAtUtc = null;
            machine.QuarantineReason = null;
            await db.SaveChangesAsync(ct);
            await failureTracker.ClearMachineSprayFailuresAsync(machine.MachineName, ct);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "MachineReactivated", "Reactivated",
                machine.Domain, session.Username, machine.MachineName,
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown", LogonScenario.Unknown, null,
                $"Admin '{session.Username}' reactivated/un-quarantined workstation '{machine.Domain}\\{machine.MachineName}' ({machine.Id:N})."), ct);
            return Results.Ok(new { reactivated = true });
        });

        adminSuper.MapDelete("/machines/{id:guid}", async (Guid id, string? reason, HttpContext http, DomainGateDbContext db, IAuditLogger audit, CancellationToken ct) =>
        {
            var machine = await db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == id, ct);
            if (machine is null) return Results.NotFound();
            machine.IsActive = false;
            machine.QuarantinedAtUtc = null;
            machine.QuarantineReason = null;
            await db.SaveChangesAsync(ct);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            string cleanReason = LogSanitizer.Sanitize(reason ?? string.Empty, 256);
            string reasonSuffix = string.IsNullOrWhiteSpace(cleanReason) ? string.Empty : $" (reason='{cleanReason}')";
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "MachineRevoked", "Revoked",
                machine.Domain, session.Username, machine.MachineName,
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown", LogonScenario.Unknown, null,
                $"Admin '{session.Username}' revoked workstation '{machine.Domain}\\{machine.MachineName}' ({machine.Id:N}){reasonSuffix}."), ct);
            return Results.Ok(new { revoked = true });
        });

        adminSuper.MapGet("/accounts", async (DomainGateDbContext db, CancellationToken ct) =>
        {
            var list = await db.AdminAccounts.AsNoTracking()
                .OrderBy(a => a.Username)
                .Select(a => new
                {
                    a.Id,
                    a.Username,
                    a.Role,
                    a.AuthSource,
                    a.IsActive,
                    a.MustChangePassword,
                    a.IsMfaEnrolled,
                    a.LockoutUntilUtc,
                    a.LastLoginAtUtc,
                    a.CreatedAtUtc
                })
                .ToListAsync(ct);
            return Results.Ok(list);
        });

        adminSuper.MapPost("/accounts", async (CreateAdminAccountRequest body, HttpContext http, DomainGateDbContext db, IPasswordHasher hasher, IAuditLogger audit, CancellationToken ct) =>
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

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminAccountCreated", "Succeeded",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' created admin account '{acct.Username}' with role '{acct.Role}'."), ct);
            return Results.Created($"/api/v1/admin/accounts/{acct.Id}", new { acct.Id, acct.Username, acct.Role });
        });

        adminSuper.MapPatch("/accounts/{id:guid}", async (
            Guid id,
            UpdateAdminAccountRequest body,
            HttpContext http,
            DomainGateDbContext db,
            AdminSessionStore sessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var acct = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Id == id, ct);
            if (acct is null) return Results.NotFound();

            string? newRole = body.Role?.Trim();
            if (newRole is not null && newRole is not ("SuperAdmin" or "Operator" or "Auditor"))
                return Results.BadRequest(new { error = "Role must be SuperAdmin, Operator, or Auditor." });

            bool demotingOrDisablingSuperAdmin =
                acct.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase) &&
                acct.IsActive &&
                ((body.IsActive == false) || (newRole is not null && !newRole.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase)));

            if (demotingOrDisablingSuperAdmin)
            {
                int activeSuperCount = await db.AdminAccounts.CountAsync(a => a.IsActive && a.Role == "SuperAdmin" && a.Id != acct.Id, ct);
                if (activeSuperCount == 0)
                    return Results.BadRequest(new { error = "Cannot disable or demote the last active SuperAdmin account." });
            }

            bool revokeSessions = false;
            if (newRole is not null && !newRole.Equals(acct.Role, StringComparison.OrdinalIgnoreCase))
            {
                acct.Role = newRole;
                revokeSessions = true;
            }
            if (body.IsActive.HasValue && body.IsActive.Value != acct.IsActive)
            {
                acct.IsActive = body.IsActive.Value;
                if (!acct.IsActive) revokeSessions = true;
            }
            if (body.UnlockAccount == true)
            {
                acct.FailedAttempts = 0;
                acct.LockoutUntilUtc = null;
            }

            await db.SaveChangesAsync(ct);
            if (revokeSessions)
                sessions.RevokeAllForAdmin(acct.Id);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminAccountUpdated", "Succeeded",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null,
                $"Admin '{session.Username}' updated admin '{acct.Username}' (role={acct.Role}, active={acct.IsActive}, sessionsRevoked={revokeSessions})."), ct);

            return Results.Ok(new { acct.Id, acct.Username, acct.Role, acct.IsActive, acct.IsMfaEnrolled, acct.LockoutUntilUtc });
        });

        adminSuper.MapPost("/accounts/{id:guid}/reset-mfa", async (
            Guid id,
            HttpContext http,
            DomainGateDbContext db,
            AdminSessionStore sessions,
            IAuditLogger audit,
            CancellationToken ct) =>
        {
            var acct = await db.AdminAccounts.FirstOrDefaultAsync(a => a.Id == id, ct);
            if (acct is null) return Results.NotFound();

            acct.IsMfaEnrolled = false;
            acct.EncryptedTotpSecretBase64 = null;
            acct.TotpNonceBase64 = null;
            acct.TotpTagBase64 = null;
            acct.TotpLastUsedTimeStep = -1;
            await db.SaveChangesAsync(ct);

            sessions.RevokeAllForAdmin(acct.Id);

            var session = (AdminSessionInfo)http.Items["AdminSession"]!;
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminMfaReset", "Succeeded",
                "ADMIN", session.Username, "CONSOLE", http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, "Totp",
                $"Admin '{session.Username}' reset MFA and revoked active sessions for admin '{acct.Username}'."), ct);

            return Results.Ok(new { acct.Id, acct.Username, mfaReset = true });
        });
    }

    private static async Task<bool> IsSelfApprovalAsync(
        AdminSessionInfo session,
        UserAccount deviceOwner,
        DomainGateDbContext db,
        IActiveDirectoryService adService,
        DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
        IDomainCanonicalizer domainCanonicalizer,
        CancellationToken ct)
    {
        string ownerDomain = domainCanonicalizer.Canonicalize(deviceOwner.Domain);
        string ownerSam = LogSanitizer.NormalizeUsername(deviceOwner.SamAccountName);

        var approverAdmin = await db.AdminAccounts.AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == session.AdminId, ct);
        bool isAdAdmin = approverAdmin is not null &&
            string.Equals(approverAdmin.AuthSource, "ActiveDirectory", StringComparison.OrdinalIgnoreCase);

        string rawApprover = (session.Username ?? string.Empty).Trim();
        string? explicitDomain = null;
        string approverSam;
        bool isUpn = false;

        int slash = rawApprover.IndexOf('\\');
        if (slash > 0 && slash < rawApprover.Length - 1)
        {
            explicitDomain = domainCanonicalizer.Canonicalize(rawApprover[..slash]);
            approverSam = LogSanitizer.NormalizeUsername(rawApprover[(slash + 1)..]);
        }
        else
        {
            int at = rawApprover.IndexOf('@');
            if (at > 0 && at < rawApprover.Length - 1)
            {
                isUpn = true;
                explicitDomain = domainCanonicalizer.Canonicalize(rawApprover[(at + 1)..]);
                approverSam = LogSanitizer.NormalizeUsername(rawApprover[..at]);
            }
            else
            {
                approverSam = LogSanitizer.NormalizeUsername(rawApprover);
            }
        }

        // 1. Domain-qualified comparison (allows OTHERDOM\jsmith to approve CORP\jsmith while blocking CORP\jsmith).
        if (!string.IsNullOrEmpty(explicitDomain))
        {
            if (string.Equals(explicitDomain, ownerDomain, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(approverSam, ownerSam, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        else if (isAdAdmin)
        {
            // Bare AD console username belongs to the configured default AD domain.
            string defaultDomain = domainCanonicalizer.Canonicalize(adOptions.DefaultDomain);
            if (string.Equals(defaultDomain, ownerDomain, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(approverSam, ownerSam, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        else
        {
            // Bare local console admin (no domain): block exact SAM match against the device owner.
            if (string.Equals(approverSam, ownerSam, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        // 2. For AD-backed console accounts, compare AD objectSid (and canonical resolved Domain\SamAccountName)
        // so alternative UPN suffixes or aliases resolving to the same AD user cannot self-approve.
        if (isAdAdmin)
        {
            try
            {
                string defaultDomain = domainCanonicalizer.Canonicalize(adOptions.DefaultDomain);
                string lookupDomain = isUpn
                    ? (adOptions.IsManagedDomain(explicitDomain) ? explicitDomain! : defaultDomain)
                    : (!string.IsNullOrEmpty(explicitDomain) ? explicitDomain : defaultDomain);
                string lookupUser = isUpn ? rawApprover : approverSam;

                var approverAd = await adService.ResolveUserAsync(lookupDomain, lookupUser, ct);
                var ownerAd = await adService.ResolveUserAsync(ownerDomain, ownerSam, ct);
                if (approverAd is not null && ownerAd is not null)
                {
                    if (!string.IsNullOrWhiteSpace(approverAd.ObjectSid) &&
                        !string.IsNullOrWhiteSpace(ownerAd.ObjectSid) &&
                        string.Equals(approverAd.ObjectSid, ownerAd.ObjectSid, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }

                    string resolvedApproverDomain = domainCanonicalizer.Canonicalize(approverAd.Domain);
                    string resolvedOwnerDomain = domainCanonicalizer.Canonicalize(ownerAd.Domain);
                    if (string.Equals(resolvedApproverDomain, resolvedOwnerDomain, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(LogSanitizer.NormalizeUsername(approverAd.SamAccountName),
                            LogSanitizer.NormalizeUsername(ownerAd.SamAccountName), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            catch
            {
                // Transient AD lookup failure falls back to the domain+SAM check above.
            }
        }

        return false;
    }

    private static string SafeComputeDeviceKeyFingerprint(string? spkiPem)
    {
        if (string.IsNullOrWhiteSpace(spkiPem)) return "-";
        try { return EnrollmentService.ComputeSigningKeyFingerprint(spkiPem); }
        catch { return "-"; }
    }

    private static bool IsPrivilegedAdUser(AdUserInfo adUser, DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions) =>
        PrivilegedAccountEvaluator.IsPrivileged(adUser, adOptions.ExtraPrivilegedGroups);

    /// <summary>
    /// Enforces least-privilege RBAC for MFA factor management:
    /// - SuperAdmin may manage any user.
    /// - Operator may ONLY onboard unenrolled, non-break-glass, non-Tier-0 users (cannot touch already-enrolled, adminCount=1, or privileged AD accounts).
    /// </summary>
    private static async Task<IResult?> EnforceFactorModificationRbacAsync(
        AdminSessionInfo session,
        UserAccount user,
        IActiveDirectoryService adService,
        DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
        CancellationToken ct,
        bool allowEnrolledForOperator = false)
    {
        if (session.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
            return null;

        if (!allowEnrolledForOperator)
        {
            bool alreadyEnrolled =
                user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed) ||
                user.PushDevices.Any(d => d.IsActive) ||
                user.RecoveryCodes.Any(r => !r.IsUsed);

            if (alreadyEnrolled)
                return Results.Problem("Only SuperAdmin may modify or add MFA factors for already-enrolled users.", statusCode: StatusCodes.Status403Forbidden);
        }

        if (user.IsBreakGlass)
            return Results.Problem("Only SuperAdmin may manage MFA factors for break-glass accounts.", statusCode: StatusCodes.Status403Forbidden);

        var adUser = await adService.ResolveUserAsync(user.Domain, user.SamAccountName, ct);
        if (adUser is null || !adUser.TokenGroupsResolved || IsPrivilegedAdUser(adUser, adOptions))
            return Results.Problem("Only SuperAdmin may manage MFA factors for privileged or unresolved AD accounts.", statusCode: StatusCodes.Status403Forbidden);

        return null;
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

        // For AD-backed admins sharing their DomainGate user TOTP seed, synchronize anti-replay
        // LastUsedTimeStep across both AdminAccount and UserAccount.TotpEnrollments so the same
        // 6-digit code cannot be used at both RDP/Windows logon and the Admin Console in the same 30s step.
        TotpEnrollment? linkedUserTotp = null;
        long effectiveLastUsedStep = admin.TotpLastUsedTimeStep;
        if (admin.AuthSource == "ActiveDirectory")
        {
            var adOptions = http.RequestServices.GetRequiredService<DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions>();
            var domainCanonicalizer = http.RequestServices.GetRequiredService<IDomainCanonicalizer>();
            string adDomain = adOptions.DefaultDomain;
            string adSam = admin.Username;
            int slash = admin.Username.IndexOf('\\');
            if (slash > 0 && slash < admin.Username.Length - 1)
            {
                adDomain = admin.Username[..slash];
                adSam = admin.Username[(slash + 1)..];
            }
            string canonicalDomain = domainCanonicalizer.Canonicalize(adDomain);
            var linkedUser = await db.Users
                .Include(u => u.TotpEnrollments)
                .FirstOrDefaultAsync(u => u.Domain == canonicalDomain && u.SamAccountName == adSam, ct);
            linkedUserTotp = linkedUser?.TotpEnrollments.FirstOrDefault(t =>
                t.IsActive && t.IsConfirmed && t.EncryptedSecretBase64 == admin.EncryptedTotpSecretBase64);
            if (linkedUserTotp is null)
            {
                admin.EncryptedTotpSecretBase64 = null;
                admin.TotpNonceBase64 = null;
                admin.TotpTagBase64 = null;
                admin.TotpKeyVersion = 1;
                admin.IsMfaEnrolled = false;
                await db.SaveChangesAsync(ct);

                await audit.WriteAsync(new AuditEventEntry(
                    http.Items["CorrelationId"]?.ToString() ?? "-", "AdminMfa", "RevokedSecretRejected",
                    "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, "Totp",
                    "Rejected AD admin TOTP: linked DomainGate user TOTP enrollment was revoked or missing."), ct);
                return Results.Unauthorized();
            }
            effectiveLastUsedStep = Math.Max(effectiveLastUsedStep, linkedUserTotp.LastUsedTimeStep);
        }

        byte[] secret;
        try
        {
            secret = protector.Decrypt(new EncryptedPayload(
                admin.EncryptedTotpSecretBase64, admin.TotpNonceBase64, admin.TotpTagBase64, admin.TotpKeyVersion));
        }
        catch (CryptographicException)
        {
            await audit.WriteAsync(new AuditEventEntry(
                http.Items["CorrelationId"]?.ToString() ?? "-", "AdminMfa", "DecryptFailed",
                "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, "Totp",
                "Failed to decrypt admin TOTP secret (key version mismatch or corrupted payload)."), ct);
            return Results.Unauthorized();
        }

        bool verified;
        long matchedStep;
        try
        {
            verified = totp.TryVerify(secret, code ?? string.Empty, now, effectiveLastUsedStep, out matchedStep);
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
        if (linkedUserTotp is not null && matchedStep > linkedUserTotp.LastUsedTimeStep)
        {
            linkedUserTotp.LastUsedTimeStep = matchedStep;
        }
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

        // Automatically delete plaintext bootstrap password file after first successful local admin MFA login.
        if (string.Equals(admin.AuthSource, "Local", StringComparison.OrdinalIgnoreCase))
        {
            var env = http.RequestServices.GetService<IWebHostEnvironment>();
            string[] candidatePaths =
            [
                Path.Combine(AppContext.BaseDirectory, "data", "initial-admin-password.txt"),
                env is not null ? Path.Combine(env.ContentRootPath, "data", "initial-admin-password.txt") : string.Empty
            ];
            foreach (string path in candidatePaths.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (File.Exists(path))
                {
                    try
                    {
                        File.Delete(path);
                        await audit.WriteAsync(new AuditEventEntry(
                            http.Items["CorrelationId"]?.ToString() ?? "-", "BootstrapPasswordFileDeleted", "Succeeded",
                            "ADMIN", admin.Username, "CONSOLE", ip, LogonScenario.Unknown, null,
                            "Deleted plaintext initial-admin-password.txt automatically after admin MFA sign-in."), ct);
                    }
                    catch
                    {
                        // Non-fatal: admin login still proceeds; MustChangePassword forces rotation.
                    }
                }
            }
        }

        return Results.Ok(new
        {
            username = admin.Username,
            role = admin.Role,
            authSource = admin.AuthSource,
            mustChangePassword = admin.MustChangePassword,
            mfaVerified = true
        });
    }

    private static string? ResolveAdAdminRole(AdUserInfo adUser, DomainGate.Infrastructure.ActiveDirectory.AdAdminAuthOptions opts)
    {
        static bool MatchesGroup(AdUserInfo u, string? target)
        {
            if (string.IsNullOrWhiteSpace(target)) return false;
            string normTarget = PolicyEngine.NormalizeGroupTarget(target.Trim());
            return u.MemberOfGroups.Any(g =>
                string.Equals(PolicyEngine.NormalizeGroupTarget(g), normTarget, StringComparison.OrdinalIgnoreCase));
        }

        if (MatchesGroup(adUser, opts.SuperAdminGroup)) return "SuperAdmin";
        if (MatchesGroup(adUser, opts.OperatorGroup)) return "Operator";
        if (MatchesGroup(adUser, opts.AuditorGroup)) return "Auditor";
        return null;
    }

    private static IQueryable<AuditEvent> BuildAuditQuery(
        DomainGateDbContext db,
        string? username,
        string? machineName,
        string? outcome,
        string? eventType,
        DateTimeOffset? from,
        DateTimeOffset? to,
        bool securityAlertsOnly)
    {
        var q = db.AuditEvents.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(username))
        {
            string norm = LogSanitizer.NormalizeUsername(username);
            q = q.Where(e => e.Username == norm);
        }
        if (!string.IsNullOrWhiteSpace(machineName))
        {
            string norm = machineName.Trim().ToUpperInvariant();
            q = q.Where(e => e.MachineName == norm);
        }
        if (!string.IsNullOrWhiteSpace(outcome))
        {
            string norm = outcome.Trim();
            q = q.Where(e => e.Outcome == norm);
        }
        if (!string.IsNullOrWhiteSpace(eventType))
        {
            string norm = eventType.Trim();
            q = q.Where(e => e.EventType == norm);
        }
        if (securityAlertsOnly)
        {
            q = q.Where(e => e.EventType.StartsWith("SecurityAlert_"));
        }
        if (from.HasValue)
        {
            var f = from.Value;
            q = q.Where(e => e.TimestampUtc >= f);
        }
        if (to.HasValue)
        {
            var t = to.Value;
            q = q.Where(e => e.TimestampUtc <= t);
        }
        return q;
    }

    private static string CsvCell(string value)
    {
        string safe = value.Replace("\r", " ").Replace("\n", " ");
        if (safe.Length > 0 && safe[0] is '=' or '+' or '-' or '@' or '\t')
            safe = "'" + safe;
        return "\"" + safe.Replace("\"", "\"\"") + "\"";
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
