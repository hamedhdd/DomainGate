using System.Net;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Security;

public sealed record AdminSessionInfo(
    Guid AdminId,
    string Username,
    string Role,
    bool MfaVerified,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset LastActivityUtc);

/// <summary>
/// Database-backed opaque session tokens with SHA-256 hash storage, MFA verification state,
/// rotation on privilege/MFA step-up, absolute & idle expiry, and immediate revocation across servers.
/// </summary>
public sealed class AdminSessionStore
{
    public const string CookieName = "domaingate_admin_session";
    private static readonly TimeSpan FullSessionLifetime = TimeSpan.FromHours(8);
    private static readonly TimeSpan PreMfaLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;

    public AdminSessionStore(IServiceScopeFactory scopeFactory, TimeProvider? timeProvider = null)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public string CreateSession(Guid adminId, string username, string role, bool mfaVerified)
    {
        var now = _timeProvider.GetUtcNow();
        string rawToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string hash = HashToken(rawToken);
        var exp = now.Add(mfaVerified ? FullSessionLifetime : PreMfaLifetime);
        var idleCutoff = now - IdleTimeout;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();

        var expired = db.AdminSessions.Where(s => s.ExpiresAtUtc <= now || s.LastActivityUtc < idleCutoff);
        db.AdminSessions.RemoveRange(expired);

        db.AdminSessions.Add(new AdminSession
        {
            TokenHash = hash,
            AdminId = adminId,
            Username = username,
            Role = role,
            MfaVerified = mfaVerified,
            ExpiresAtUtc = exp,
            LastActivityUtc = now
        });
        db.SaveChanges();

        return rawToken;
    }

    /// <summary>
    /// Rotates the session token when upgrading from pre-MFA to MFA-verified (prevents session fixation).
    /// </summary>
    public string? UpgradeToMfaVerified(string oldRawToken)
    {
        var existing = ValidateAndTouch(oldRawToken);
        if (existing is null)
            return null;

        Revoke(oldRawToken);
        return CreateSession(existing.AdminId, existing.Username, existing.Role, mfaVerified: true);
    }

    public AdminSessionInfo? ValidateAndTouch(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            return null;

        string hash = HashToken(rawToken);
        var now = _timeProvider.GetUtcNow();

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();

        var session = db.AdminSessions.FirstOrDefault(s => s.TokenHash == hash);
        if (session is null)
            return null;

        if (now >= session.ExpiresAtUtc || (now - session.LastActivityUtc) > IdleTimeout)
        {
            db.AdminSessions.Remove(session);
            db.SaveChanges();
            return null;
        }

        session.LastActivityUtc = now;
        db.SaveChanges();

        return new AdminSessionInfo(
            session.AdminId,
            session.Username,
            session.Role,
            session.MfaVerified,
            session.ExpiresAtUtc,
            session.LastActivityUtc);
    }

    public void Revoke(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            return;

        string hash = HashToken(rawToken);
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var session = db.AdminSessions.FirstOrDefault(s => s.TokenHash == hash);
        if (session is not null)
        {
            db.AdminSessions.Remove(session);
            db.SaveChanges();
        }
    }

    public void RevokeAllForAdmin(Guid adminId)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var sessions = db.AdminSessions.Where(s => s.AdminId == adminId).ToList();
        if (sessions.Count > 0)
        {
            db.AdminSessions.RemoveRange(sessions);
            db.SaveChanges();
        }
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}

/// <summary>
/// Enforces valid session cookie, live database re-validation (disabled/role-changed/MFA-reset admins are
/// rejected immediately), CSRF custom header + Origin check on mutations, and mandatory MFA verification.
/// </summary>
public sealed class AdminAuthEndpointFilter : IEndpointFilter
{
    private readonly bool _requireMfaVerified;

    public AdminAuthEndpointFilter(bool requireMfaVerified = true)
    {
        _requireMfaVerified = requireMfaVerified;
    }

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var store = http.RequestServices.GetRequiredService<AdminSessionStore>();
        var db = http.RequestServices.GetRequiredService<DomainGateDbContext>();

        if (!http.Request.Cookies.TryGetValue(AdminSessionStore.CookieName, out var token))
            return Results.Unauthorized();

        var session = store.ValidateAndTouch(token);
        if (session is null)
            return Results.Unauthorized();

        // Live database check: immediately reject disabled, role-changed, or MFA-reset admins.
        // Note: LockoutUntilUtc intentionally blocks NEW password logins without terminating an already-authenticated live session
        // (prevents unauthenticated remote lockout DoS against an active admin session).
        var dbAdmin = await db.AdminAccounts.AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == session.AdminId, http.RequestAborted);
        if (dbAdmin is null ||
            !dbAdmin.IsActive ||
            !dbAdmin.Role.Equals(session.Role, StringComparison.OrdinalIgnoreCase) ||
            (session.MfaVerified && !dbAdmin.IsMfaEnrolled))
        {
            store.Revoke(token);
            return Results.Unauthorized();
        }

        if (_requireMfaVerified && !session.MfaVerified)
            return Results.Problem("Admin MFA verification is required.", statusCode: StatusCodes.Status403Forbidden);

        if (_requireMfaVerified && dbAdmin.MustChangePassword)
        {
            string reqPath = http.Request.Path.Value ?? string.Empty;
            bool allowedWhileMustChange =
                reqPath.Equals("/api/v1/admin/me", StringComparison.OrdinalIgnoreCase) ||
                reqPath.Equals("/api/v1/admin/me/change-password", StringComparison.OrdinalIgnoreCase) ||
                reqPath.Equals("/api/v1/admin/logout", StringComparison.OrdinalIgnoreCase);
            if (!allowedWhileMustChange)
                return Results.Problem("Password change required.", statusCode: StatusCodes.Status403Forbidden);
        }

        if (!HttpMethods.IsGet(http.Request.Method) && !HttpMethods.IsHead(http.Request.Method))
        {
            if (http.Request.Headers["X-DomainGate-Csrf"].FirstOrDefault() != "1")
                return Results.Problem("Missing CSRF protection header.", statusCode: StatusCodes.Status403Forbidden);

            var origin = http.Request.Headers.Origin.FirstOrDefault();
            if (!string.IsNullOrEmpty(origin))
            {
                var expectedOrigin = $"{http.Request.Scheme}://{http.Request.Host}";
                if (!origin.Equals(expectedOrigin, StringComparison.OrdinalIgnoreCase))
                    return Results.Problem("Cross-origin mutation rejected.", statusCode: StatusCodes.Status403Forbidden);
            }
        }

        http.Items["AdminSession"] = session;
        http.Items["AdminSessionToken"] = token;
        return await next(context);
    }
}

/// <summary>
/// Optional CIDR network allowlist for /api/v1/admin/* (configured via DomainGate:AdminAllowedCidrs).
/// When configured, rejects non-allowlisted client IPs with 403 before reaching login/lockout handlers.
/// </summary>
public sealed class AdminNetworkAllowlistMiddleware
{
    private readonly RequestDelegate _next;
    private readonly List<IPNetwork> _allowedNetworks = [];

    public AdminNetworkAllowlistMiddleware(
        RequestDelegate next,
        IConfiguration configuration,
        IHostEnvironment environment,
        ILogger<AdminNetworkAllowlistMiddleware> logger)
    {
        _next = next;
        var raw = configuration.GetSection("DomainGate:AdminAllowedCidrs").Get<string[]>();
        if (raw is { Length: > 0 })
        {
            var invalidEntries = new List<string>();
            foreach (var entry in raw)
            {
                if (string.IsNullOrWhiteSpace(entry)) continue;
                var trimmed = entry.Trim();
                if (IPNetwork.TryParse(trimmed, out var net))
                {
                    _allowedNetworks.Add(net);
                }
                else if (IPAddress.TryParse(trimmed, out var ip))
                {
                    int prefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
                    _allowedNetworks.Add(new IPNetwork(ip, prefix));
                }
                else
                {
                    invalidEntries.Add(trimmed);
                }
            }

            if (invalidEntries.Count > 0 || _allowedNetworks.Count == 0)
            {
                throw new InvalidOperationException(
                    $"Invalid DomainGate:AdminAllowedCidrs configuration (bad entries: {string.Join(", ", invalidEntries)}). Refusing to start fail-open; fix CIDR syntax or remove the setting.");
            }
        }
        else if (environment.IsProduction())
        {
            logger.LogWarning(
                "SECURITY WARNING: DomainGate:AdminAllowedCidrs is empty in Production. The Admin Console API (/api/v1/admin/*) is reachable from any network that can connect to this server. Configure DomainGate:AdminAllowedCidrs to restrict management access.");
        }
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (_allowedNetworks.Count > 0 && context.Request.Path.StartsWithSegments("/api/v1/admin", StringComparison.OrdinalIgnoreCase))
        {
            var remote = context.Connection.RemoteIpAddress;
            if (remote is not null && remote.IsIPv4MappedToIPv6)
                remote = remote.MapToIPv4();

            bool allowed = remote is not null && _allowedNetworks.Any(n => n.Contains(remote));
            if (!allowed)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new { error = "Admin API access is restricted to allowlisted management networks." });
                return;
            }
        }

        await _next(context);
    }
}

/// <summary>
/// Optional CIDR network allowlist for /api/v1/self-service/* and /self-service.html
/// (configured via DomainGate:SelfServiceAllowedCidrs). Fail-closed if configured with invalid entries.
/// </summary>
public sealed class SelfServiceNetworkAllowlistMiddleware
{
    private readonly RequestDelegate _next;
    private readonly List<IPNetwork> _allowedNetworks = [];

    public SelfServiceNetworkAllowlistMiddleware(
        RequestDelegate next,
        IConfiguration configuration,
        ILogger<SelfServiceNetworkAllowlistMiddleware> logger)
    {
        _next = next;
        var raw = configuration.GetSection("DomainGate:SelfServiceAllowedCidrs").Get<string[]>();
        if (raw is { Length: > 0 })
        {
            var invalidEntries = new List<string>();
            foreach (var entry in raw)
            {
                if (string.IsNullOrWhiteSpace(entry)) continue;
                var trimmed = entry.Trim();
                if (IPNetwork.TryParse(trimmed, out var net))
                {
                    _allowedNetworks.Add(net);
                }
                else if (IPAddress.TryParse(trimmed, out var ip))
                {
                    int prefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
                    _allowedNetworks.Add(new IPNetwork(ip, prefix));
                }
                else
                {
                    invalidEntries.Add(trimmed);
                }
            }

            if (invalidEntries.Count > 0 || _allowedNetworks.Count == 0)
            {
                throw new InvalidOperationException(
                    $"Invalid DomainGate:SelfServiceAllowedCidrs configuration (bad entries: {string.Join(", ", invalidEntries)}). Refusing to start fail-open; fix CIDR syntax or remove the setting.");
            }
        }
        else if (bool.TryParse(configuration["DomainGate:EnableSelfServicePortal"], out bool ssEnabled) && ssEnabled)
        {
            logger.LogWarning(
                "SECURITY WARNING: DomainGate:EnableSelfServicePortal is enabled without DomainGate:SelfServiceAllowedCidrs. Configure DomainGate:SelfServiceAllowedCidrs to restrict self-service factor changes to internal networks.");
        }
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (_allowedNetworks.Count > 0 &&
            (context.Request.Path.StartsWithSegments("/api/v1/self-service", StringComparison.OrdinalIgnoreCase) ||
             context.Request.Path.Equals("/self-service.html", StringComparison.OrdinalIgnoreCase)))
        {
            var remote = context.Connection.RemoteIpAddress;
            if (remote is not null && remote.IsIPv4MappedToIPv6)
                remote = remote.MapToIPv4();

            bool allowed = remote is not null && _allowedNetworks.Any(n => n.Contains(remote));
            if (!allowed)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new { error = "Self-Service Portal access is restricted to allowlisted internal networks." });
                return;
            }
        }

        await _next(context);
    }
}

/// <summary>
/// Enforces Admin RBAC role authorization (SuperAdmin, Operator, Auditor).
/// </summary>
public sealed class RequireAdminRoleFilter(params string[] allowedRoles) : IEndpointFilter
{
    private readonly HashSet<string> _allowed = new(allowedRoles, StringComparer.OrdinalIgnoreCase);

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var session = context.HttpContext.Items["AdminSession"] as AdminSessionInfo;
        if (session is null)
            return Results.Unauthorized();

        if (!_allowed.Contains(session.Role))
            return Results.Problem("Insufficient admin role privileges.", statusCode: StatusCodes.Status403Forbidden);

        return await next(context);
    }
}
