using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace DomainGate.Server.Security;

public sealed record AdminSessionInfo(Guid AdminId, string Username, string Role, DateTimeOffset ExpiresAtUtc, DateTimeOffset LastActivityUtc);

/// <summary>
/// Server-managed opaque session tokens with SHA-256 storage, absolute & idle expiry, and immediate revocation.
/// </summary>
public sealed class AdminSessionStore
{
    public const string CookieName = "domaingate_admin_session";
    private static readonly TimeSpan AbsoluteLifetime = TimeSpan.FromHours(8);
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);

    private readonly ConcurrentDictionary<string, AdminSessionInfo> _sessions = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    public AdminSessionStore(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public string CreateSession(Guid adminId, string username, string role)
    {
        var now = _timeProvider.GetUtcNow();
        string rawToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string hash = HashToken(rawToken);

        _sessions[hash] = new AdminSessionInfo(adminId, username, role, now.Add(AbsoluteLifetime), now);
        return rawToken;
    }

    public AdminSessionInfo? ValidateAndTouch(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            return null;

        string hash = HashToken(rawToken);
        if (!_sessions.TryGetValue(hash, out var session))
            return null;

        var now = _timeProvider.GetUtcNow();
        if (now >= session.ExpiresAtUtc || (now - session.LastActivityUtc) > IdleTimeout)
        {
            _sessions.TryRemove(hash, out _);
            return null;
        }

        var updated = session with { LastActivityUtc = now };
        _sessions[hash] = updated;
        return updated;
    }

    public void Revoke(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            return;

        _sessions.TryRemove(HashToken(rawToken), out _);
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}

public sealed class AdminAuthEndpointFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var store = http.RequestServices.GetRequiredService<AdminSessionStore>();

        if (!http.Request.Cookies.TryGetValue(AdminSessionStore.CookieName, out var token))
            return Results.Unauthorized();

        var session = store.ValidateAndTouch(token);
        if (session is null)
            return Results.Unauthorized();

        // CSRF defense on state-changing requests: require explicit custom header + matching origin when sent.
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
        return await next(context);
    }
}
