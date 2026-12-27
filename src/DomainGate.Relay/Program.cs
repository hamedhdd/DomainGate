using System.Net;
using System.Text.Json;
using System.Threading.RateLimiting;
using DomainGate.Relay;
using DomainGate.Relay.Protocol;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

var relayOptions = builder.Configuration.GetSection(RelayOptions.SectionName).Get<RelayOptions>() ?? new RelayOptions();
if (string.IsNullOrWhiteSpace(relayOptions.TenantId))
    relayOptions.TenantId = "default";

int internalStatusPort = relayOptions.InternalStatusPort is > 0 and <= 65535 ? relayOptions.InternalStatusPort : 0;

// Capture configured Urls BEFORE UseUrls() clears Configuration["urls"]
string capturedConfiguredUrls = builder.Configuration["Urls"]
    ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS")
    ?? "http://0.0.0.0:8080";

builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = Math.Clamp(relayOptions.MaxPayloadBytes, 4096, 131072);

    // Optional dedicated loopback-only listener for /internal/status so a reverse proxy on the main port
    // can never forward external traffic to the diagnostics endpoint even if it strips X-Forwarded-For.
    if (internalStatusPort > 0)
    {
        foreach (string rawUrl in capturedConfiguredUrls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (Uri.TryCreate(rawUrl, UriKind.Absolute, out var u))
            {
                if (u.Host is "0.0.0.0" or "*" or "+")
                    k.ListenAnyIP(u.Port);
                else if (IPAddress.TryParse(u.Host, out var ip))
                    k.Listen(ip, u.Port);
                else if (u.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                    k.ListenLocalhost(u.Port);
            }
        }
        k.Listen(IPAddress.Loopback, internalStatusPort);
    }
});

if (internalStatusPort > 0)
{
    // Urls were bound explicitly in ConfigureKestrel alongside the dedicated loopback status port.
    builder.WebHost.UseUrls();
}

builder.Services.Configure<ForwardedHeadersOptions>(opt =>
{
    opt.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    opt.ForwardLimit = 2;
    foreach (var proxyIp in relayOptions.KnownProxies ?? [])
    {
        if (IPAddress.TryParse(proxyIp?.Trim(), out var parsedIp))
            opt.KnownProxies.Add(parsedIp);
    }
    foreach (var cidr in relayOptions.KnownNetworks ?? [])
    {
        if (TryParseIpNetwork(cidr, out var network))
            opt.KnownNetworks.Add(network);
    }
});

// Built-in ASP.NET Core partitioned fixed-window rate limiter (evicts idle partitions automatically — zero memory leak).
int rpcLimit = Math.Clamp(relayOptions.RpcRateLimitPerIpPerMinute, 10, 2000);
builder.Services.AddRateLimiter(opt =>
{
    opt.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    opt.AddPolicy("relay-connect", ctx =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 30,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
    opt.AddPolicy("relay-rpc", ctx =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = rpcLimit,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
    opt.AddPolicy("relay-push-token", ctx =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 30,
                Window = TimeSpan.FromMinutes(5),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
    opt.AddPolicy("relay-wake-stream", ctx =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 60,
                Window = TimeSpan.FromMinutes(5),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
});

builder.Services.AddSingleton(relayOptions);
builder.Services.AddSingleton<IRelayTokenStore, RelayTokenStore>();
builder.Services.AddSingleton<IPushNotificationSender>(sp =>
{
    if (!string.IsNullOrWhiteSpace(relayOptions.FcmServiceAccountJsonPath) &&
        File.Exists(relayOptions.FcmServiceAccountJsonPath))
    {
        return new FcmHttpV1PushSender(relayOptions.FcmServiceAccountJsonPath, sp.GetRequiredService<ILogger<FcmHttpV1PushSender>>());
    }
    return new NoOpPushSender(sp.GetRequiredService<ILogger<NoOpPushSender>>());
});
builder.Services.AddSingleton<RelayConnectionPool>();

var app = builder.Build();
var startedAtUtc = DateTimeOffset.UtcNow;

// Must run before rate limiting and route handlers so RemoteIpAddress reflects real phone IPs behind TLS proxy.
app.UseForwardedHeaders();
app.UseRateLimiter();

// Strict security headers on every response
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Cache-Control"] = "no-store";
    ctx.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    await next();
});

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(25)
});

// Minimal public liveness probe — intentionally omits tenantId, device counts, and server topology.
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

// Operator diagnostics — strictly served ONLY on the dedicated loopback-only InternalStatusPort (when > 0)
// and rejects any request carrying forwarding headers (X-Forwarded-For, X-Original-For, X-Real-IP, Forwarded).
app.MapGet("/internal/status", (
    HttpContext ctx,
    RelayOptions opts,
    RelayConnectionPool pool,
    IPushNotificationSender push,
    IRelayTokenStore tokens) =>
{
    if (internalStatusPort <= 0 || ctx.Connection.LocalPort != internalStatusPort)
        return Results.NotFound();

    var remote = ctx.Connection.RemoteIpAddress;
    if (remote is null || !IPAddress.IsLoopback(remote) || HasAnyProxyHeader(ctx.Request.Headers))
        return Results.NotFound();

    return Results.Ok(new
    {
        status = "healthy",
        service = "DomainGate.Relay",
        tenantId = opts.TenantId,
        connectedServers = pool.ConnectedServerCount,
        connectedPhoneWakeStreams = pool.ConnectedPhoneWakeStreamCount,
        registeredDevices = tokens.Count,
        pushProvider = push.ProviderName,
        allowedServerKeys = opts.GetAllAllowedServerPublicKeyPems().Count,
        uptimeSeconds = (long)(DateTimeOffset.UtcNow - startedAtUtc).TotalSeconds
    });
});

// Outbound-only WebSocket endpoint invoked by the organization's DomainGate.Server(s)
app.MapGet("/v1/connect", async (HttpContext ctx, RelayConnectionPool pool) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest)
        return Results.BadRequest(new { error = "WebSocket upgrade required." });

    string? tenant = ctx.Request.Headers["X-DG-Tenant"].FirstOrDefault();
    string? ts = ctx.Request.Headers["X-DG-Timestamp"].FirstOrDefault();
    string? nonce = ctx.Request.Headers["X-DG-Nonce"].FirstOrDefault();
    string? sig = ctx.Request.Headers["X-DG-Signature"].FirstOrDefault();

    if (!pool.TryValidateConnectHandshake(tenant, ts, nonce, sig))
        return Results.Unauthorized();

    using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
    await pool.HandleServerSocketAsync(ws, ctx.RequestAborted);
    return Results.Empty;
}).RequireRateLimiting("relay-connect");

// Zero-knowledge real-time wake-up WebSocket stream for paired mobile devices (enables instant background push
// notifications even when Firebase FCM is not configured or unavailable on restricted networks).
app.MapGet("/v1/t/{tenantId}/wake-stream", async (
    string tenantId,
    HttpContext ctx,
    RelayOptions opts,
    RelayConnectionPool pool) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest)
        return Results.BadRequest(new { error = "WebSocket upgrade required." });

    if (!string.Equals(tenantId.Trim(), opts.TenantId, StringComparison.OrdinalIgnoreCase))
        return Results.NotFound(new { error = "Unknown tenant." });

    string? routingId = ctx.Request.Headers["X-DG-Routing-Id"].FirstOrDefault();
    string? routingSecret = ctx.Request.Headers["X-DG-Routing-Secret"].FirstOrDefault();

    if (string.IsNullOrWhiteSpace(routingId) || routingId.Length > 64 || string.IsNullOrWhiteSpace(routingSecret))
        return Results.Unauthorized();

    string canonical = $"DGv2|PUSHREG|{opts.TenantId}|{routingId.Trim()}";
    if (!pool.VerifyAgainstAnyAllowedServerKey(canonical, routingSecret))
        return Results.Unauthorized();

    using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
    await pool.HandlePhoneWakeStreamAsync(routingId.Trim(), ws, ctx.RequestAborted);
    return Results.Empty;
}).RequireRateLimiting("relay-wake-stream");

// Phone -> Relay -> DC opaque RPC endpoint (zero payload logging, strict 10s timeout)
app.MapPost("/v1/t/{tenantId}/rpc", async (
    string tenantId,
    HttpContext ctx,
    RelayOptions opts,
    RelayConnectionPool pool) =>
{
    if (!string.Equals(tenantId.Trim(), opts.TenantId, StringComparison.OrdinalIgnoreCase))
        return Results.NotFound(new { error = "Unknown tenant." });

    RelayRpcRequest? req;
    try
    {
        req = await JsonSerializer.DeserializeAsync<RelayRpcRequest>(ctx.Request.Body, RelayJson.Options, ctx.RequestAborted);
    }
    catch
    {
        return Results.BadRequest(new { error = "Invalid RPC envelope." });
    }

    if (req is null || req.Action is not ("pair" or "pending" or "respond"))
        return Results.BadRequest(new { error = "Unsupported RPC action." });

    if (!RelayCrypto.IsValidClientNonce(req.ClientNonce))
        return Results.BadRequest(new { error = "A fresh random clientNonce is required." });

    // Attach observed phone client IP (already resolved via ForwardedHeaders if behind a configured proxy)
    string clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var forwarded = req with { ClientIp = clientIp };

    var (available, resp) = await pool.ForwardRpcAsync(forwarded, ctx.RequestAborted);
    if (!available)
        return Results.Json(new { error = "Your organization's authentication server is currently unreachable." }, statusCode: StatusCodes.Status503ServiceUnavailable);

    if (resp is null)
        return Results.Json(new { error = "Authentication server did not reply in time." }, statusCode: StatusCodes.Status504GatewayTimeout);

    if (!string.IsNullOrWhiteSpace(resp.RequestId))
        ctx.Response.Headers["X-DG-Request-Id"] = resp.RequestId;
    return Results.Json(resp, RelayJson.Options, statusCode: StatusCodes.Status200OK);
}).RequireRateLimiting("relay-rpc");

// Phone -> Relay push token registration (statelessly authorized by DC's signed routingSecret)
app.MapPost("/v1/t/{tenantId}/push-token", async (
    string tenantId,
    HttpContext ctx,
    RelayOptions opts,
    RelayConnectionPool pool,
    IRelayTokenStore tokens) =>
{
    if (!string.Equals(tenantId.Trim(), opts.TenantId, StringComparison.OrdinalIgnoreCase))
        return Results.NotFound(new { error = "Unknown tenant." });

    RegisterPushTokenRequest? body;
    try
    {
        body = await JsonSerializer.DeserializeAsync<RegisterPushTokenRequest>(ctx.Request.Body, RelayJson.Options, ctx.RequestAborted);
    }
    catch
    {
        return Results.BadRequest(new { error = "Invalid push-token payload." });
    }

    if (body is null ||
        string.IsNullOrWhiteSpace(body.DeviceRoutingId) ||
        body.DeviceRoutingId.Length > 64 ||
        string.IsNullOrWhiteSpace(body.RoutingSecret) ||
        string.IsNullOrWhiteSpace(body.PushToken) ||
        body.PushToken.Length > 512 ||
        body.Platform is not ("android" or "ios"))
    {
        return Results.BadRequest(new { error = "Missing or invalid push-token registration fields." });
    }

    string canonical = $"DGv2|PUSHREG|{opts.TenantId}|{body.DeviceRoutingId.Trim()}";
    if (!pool.VerifyAgainstAnyAllowedServerKey(canonical, body.RoutingSecret))
        return Results.Unauthorized();

    tokens.Upsert(body.DeviceRoutingId.Trim(), body.Platform, body.PushToken.Trim());
    return Results.Ok(new { registered = true });
}).RequireRateLimiting("relay-push-token");

app.Run();

static bool HasAnyProxyHeader(IHeaderDictionary headers) =>
    headers.ContainsKey("X-Forwarded-For") ||
    headers.ContainsKey("X-Original-For") ||
    headers.ContainsKey("X-Real-IP") ||
    headers.ContainsKey("Forwarded") ||
    headers.ContainsKey("X-Forwarded-Host");

static bool TryParseIpNetwork(string? cidr, out Microsoft.AspNetCore.HttpOverrides.IPNetwork network)
{
    network = default!;
    if (string.IsNullOrWhiteSpace(cidr)) return false;
    string[] parts = cidr.Trim().Split('/', 2);
    if (parts.Length != 2) return false;
    if (!IPAddress.TryParse(parts[0], out var ip)) return false;
    if (!int.TryParse(parts[1], out int prefix)) return false;
    int maxPrefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
    if (prefix < 0 || prefix > maxPrefix) return false;
    network = new Microsoft.AspNetCore.HttpOverrides.IPNetwork(ip, prefix);
    return true;
}

public partial class RelayProgram { }
