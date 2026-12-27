using System.Collections.Concurrent;
using System.Text.Json;
using DomainGate.Relay;
using DomainGate.Relay.Protocol;

var builder = WebApplication.CreateBuilder(args);

var relayOptions = builder.Configuration.GetSection(RelayOptions.SectionName).Get<RelayOptions>() ?? new RelayOptions();
if (string.IsNullOrWhiteSpace(relayOptions.TenantId))
    relayOptions.TenantId = "default";

builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = Math.Clamp(relayOptions.MaxPayloadBytes, 4096, 131072);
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

// Simple sliding-window per-IP rate limiter (zero DB needed on stateless Relay)
var ipWindows = new ConcurrentDictionary<string, ConcurrentQueue<DateTimeOffset>>();
bool AllowIp(HttpContext ctx, string bucket, int limit, TimeSpan window)
{
    string ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var q = ipWindows.GetOrAdd($"{bucket}:{ip}", _ => new ConcurrentQueue<DateTimeOffset>());
    var now = DateTimeOffset.UtcNow;
    var cutoff = now - window;
    while (q.TryPeek(out var oldest) && oldest <= cutoff) q.TryDequeue(out _);
    if (q.Count >= limit) return false;
    q.Enqueue(now);
    return true;
}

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

app.MapGet("/health", (RelayOptions opts, RelayConnectionPool pool, IPushNotificationSender push, IRelayTokenStore tokens) =>
    Results.Ok(new
    {
        status = "healthy",
        service = "DomainGate.Relay",
        tenantId = opts.TenantId,
        connectedServers = pool.ConnectedServerCount,
        registeredDevices = tokens.Count,
        pushProvider = push.ProviderName,
        uptimeSeconds = (long)(DateTimeOffset.UtcNow - startedAtUtc).TotalSeconds
    }));

// Outbound-only WebSocket endpoint invoked by the organization's DomainGate.Server(s)
app.MapGet("/v1/connect", async (HttpContext ctx, RelayConnectionPool pool) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest)
        return Results.BadRequest(new { error = "WebSocket upgrade required." });

    if (!AllowIp(ctx, "connect", 30, TimeSpan.FromMinutes(1)))
        return Results.StatusCode(StatusCodes.Status429TooManyRequests);

    string? tenant = ctx.Request.Headers["X-DG-Tenant"].FirstOrDefault();
    string? ts = ctx.Request.Headers["X-DG-Timestamp"].FirstOrDefault();
    string? nonce = ctx.Request.Headers["X-DG-Nonce"].FirstOrDefault();
    string? sig = ctx.Request.Headers["X-DG-Signature"].FirstOrDefault();

    if (!pool.TryValidateConnectHandshake(tenant, ts, nonce, sig))
        return Results.Unauthorized();

    using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
    await pool.HandleServerSocketAsync(ws, ctx.RequestAborted);
    return Results.Empty;
});

// Phone -> Relay -> DC opaque RPC endpoint (zero payload logging, strict 10s timeout)
app.MapPost("/v1/t/{tenantId}/rpc", async (
    string tenantId,
    HttpContext ctx,
    RelayOptions opts,
    RelayConnectionPool pool) =>
{
    if (!AllowIp(ctx, "rpc", 120, TimeSpan.FromMinutes(1)))
        return Results.StatusCode(StatusCodes.Status429TooManyRequests);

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

    // Attach observed phone client IP for DC audit telemetry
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
});

// Phone -> Relay push token registration (statelessly authorized by DC's signed routingSecret)
app.MapPost("/v1/t/{tenantId}/push-token", async (
    string tenantId,
    HttpContext ctx,
    RelayOptions opts,
    IRelayTokenStore tokens) =>
{
    if (!AllowIp(ctx, "push-token", 30, TimeSpan.FromMinutes(5)))
        return Results.StatusCode(StatusCodes.Status429TooManyRequests);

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
    if (!RelayCrypto.VerifyUtf8SignaturePem(opts.AllowedServerPublicKeyPem, canonical, body.RoutingSecret))
        return Results.Unauthorized();

    tokens.Upsert(body.DeviceRoutingId.Trim(), body.Platform, body.PushToken.Trim());
    return Results.Ok(new { registered = true });
});

app.Run();

public partial class RelayProgram { }
