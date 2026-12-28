using System.Net;
using System.Reflection;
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
        var endpoints = RelayListenEndpointParser.ParsePublicHttpUrls(capturedConfiguredUrls, internalStatusPort);
        foreach (var ep in endpoints)
        {
            switch (ep.Kind)
            {
                case RelayBindKind.AnyIp:
                    k.ListenAnyIP(ep.Port);
                    break;
                case RelayBindKind.Localhost:
                    k.ListenLocalhost(ep.Port);
                    break;
                case RelayBindKind.SpecificIp:
                    k.Listen(ep.Address!, ep.Port);
                    break;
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

string[] normalizedCorsOrigins = (relayOptions.AllowedPwaCorsOrigins ?? [])
    .Select(o =>
    {
        if (string.IsNullOrWhiteSpace(o)) return null;
        if (!Uri.TryCreate(o.Trim(), UriKind.Absolute, out var uri)) return null;
        bool validScheme = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
            || (relayOptions.AllowInsecureWebPushEndpointsForTests && uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase));
        return validScheme ? uri.GetLeftPart(UriPartial.Authority).TrimEnd('/') : null;
    })
    .Where(o => !string.IsNullOrEmpty(o))
    .Distinct(StringComparer.OrdinalIgnoreCase)
    .ToArray()!;

builder.Services.AddCors(options =>
{
    options.AddPolicy("pwa-cors", policy =>
    {
        if (normalizedCorsOrigins.Length > 0)
        {
            policy.WithOrigins(normalizedCorsOrigins)
                .WithMethods("GET", "POST", "OPTIONS")
                .WithHeaders("Content-Type");
        }
    });
});

builder.Services.AddSingleton(relayOptions);
builder.Services.AddSingleton<IRelayTokenStore, RelayTokenStore>();
builder.Services.AddSingleton<VapidKeyStore>();
builder.Services.AddSingleton<WebPushNotificationSender>();
builder.Services.AddSingleton<IPushNotificationSender>(sp =>
{
    var webPush = sp.GetRequiredService<WebPushNotificationSender>();
    IPushNotificationSender? fcm = null;
    if (!string.IsNullOrWhiteSpace(relayOptions.FcmServiceAccountJsonPath) &&
        File.Exists(relayOptions.FcmServiceAccountJsonPath))
    {
        fcm = new FcmHttpV1PushSender(relayOptions.FcmServiceAccountJsonPath, sp.GetRequiredService<ILogger<FcmHttpV1PushSender>>());
    }
    return new CompositePushNotificationSender(webPush, fcm);
});
builder.Services.AddSingleton<RelayConnectionPool>();

var app = builder.Build();
var startedAtUtc = DateTimeOffset.UtcNow;

// Must run before rate limiting and route handlers so RemoteIpAddress reflects real phone IPs behind TLS proxy.
app.UseForwardedHeaders();
if (normalizedCorsOrigins.Length > 0)
{
    app.UseCors();
}
app.UseRateLimiter();

// Strict security headers on every response (with strict no-unsafe-inline CSP for PWA routes)
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";

    string path = ctx.Request.Path.Value ?? string.Empty;
    if (path.StartsWith("/app", StringComparison.OrdinalIgnoreCase))
    {
        ctx.Response.Headers["Content-Security-Policy"] =
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; " +
            "connect-src 'self' wss: https:; manifest-src 'self'; worker-src 'self'; " +
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        ctx.Response.Headers["Permissions-Policy"] = "camera=(self), geolocation=(), microphone=()";
        if (path.Equals("/app/sw.js", StringComparison.OrdinalIgnoreCase))
        {
            ctx.Response.Headers["Service-Worker-Allowed"] = "/app/";
            ctx.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
        }
        else if (path.EndsWith(".html", StringComparison.OrdinalIgnoreCase) || path is "/app" or "/app/" or "/app/config.json")
        {
            ctx.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
        }
    }
    else
    {
        ctx.Response.Headers["Cache-Control"] = "no-store";
    }

    await next();
});

if (relayOptions.EnablePwa)
{
    string relayAppVersion = (typeof(VapidKeyStore).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
        .Split('+')[0];

    app.MapGet("/", () => Results.Redirect("/app/", permanent: false));
    app.MapGet("/app/config.json", (RelayOptions opts, VapidKeyStore vapid) => Results.Ok(new
    {
        tenantId = opts.TenantId,
        vapidPublicKey = vapid.PublicKeyBase64Url,
        version = relayAppVersion
    }));

    // Exact-path redirect for "/app" (without trailing slash) so minimal-API routing never loops on "/app/".
    app.Use(async (ctx, next) =>
    {
        if (HttpMethods.IsGet(ctx.Request.Method) &&
            string.Equals(ctx.Request.Path.Value, "/app", StringComparison.OrdinalIgnoreCase))
        {
            ctx.Response.Redirect("/app/", permanent: false);
            return;
        }
        await next();
    });

    string pwaRoot = Path.Combine(app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot"), "app");
    if (Directory.Exists(pwaRoot))
    {
        var contentTypes = new Microsoft.AspNetCore.StaticFiles.FileExtensionContentTypeProvider();
        contentTypes.Mappings[".webmanifest"] = "application/manifest+json";
        var pwaProvider = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(pwaRoot);

        app.UseDefaultFiles(new DefaultFilesOptions
        {
            RequestPath = "/app",
            FileProvider = pwaProvider
        });
        app.UseStaticFiles(new StaticFileOptions
        {
            RequestPath = "/app",
            ContentTypeProvider = contentTypes,
            FileProvider = pwaProvider
        });
    }
}

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(25)
});

// Minimal public liveness probe — intentionally omits tenantId, device counts, and server topology.
var healthEp = app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));
if (normalizedCorsOrigins.Length > 0) healthEp.RequireCors("pwa-cors");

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
        enablePwa = opts.EnablePwa,
        pwaCorsOriginsCount = normalizedCorsOrigins.Length,
        connectedServers = pool.ConnectedServerCount,
        connectedPhoneWakeStreams = pool.ConnectedPhoneWakeStreamCount,
        registeredDevices = tokens.Count,
        pushProvider = push.ProviderName,
        fcmEnabled = push.IsFcmConfigured,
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
var rpcEp = app.MapPost("/v1/t/{tenantId}/rpc", async (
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
if (normalizedCorsOrigins.Length > 0) rpcEp.RequireCors("pwa-cors");

// Public VAPID applicationServerKey endpoint for browser PushManager.subscribe()
var vapidEp = app.MapGet("/v1/t/{tenantId}/vapid-public-key", (string tenantId, RelayOptions opts, VapidKeyStore vapid) =>
{
    if (!string.Equals(tenantId.Trim(), opts.TenantId, StringComparison.OrdinalIgnoreCase))
        return Results.NotFound(new { error = "Unknown tenant." });
    return Results.Ok(new { tenantId = opts.TenantId, vapidPublicKey = vapid.PublicKeyBase64Url });
});
if (normalizedCorsOrigins.Length > 0) vapidEp.RequireCors("pwa-cors");

// Phone / PWA -> Relay push token registration (statelessly authorized by DC's signed routingSecret)
var pushTokenEp = app.MapPost("/v1/t/{tenantId}/push-token", async (
    string tenantId,
    HttpContext ctx,
    RelayOptions opts,
    RelayConnectionPool pool,
    IPushNotificationSender pushSender,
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

    string platform = (body?.Platform ?? string.Empty).Trim().ToLowerInvariant();
    int maxTokenLen = platform == "webpush" ? 2048 : 512;

    if (body is null ||
        string.IsNullOrWhiteSpace(body.DeviceRoutingId) ||
        body.DeviceRoutingId.Length > 64 ||
        string.IsNullOrWhiteSpace(body.RoutingSecret) ||
        string.IsNullOrWhiteSpace(body.PushToken) ||
        body.PushToken.Length > maxTokenLen ||
        platform is not ("android" or "ios" or "webpush"))
    {
        return Results.BadRequest(new { error = "Missing or invalid push-token registration fields." });
    }

    if (platform == "webpush" &&
        !WebPushNotificationSender.TryParseAndValidateSubscription(body.PushToken, opts, out _, out string? subErr))
    {
        return Results.BadRequest(new { error = subErr ?? "Invalid Web Push subscription." });
    }

    string canonical = $"DGv2|PUSHREG|{opts.TenantId}|{body.DeviceRoutingId.Trim()}";
    if (!pool.VerifyAgainstAnyAllowedServerKey(canonical, body.RoutingSecret))
        return Results.Unauthorized();

    tokens.Upsert(body.DeviceRoutingId.Trim(), platform, body.PushToken.Trim());
    return Results.Ok(new { registered = true, platform, fcmEnabled = pushSender.IsFcmConfigured });
}).RequireRateLimiting("relay-push-token");
if (normalizedCorsOrigins.Length > 0) pushTokenEp.RequireCors("pwa-cors");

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
