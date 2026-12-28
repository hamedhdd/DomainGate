using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using DomainGate.Relay.Protocol;

namespace DomainGate.Relay;

public sealed record WebPushSubscriptionPayload(
    string Endpoint,
    string P256dh,
    string Auth);

/// <summary>
/// Pure .NET 9 W3C Web Push sender (RFC 8291 aes128gcm + RFC 8292 VAPID ES256).
/// Delivers opaque { type: "dg_wake", challengeId, expiresAtUtc } wake notifications directly to
/// Apple iOS 16.4+ Safari (web.push.apple.com), Google Chrome/Android (fcm.googleapis.com),
/// Mozilla Firefox, and Microsoft Edge without Firebase or Apple Developer credentials.
///
/// SSRF Defense-in-Depth:
/// 1. Only allows HTTPS endpoints on well-known browser push host suffixes (or configured extras).
/// 2. Connects through a custom SocketsHttpHandler.ConnectCallback that refuses loopback, private
///    RFC1918, link-local (169.254.0.0/16), CGNAT, and IPv6 ULA/link-local addresses.
/// </summary>
public sealed class WebPushNotificationSender : IPushNotificationSender, IDisposable
{
    private static readonly string[] DefaultAllowedHostSuffixes =
    [
        ".push.apple.com",
        "fcm.googleapis.com",
        ".fcm.googleapis.com",
        "android.googleapis.com",
        "updates.push.services.mozilla.com",
        ".push.services.mozilla.com",
        ".notify.windows.com",
        "jmt17.google.com"
    ];

    private readonly VapidKeyStore _vapid;
    private readonly RelayOptions _options;
    private readonly HttpClient _http;
    private readonly ILogger<WebPushNotificationSender> _logger;

    public bool IsConfigured => true;
    public string ProviderName => "WebPush (VAPID)";

    public WebPushNotificationSender(
        VapidKeyStore vapid,
        RelayOptions options,
        ILogger<WebPushNotificationSender> logger,
        HttpMessageHandler? customHandlerForTests = null)
    {
        _vapid = vapid;
        _options = options;
        _logger = logger;

        var handler = customHandlerForTests ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            ConnectCallback = async (context, ct) =>
            {
                var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
                foreach (var addr in addresses)
                {
                    if (!options.AllowInsecureWebPushEndpointsForTests && IsBlockedPrivateOrLocalIp(addr))
                    {
                        throw new InvalidOperationException(
                            $"Blocked Web Push connection to private/local IP address '{addr}' for host '{context.DnsEndPoint.Host}'.");
                    }
                }
                if (addresses.Length == 0)
                    throw new SocketException((int)SocketError.HostNotFound);

                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };

        _http = new HttpClient(handler, disposeHandler: customHandlerForTests is null)
        {
            Timeout = TimeSpan.FromSeconds(8)
        };
    }

    public static bool TryParseAndValidateSubscription(
        string rawJson,
        RelayOptions options,
        out WebPushSubscriptionPayload? subscription,
        out string? error)
    {
        subscription = null;
        error = null;
        if (string.IsNullOrWhiteSpace(rawJson) || rawJson.Length > 2048)
        {
            error = "Web Push subscription payload is empty or exceeds maximum length.";
            return false;
        }

        WebPushSubscriptionPayload? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<WebPushSubscriptionPayload>(rawJson, RelayJson.Options);
        }
        catch
        {
            error = "Invalid Web Push subscription JSON.";
            return false;
        }

        if (parsed is null ||
            string.IsNullOrWhiteSpace(parsed.Endpoint) ||
            string.IsNullOrWhiteSpace(parsed.P256dh) ||
            string.IsNullOrWhiteSpace(parsed.Auth))
        {
            error = "Web Push subscription requires endpoint, p256dh, and auth.";
            return false;
        }

        if (!Uri.TryCreate(parsed.Endpoint.Trim(), UriKind.Absolute, out var uri))
        {
            error = "Web Push endpoint is not a valid absolute URL.";
            return false;
        }

        bool allowedScheme = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
            || (options.AllowInsecureWebPushEndpointsForTests && uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase));
        if (!allowedScheme)
        {
            error = "Web Push endpoint must use https://.";
            return false;
        }

        if (!options.AllowInsecureWebPushEndpointsForTests && !IsAllowedPushHost(uri.Host, options.AllowedWebPushHosts))
        {
            error = $"Web Push endpoint host '{uri.Host}' is not in the allowed browser push service list.";
            return false;
        }

        try
        {
            byte[] p256 = RelayCrypto.Base64UrlDecode(parsed.P256dh.Trim());
            byte[] auth = RelayCrypto.Base64UrlDecode(parsed.Auth.Trim());
            if (p256.Length != 65 || p256[0] != 0x04)
            {
                error = "Invalid Web Push p256dh key (expected 65-byte uncompressed P-256 key).";
                return false;
            }
            if (auth.Length != 16)
            {
                error = "Invalid Web Push auth secret (expected 16 bytes).";
                return false;
            }
        }
        catch
        {
            error = "Invalid base64url encoding in Web Push p256dh/auth keys.";
            return false;
        }

        subscription = new WebPushSubscriptionPayload(parsed.Endpoint.Trim(), parsed.P256dh.Trim(), parsed.Auth.Trim());
        return true;
    }

    public async Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default)
    {
        if (!string.Equals(target.Platform, "webpush", StringComparison.OrdinalIgnoreCase))
            return new PushWakeupDeliveryResult(false);

        if (!TryParseAndValidateSubscription(target.PushToken, _options, out var sub, out var err) || sub is null)
        {
            _logger.LogWarning("Invalid stored Web Push subscription for routingId {RoutingId}: {Error}", target.DeviceRoutingId, err);
            return new PushWakeupDeliveryResult(false, TokenUnregistered: true);
        }

        try
        {
            var endpointUri = new Uri(sub.Endpoint);
            string audience = $"{endpointUri.Scheme}://{endpointUri.Authority}";

            // Strictly opaque wake payload: ZERO username, machine name, or source IP sent to Apple/Google/Mozilla.
            byte[] wakeJsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
            {
                type = "dg_wake",
                challengeId = wake.ChallengeId.ToString("N"),
                expiresAtUtc = wake.ExpiresAtUtc.ToString("O")
            }));

            byte[] encryptedBody = WebPushCrypto.EncryptAes128Gcm(sub.P256dh, sub.Auth, wakeJsonBytes);

            using var req = new HttpRequestMessage(HttpMethod.Post, endpointUri)
            {
                Content = new ByteArrayContent(encryptedBody)
            };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            req.Content.Headers.ContentEncoding.Add("aes128gcm");
            req.Headers.TryAddWithoutValidation("Authorization", _vapid.BuildAuthorizationHeaderValue(audience));
            req.Headers.TryAddWithoutValidation("TTL", "60");
            req.Headers.TryAddWithoutValidation("Urgency", "high");

            using var resp = await _http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
            {
                bool unregistered = resp.StatusCode is HttpStatusCode.Gone or HttpStatusCode.NotFound;
                _logger.LogWarning(
                    "Web Push send to {Host} returned HTTP {StatusCode} for routingId {RoutingId} (unregistered={Unregistered}).",
                    endpointUri.Host, (int)resp.StatusCode, target.DeviceRoutingId, unregistered);
                return new PushWakeupDeliveryResult(false, TokenUnregistered: unregistered);
            }

            return new PushWakeupDeliveryResult(true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Web Push wakeup failed for routingId {RoutingId}.", target.DeviceRoutingId);
            return new PushWakeupDeliveryResult(false);
        }
    }

    public static bool IsAllowedPushHost(string host, string[]? extraAllowedHosts)
    {
        string h = (host ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(h) || IPAddress.TryParse(h, out _))
            return false;

        foreach (string suffix in DefaultAllowedHostSuffixes)
        {
            if (suffix.StartsWith('.'))
            {
                if (h.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && h.Length > suffix.Length)
                    return true;
            }
            else if (h.Equals(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (extraAllowedHosts is not null)
        {
            foreach (string raw in extraAllowedHosts)
            {
                string allowed = (raw ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
                if (string.IsNullOrEmpty(allowed)) continue;
                if (allowed.StartsWith('.'))
                {
                    if (h.EndsWith(allowed, StringComparison.OrdinalIgnoreCase) && h.Length > allowed.Length)
                        return true;
                }
                else if (h.Equals(allowed, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsBlockedPrivateOrLocalIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            return true;

        byte[] b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
        {
            if (b[0] == 0) return true;                                  // 0.0.0.0/8
            if (b[0] == 10) return true;                                 // 10.0.0.0/8
            if (b[0] == 127) return true;                                // 127.0.0.0/8
            if (b[0] == 169 && b[1] == 254) return true;                 // 169.254.0.0/16 (link-local / cloud metadata)
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;    // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return true;                 // 192.168.0.0/16
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;   // 100.64.0.0/10 (CGNAT / Tailscale)
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast) return true;
            if ((b[0] & 0xFE) == 0xFC) return true; // fc00::/7 (Unique Local Address)
            return false;
        }

        return true;
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>
/// Routes opaque wake-ups to the matching push transport by platform ("webpush" -> VAPID Web Push,
/// "android" -> FCM HTTP v1 when configured) following OCP/DIP.
/// </summary>
public sealed class CompositePushNotificationSender(
    WebPushNotificationSender webPush,
    IPushNotificationSender? fcmSender = null) : IPushNotificationSender
{
    public bool IsConfigured => webPush.IsConfigured || (fcmSender?.IsConfigured ?? false);
    public bool IsFcmConfigured => fcmSender is { IsFcmConfigured: true };

    public string ProviderName =>
        fcmSender is { IsConfigured: true }
            ? $"{fcmSender.ProviderName} + {webPush.ProviderName}"
            : webPush.ProviderName;

    public Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default)
    {
        if (string.Equals(target.Platform, "webpush", StringComparison.OrdinalIgnoreCase))
            return webPush.SendWakeupAsync(target, wake, ct);

        if (fcmSender is { IsConfigured: true })
            return fcmSender.SendWakeupAsync(target, wake, ct);

        return Task.FromResult(new PushWakeupDeliveryResult(false));
    }
}
