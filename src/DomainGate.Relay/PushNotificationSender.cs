using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Relay.Protocol;

namespace DomainGate.Relay;

public sealed record PushWakeupDeliveryResult(bool Sent, bool TokenUnregistered = false);

/// <summary>
/// Extensible OCP/DIP seam for waking mobile devices with opaque push messages.
/// Implementations: FcmHttpV1PushSender (Android FCM), NoOpPushSender (dev/polling-only),
/// and future ApnsPushSender (iOS) or PushWakeupGatewaySender (shared-app model).
/// </summary>
public interface IPushNotificationSender
{
    bool IsConfigured { get; }
    bool IsFcmConfigured => false;
    string ProviderName { get; }
    Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default);
}

public sealed class NoOpPushSender(ILogger<NoOpPushSender> logger) : IPushNotificationSender
{
    public bool IsConfigured => false;
    public string ProviderName => "None (Polling/Pull-to-Refresh)";

    public Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default)
    {
        logger.LogDebug("No push provider configured; skipping FCM/APNs wake for routingId {RoutingId}.", target.DeviceRoutingId);
        return Task.FromResult(new PushWakeupDeliveryResult(false));
    }
}

/// <summary>
/// Pure .NET 9 Google FCM HTTP v1 sender using a Firebase Service Account JSON file
/// (RSA-SHA256 OAuth2 JWT assertion, zero external NuGet dependencies).
/// Sends strictly opaque high-priority data-only messages so Google never sees usernames, machines, or IPs.
/// Detects HTTP 404 / UNREGISTERED tokens so the Relay evicts stale registrations automatically.
/// </summary>
public sealed class FcmHttpV1PushSender : IPushNotificationSender, IDisposable
{
    private const string FcmScope = "https://www.googleapis.com/auth/firebase.messaging";
    private readonly string _projectId;
    private readonly string _clientEmail;
    private readonly string _tokenUri;
    private readonly RSA _privateKey;
    private readonly HttpClient _http;
    private readonly ILogger<FcmHttpV1PushSender> _logger;
    private readonly SemaphoreSlim _tokenLock = new(1, 1);
    private string? _cachedAccessToken;
    private DateTimeOffset _accessTokenExpiresUtc = DateTimeOffset.MinValue;

    public bool IsConfigured => true;
    public bool IsFcmConfigured => true;
    public string ProviderName => $"FCM HTTP v1 ({_projectId})";

    public FcmHttpV1PushSender(string serviceAccountJsonPath, ILogger<FcmHttpV1PushSender> logger)
    {
        _logger = logger;
        using var doc = JsonDocument.Parse(File.ReadAllText(serviceAccountJsonPath));
        var root = doc.RootElement;
        _projectId = root.GetProperty("project_id").GetString() ?? throw new InvalidOperationException("Firebase JSON missing project_id.");
        _clientEmail = root.GetProperty("client_email").GetString() ?? throw new InvalidOperationException("Firebase JSON missing client_email.");
        _tokenUri = root.TryGetProperty("token_uri", out var tu) && !string.IsNullOrWhiteSpace(tu.GetString())
            ? tu.GetString()!
            : "https://oauth2.googleapis.com/token";
        string privateKeyPem = root.GetProperty("private_key").GetString() ?? throw new InvalidOperationException("Firebase JSON missing private_key.");

        _privateKey = RSA.Create();
        _privateKey.ImportFromPem(privateKeyPem);
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
    }

    public async Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default)
    {
        if (!string.Equals(target.Platform, "android", StringComparison.OrdinalIgnoreCase))
            return new PushWakeupDeliveryResult(false);

        try
        {
            string accessToken = await GetAccessTokenAsync(ct);
            string url = $"https://fcm.googleapis.com/v1/projects/{_projectId}/messages:send";

            // High-priority data-only wakeup: strictly opaque challengeId + expiry, zero PII/machine details.
            var payload = new
            {
                message = new
                {
                    token = target.PushToken,
                    android = new
                    {
                        priority = "HIGH",
                        ttl = "60s"
                    },
                    data = new Dictionary<string, string>
                    {
                        ["type"] = "dg_wake",
                        ["challengeId"] = wake.ChallengeId.ToString("N"),
                        ["expiresAtUtc"] = wake.ExpiresAtUtc.ToString("O")
                    }
                }
            };

            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
            };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

            using var resp = await _http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
            {
                string errBody = await resp.Content.ReadAsStringAsync(ct);
                bool unregistered = resp.StatusCode == HttpStatusCode.NotFound
                    || errBody.Contains("UNREGISTERED", StringComparison.OrdinalIgnoreCase);

                _logger.LogWarning(
                    "FCM HTTP v1 send returned HTTP {StatusCode} for routingId {RoutingId} (unregistered={Unregistered}).",
                    (int)resp.StatusCode, target.DeviceRoutingId, unregistered);
                return new PushWakeupDeliveryResult(false, TokenUnregistered: unregistered);
            }
            return new PushWakeupDeliveryResult(true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "FCM HTTP v1 wakeup failed for routingId {RoutingId}.", target.DeviceRoutingId);
            return new PushWakeupDeliveryResult(false);
        }
    }

    private async Task<string> GetAccessTokenAsync(CancellationToken ct)
    {
        if (_cachedAccessToken is not null && DateTimeOffset.UtcNow < _accessTokenExpiresUtc.AddMinutes(-2))
            return _cachedAccessToken;

        await _tokenLock.WaitAsync(ct);
        try
        {
            if (_cachedAccessToken is not null && DateTimeOffset.UtcNow < _accessTokenExpiresUtc.AddMinutes(-2))
                return _cachedAccessToken;

            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            string headerB64 = RelayCrypto.Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"typ\":\"JWT\"}"));
            string claimsJson = JsonSerializer.Serialize(new
            {
                iss = _clientEmail,
                scope = FcmScope,
                aud = _tokenUri,
                iat = now,
                exp = now + 3600
            });
            string claimsB64 = RelayCrypto.Base64UrlEncode(Encoding.UTF8.GetBytes(claimsJson));
            string signingInput = $"{headerB64}.{claimsB64}";
            byte[] sig = _privateKey.SignData(Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            string jwt = $"{signingInput}.{RelayCrypto.Base64UrlEncode(sig)}";

            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
                ["assertion"] = jwt
            });
            using var resp = await _http.PostAsync(_tokenUri, form, ct);
            resp.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            _cachedAccessToken = doc.RootElement.GetProperty("access_token").GetString()!;
            int expiresIn = doc.RootElement.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 3600;
            _accessTokenExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(expiresIn);
            return _cachedAccessToken;
        }
        finally
        {
            _tokenLock.Release();
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _privateKey.Dispose();
        _tokenLock.Dispose();
    }
}
