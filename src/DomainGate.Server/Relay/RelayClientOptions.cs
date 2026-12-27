namespace DomainGate.Server.Relay;

/// <summary>
/// Outbound Relay configuration for DomainGate.Server (DomainGate:Relay).
/// When Url is set, the server operates in Relay-Only mode (outbound WSS:443 only; zero inbound phone ports).
/// </summary>
public sealed class RelayClientOptions
{
    public const string SectionName = "DomainGate:Relay";

    /// <summary>
    /// Public HTTPS base URL of the organization's dedicated DomainGate.Relay (e.g. "https://relay.example.com").
    /// Also embedded in mobile pairing QR codes.
    /// </summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// Tenant identifier matching Relay:TenantId on the dedicated DomainGate.Relay instance.
    /// </summary>
    public string TenantId { get; set; } = "default";

    /// <summary>
    /// Optional outbound HTTP CONNECT proxy URL (e.g. "http://proxy.corp.local:8080") for restricted DCs.
    /// </summary>
    public string? ProxyUrl { get; set; }

    /// <summary>
    /// When true, /api/v1/mobile/* direct HTTP endpoints are disabled so all mobile traffic flows strictly through the Relay.
    /// Automatically defaults to true whenever Url is configured unless explicitly overridden.
    /// </summary>
    public bool? DisableDirectMobileRoutes { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Url);

    public bool EffectiveDisableDirectMobileRoutes =>
        DisableDirectMobileRoutes ?? IsConfigured;

    public string NormalizedHttpBaseUrl => Url.Trim().TrimEnd('/');

    public Uri BuildWebSocketConnectUri()
    {
        string raw = NormalizedHttpBaseUrl;
        if (raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            raw = "wss://" + raw["https://".Length..];
        else if (raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            raw = "ws://" + raw["http://".Length..];

        if (!raw.EndsWith("/v1/connect", StringComparison.OrdinalIgnoreCase))
            raw += "/v1/connect";

        return new Uri(raw, UriKind.Absolute);
    }
}
