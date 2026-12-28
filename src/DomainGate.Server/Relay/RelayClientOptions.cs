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
    /// Also embedded in mobile pairing QR codes. Plaintext http:// is strictly refused unless
    /// <see cref="AllowInsecureHttpForDevelopment"/> is explicitly enabled.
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

    /// <summary>
    /// Maximum number of concurrent in-flight Relay RPC dispatches processed by this DC node.
    /// Excess requests receive an immediate signed HTTP 429 response to prevent DC thread-pool/DB exhaustion.
    /// </summary>
    public int MaxConcurrentRpcs { get; set; } = 32;

    /// <summary>
    /// Optional separate origin where the DomainGate PWA is hosted (e.g. "https://mfa.corp.example").
    /// When omitted, defaults to the scheme+authority origin of <see cref="Url"/>.
    /// Used authoritatively by the Domain Controller to verify WebAuthn origin and rpIdHash on PWA approvals.
    /// </summary>
    public string? PwaOrigin { get; set; }

    /// <summary>
    /// Development/test-only override permitting plaintext http:// / ws:// Relay URLs.
    /// Must remain false in production so device bearer tokens and RPC frames always travel over TLS.
    /// </summary>
    public bool AllowInsecureHttpForDevelopment { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Url);

    public bool EffectiveDisableDirectMobileRoutes =>
        DisableDirectMobileRoutes ?? IsConfigured;

    public string NormalizedHttpBaseUrl => Url.Trim().TrimEnd('/');

    public string GetExpectedPwaOrigin()
    {
        string raw = !string.IsNullOrWhiteSpace(PwaOrigin) ? PwaOrigin.Trim() : NormalizedHttpBaseUrl;
        if (Uri.TryCreate(raw, UriKind.Absolute, out var uri) &&
            (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
             (AllowInsecureHttpForDevelopment && uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))))
        {
            return uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        }
        return string.Empty;
    }

    public string GetExpectedPwaRpId()
    {
        string origin = GetExpectedPwaOrigin();
        return Uri.TryCreate(origin, UriKind.Absolute, out var uri) ? uri.Host.ToLowerInvariant() : string.Empty;
    }

    /// <summary>
    /// True ONLY when <see cref="PwaOrigin"/> is explicitly configured and its hostname differs from <see cref="Url"/>.
    /// Required before privileged / Tier-0 AD accounts may ever use web-app authenticators.
    /// </summary>
    public bool IsPwaHostedSeparately =>
        DomainGate.Infrastructure.InfrastructureServiceCollectionExtensions.IsSeparatePwaOrigin(
            Url, PwaOrigin, AllowInsecureHttpForDevelopment);

    public Uri BuildWebSocketConnectUri()
    {
        string raw = NormalizedHttpBaseUrl;
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var parsed))
            throw new InvalidOperationException($"Invalid Relay URL '{raw}'.");

        string wsScheme;
        if (parsed.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
            parsed.Scheme.Equals("wss", StringComparison.OrdinalIgnoreCase))
        {
            wsScheme = "wss";
        }
        else if (parsed.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) ||
                 parsed.Scheme.Equals("ws", StringComparison.OrdinalIgnoreCase))
        {
            if (!AllowInsecureHttpForDevelopment)
            {
                throw new InvalidOperationException(
                    "Refusing insecure plaintext http:// or ws:// Relay URL. Configure an https:// Relay URL " +
                    "(or set DomainGate:Relay:AllowInsecureHttpForDevelopment=true strictly for local tests).");
            }
            wsScheme = "ws";
        }
        else
        {
            throw new InvalidOperationException($"Unsupported Relay URL scheme '{parsed.Scheme}'. Only https:// is allowed.");
        }

        string path = parsed.AbsolutePath.TrimEnd('/');
        if (!path.EndsWith("/v1/connect", StringComparison.OrdinalIgnoreCase))
            path += "/v1/connect";

        var ub = new UriBuilder(parsed)
        {
            Scheme = wsScheme,
            Path = path
        };
        return ub.Uri;
    }
}
