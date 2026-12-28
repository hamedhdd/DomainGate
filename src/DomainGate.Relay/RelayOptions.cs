namespace DomainGate.Relay;

/// <summary>
/// Configuration for a dedicated, single-tenant DomainGate.Relay deployment.
/// Each customer/organization deploys their own isolated Relay instance holding zero user data.
/// </summary>
public sealed class RelayOptions
{
    public const string SectionName = "Relay";

    /// <summary>
    /// Tenant identifier matching DomainGate:Relay:TenantId on the organization's Auth Server(s).
    /// </summary>
    public string TenantId { get; set; } = "default";

    /// <summary>
    /// PEM-encoded P-256 SubjectPublicKeyInfo of the organization's DomainGate.Server RelayClientKey.
    /// Kept for backwards compatibility alongside <see cref="AllowedServerPublicKeyPems"/>.
    /// </summary>
    public string AllowedServerPublicKeyPem { get; set; } = string.Empty;

    /// <summary>
    /// Optional list of PEM-encoded P-256 public keys allowed to attach via /v1/connect and sign
    /// push-token registration proofs. Enables zero-downtime key rotation alongside HA clusters.
    /// </summary>
    public string[] AllowedServerPublicKeyPems { get; set; } = [];

    /// <summary>
    /// Optional list of trusted reverse-proxy IP addresses (e.g. "172.23.0.3", "127.0.0.1") whose
    /// X-Forwarded-For headers should be honored for per-IP rate limiting and DC client IP telemetry.
    /// </summary>
    public string[] KnownProxies { get; set; } = [];

    /// <summary>
    /// Optional list of trusted reverse-proxy CIDR ranges (e.g. "172.23.0.0/16", "10.0.0.0/8").
    /// </summary>
    public string[] KnownNetworks { get; set; } = [];

    /// <summary>
    /// Optional path to a Firebase Admin Service Account JSON file for FCM HTTP v1 wake-up notifications.
    /// When empty, the Relay operates with NoOpPushSender (mobile apps still work via pull-to-refresh / polling).
    /// </summary>
    public string? FcmServiceAccountJsonPath { get; set; }

    /// <summary>
    /// Optional path to persist opaque deviceRoutingId -&gt; pushToken mappings across Relay restarts.
    /// </summary>
    public string? TokenStorePath { get; set; }

    /// <summary>
    /// Maximum RPC/WebSocket payload size in bytes (hard-capped at 64 KB to prevent DoS).
    /// </summary>
    public int MaxPayloadBytes { get; set; } = 65536;

    /// <summary>
    /// Timeout waiting for the connected DC Auth Server to answer an RPC frame.
    /// </summary>
    public int RpcTimeoutSeconds { get; set; } = 10;

    /// <summary>
    /// Fixed-window per-IP request limit per minute on /v1/t/{tenantId}/rpc.
    /// </summary>
    public int RpcRateLimitPerIpPerMinute { get; set; } = 120;

    /// <summary>
    /// Optional dedicated loopback-only port (127.0.0.1) for operator diagnostics at GET /internal/status.
    /// When 0 (default), /internal/status is disabled completely so no same-host reverse proxy can ever expose it.
    /// </summary>
    public int InternalStatusPort { get; set; } = 0;

    /// <summary>
    /// Serves the universal iOS (16.4+) and Android PWA at /app/.
    /// Disabled by default (false): when served from the Relay itself, the Relay becomes security-critical
    /// for web-app code delivery (though every approval still requires DC-verified hardware WebAuthn biometrics).
    /// Enable only if you accept that trust model, or host the static PWA separately and configure
    /// <see cref="AllowedPwaCorsOrigins"/>.
    /// </summary>
    public bool EnablePwa { get; set; } = false;

    /// <summary>
    /// Optional list of exact HTTPS origins (e.g. "https://mfa.corp.example") permitted to call Relay
    /// RPC, VAPID-key, and push-token endpoints via CORS when the static PWA is hosted separately from the Relay.
    /// Leave empty for same-origin-only operation. Never accepts wildcard '*'.
    /// </summary>
    public string[] AllowedPwaCorsOrigins { get; set; } = [];

    /// <summary>
    /// VAPID subject (RFC 8292 'sub' claim, e.g. 'mailto:security@corp.example' or 'https://relay.corp.example').
    /// </summary>
    public string VapidSubject { get; set; } = "mailto:admin@domaingate.local";

    /// <summary>
    /// Optional explicit path to persist the Relay's auto-generated VAPID P-256 keypair JSON.
    /// Defaults to 'vapid.key.json' alongside TokenStorePath or under data/.
    /// </summary>
    public string? VapidKeyPath { get; set; }

    /// <summary>
    /// Optional PKCS#8 PEM private key override for sharing one VAPID keypair across multiple Relay nodes.
    /// </summary>
    public string? VapidPrivateKeyPem { get; set; }

    /// <summary>
    /// Optional additional allowed Web Push service hostnames or dot-prefixed suffixes (beyond Apple, Google, Mozilla, Windows).
    /// </summary>
    public string[] AllowedWebPushHosts { get; set; } = [];

    /// <summary>
    /// Test-only flag permitting http://127.0.0.1 Web Push mock endpoints in automated integration tests.
    /// NEVER enable in production.
    /// </summary>
    public bool AllowInsecureWebPushEndpointsForTests { get; set; } = false;

    /// <summary>
    /// Returns all unique configured non-empty server public key PEMs.
    /// </summary>
    public IReadOnlyList<string> GetAllAllowedServerPublicKeyPems()
    {
        var list = new List<string>();
        if (!string.IsNullOrWhiteSpace(AllowedServerPublicKeyPem))
            list.Add(AllowedServerPublicKeyPem.Trim());
        if (AllowedServerPublicKeyPems is not null)
        {
            foreach (var pem in AllowedServerPublicKeyPems)
            {
                if (!string.IsNullOrWhiteSpace(pem) && !list.Contains(pem.Trim(), StringComparer.Ordinal))
                    list.Add(pem.Trim());
            }
        }
        return list;
    }
}
