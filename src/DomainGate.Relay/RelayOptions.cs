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
    /// Only servers possessing the matching DPAPI-sealed private key may attach via /v1/connect.
    /// </summary>
    public string AllowedServerPublicKeyPem { get; set; } = string.Empty;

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
}
