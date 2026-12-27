using System.Text.Json;
using System.Text.Json.Serialization;

namespace DomainGate.Relay.Protocol;

/// <summary>
/// Shared wire contracts for the outbound-only DomainGate Relay protocol (DGv2).
/// Used identically by DomainGate.Server (RelayConnector), DomainGate.Relay, and mobile clients.
/// </summary>
public static class RelayJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };
}

public static class RelayFrameTypes
{
    public const string RpcRequest = "rpc_req";
    public const string RpcResponse = "rpc_res";
    public const string PushWake = "push_wake";
    public const string Ping = "ping";
    public const string Pong = "pong";
}

/// <summary>
/// Envelope multiplexed over the persistent outbound WSS:443 connection between
/// DomainGate.Server and DomainGate.Relay.
/// </summary>
public sealed record RelayFrame(
    string Type,
    string RequestId,
    string? PayloadJson = null);

/// <summary>
/// Phone -> Relay -> DC RPC request. The Relay treats bodyJson as opaque bytes
/// and never logs or inspects user/workstation details.
/// </summary>
public sealed record RelayRpcRequest(
    string Action,
    string? DeviceId,
    string? BearerToken,
    string? ClientIp,
    string BodyJson);

/// <summary>
/// DC -> Relay -> Phone RPC response. Every response is signed with the DC's P-256
/// Server Signing Key over DGv2|RES|{tenantId}|{requestId}|{statusCode}|{sha256Hex(bodyJson)}
/// so a compromised Relay cannot forge or modify responses.
/// </summary>
public sealed record RelayRpcResponse(
    int StatusCode,
    string BodyJson,
    string? ServerSignatureBase64 = null,
    string? RequestId = null);

/// <summary>
/// DC -> Relay opaque wake-up notification for FCM/APNs delivery.
/// Strictly omits username, machine name, IP, and scenario so push providers
/// (Google/Apple) and the Relay never learn who is signing in where.
/// </summary>
public sealed record PushWakeMessage(
    string DeviceRoutingId,
    Guid ChallengeId,
    DateTimeOffset ExpiresAtUtc);

/// <summary>
/// Phone -> Relay request to register or rotate an FCM/APNs push token for its opaque routing ID.
/// Authenticated with the per-device routingSecret issued during pairing.
/// </summary>
public sealed record RegisterPushTokenRequest(
    string DeviceRoutingId,
    string RoutingSecret,
    string Platform, // "android" | "ios"
    string PushToken);

/// <summary>
/// ECIES (ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM) encrypted challenge envelope.
/// Only the target phone's hardware encryption private key can decrypt challenge metadata.
/// </summary>
public sealed record EncryptedChallengeEnvelope(
    string EpkSpkiB64,
    string NonceB64,
    string CiphertextB64,
    string TagB64);

/// <summary>
/// Cleartext challenge payload encrypted inside <see cref="EncryptedChallengeEnvelope"/>.
/// Never includes the 2-digit MatchNumber when number matching is enabled.
/// </summary>
public sealed record DecryptedChallengeDetails(
    Guid ChallengeId,
    string User,
    string MachineName,
    string ClientIp,
    string Scenario,
    bool IsSelfService,
    bool RequireNumberMatch,
    string ChallengeNonce,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc);

/// <summary>
/// Pairing QR payload encoded into `domaingate://pair?d=<base64url-json>`.
/// Pins the DC's Server Signing Public Key fingerprint at enrollment time.
/// </summary>
public sealed record PairingQrPayload(
    int V,
    string RelayUrl,
    string TenantId,
    string Domain,
    string Username,
    string PairingCode,
    string ServerSignPubKeyB64,
    string ServerKeyFingerprint);

public sealed record RelayPairRequest(
    string Domain,
    string Username,
    string PairingCode,
    string? DeviceName,
    string SigningPublicKeySpkiPem,
    string? EncryptionPublicKeySpkiB64 = null);

public sealed record RelayPairResponse(
    Guid DeviceId,
    string DeviceName,
    string DeviceBearerToken,
    string DeviceRoutingId,
    string RoutingSecret,
    string User,
    string TenantId,
    string ServerSignPubKeyB64,
    string ServerKeyFingerprint,
    string CorrelationId);

public sealed record RelayPendingResponse(
    Guid DeviceId,
    string DeviceName,
    string User,
    string TenantId,
    IReadOnlyList<RelayPendingChallengeItem> Challenges);

public sealed record RelayPendingChallengeItem(
    Guid ChallengeId,
    DateTimeOffset ExpiresAtUtc,
    EncryptedChallengeEnvelope? EncryptedDetails = null,
    DecryptedChallengeDetails? PlaintextDetails = null);

public sealed record RelayRespondRequest(
    Guid ChallengeId,
    bool Approved,
    string? MatchNumber,
    string SignatureBase64,
    bool FraudReported = false);

public sealed record RelayRespondResponse(
    bool Accepted,
    string Message,
    string CorrelationId);
