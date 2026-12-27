using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Security;
using DomainGate.Relay.Protocol;

namespace DomainGate.Server.Relay;

public sealed record RelayConnectionStatusSnapshot(
    bool Configured,
    bool Connected,
    string RelayUrl,
    string TenantId,
    DateTimeOffset? LastConnectedAtUtc,
    DateTimeOffset? LastHeartbeatAtUtc,
    string? LastError,
    string RelayClientPublicKeyPem,
    string ServerSigningKeyFingerprint);

/// <summary>
/// Outbound-only WebSocket connector (WSS:443) from DomainGate.Server to the organization's dedicated
/// DomainGate.Relay. Supports optional HTTP CONNECT proxies, automatic exponential-backoff reconnect,
/// keepalive pings, in-process RPC dispatch, and zero-knowledge push wake-up emission.
/// </summary>
public sealed class RelayConnectorHostedService(
    RelayClientOptions options,
    RelayKeyStore relayKeys,
    RelayRpcDispatcher dispatcher,
    ILogger<RelayConnectorHostedService> logger) : BackgroundService, IPushWakeupNotifier
{
    private static readonly TimeSpan[] BackoffSchedule =
    [
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(5),
        TimeSpan.FromSeconds(10),
        TimeSpan.FromSeconds(20),
        TimeSpan.FromSeconds(30)
    ];

    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly SemaphoreSlim _rpcConcurrencyGate = new(Math.Clamp(options.MaxConcurrentRpcs, 4, 256), Math.Clamp(options.MaxConcurrentRpcs, 4, 256));
    private volatile ClientWebSocket? _activeSocket;
    private volatile bool _connected;
    private DateTimeOffset? _lastConnectedAtUtc;
    private DateTimeOffset? _lastHeartbeatAtUtc;
    private string? _lastError;

    public RelayConnectionStatusSnapshot GetStatusSnapshot() => new(
        options.IsConfigured,
        _connected,
        options.NormalizedHttpBaseUrl,
        options.TenantId,
        _lastConnectedAtUtc,
        _lastHeartbeatAtUtc,
        _lastError,
        relayKeys.RelayClientPublicKeyPem,
        relayKeys.ServerSigningKeyFingerprint);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.IsConfigured)
        {
            logger.LogInformation("DomainGate:Relay:Url not configured; RelayConnector standing by.");
            return;
        }

        Uri connectUri;
        try
        {
            connectUri = options.BuildWebSocketConnectUri();
        }
        catch (Exception ex)
        {
            _lastError = $"Invalid Relay URL: {ex.Message}";
            logger.LogError(ex, "Invalid DomainGate:Relay:Url '{Url}'.", options.Url);
            return;
        }

        int attempt = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            using var ws = new ClientWebSocket();
            try
            {
                if (!string.IsNullOrWhiteSpace(options.ProxyUrl))
                    ws.Options.Proxy = new WebProxy(options.ProxyUrl.Trim());

                long unixSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                string sig = relayKeys.SignConnectHandshake(options.TenantId, unixSec, nonce);

                ws.Options.SetRequestHeader("X-DG-Tenant", options.TenantId);
                ws.Options.SetRequestHeader("X-DG-Timestamp", unixSec.ToString());
                ws.Options.SetRequestHeader("X-DG-Nonce", nonce);
                ws.Options.SetRequestHeader("X-DG-Signature", sig);
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);

                logger.LogInformation("Connecting outbound to DomainGate.Relay at {Uri} (tenant={Tenant})...", connectUri, options.TenantId);
                await ws.ConnectAsync(connectUri, stoppingToken);

                _activeSocket = ws;
                _connected = true;
                _lastConnectedAtUtc = DateTimeOffset.UtcNow;
                _lastHeartbeatAtUtc = _lastConnectedAtUtc;
                _lastError = null;
                attempt = 0;
                logger.LogInformation("Connected outbound to DomainGate.Relay ({Uri}).", connectUri);

                using var pingCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                var pingTask = RunPingLoopAsync(ws, pingCts.Token);
                try
                {
                    await ReceiveLoopAsync(ws, stoppingToken);
                }
                finally
                {
                    pingCts.Cancel();
                    try { await pingTask; } catch { }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                logger.LogWarning("Relay connection error ({Message}). Reconnecting...", ex.Message);
            }
            finally
            {
                _connected = false;
                _activeSocket = null;
            }

            if (stoppingToken.IsCancellationRequested)
                break;

            var delay = BackoffSchedule[Math.Min(attempt, BackoffSchedule.Length - 1)];
            attempt++;
            try { await Task.Delay(delay, stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        byte[] buffer = new byte[65536];
        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            using var ms = new MemoryStream();
            WebSocketReceiveResult res;
            do
            {
                res = await ws.ReceiveAsync(buffer, ct);
                if (res.MessageType == WebSocketMessageType.Close)
                    return;
                if (ms.Length + res.Count > 65536)
                    throw new InvalidOperationException("Relay frame exceeded 64 KB limit.");
                ms.Write(buffer, 0, res.Count);
            } while (!res.EndOfMessage);

            if (res.MessageType != WebSocketMessageType.Text)
                continue;

            var frame = JsonSerializer.Deserialize<RelayFrame>(Encoding.UTF8.GetString(ms.ToArray()), RelayJson.Options);
            if (frame is null) continue;

            switch (frame.Type)
            {
                case RelayFrameTypes.Pong:
                    _lastHeartbeatAtUtc = DateTimeOffset.UtcNow;
                    break;

                case RelayFrameTypes.Ping:
                    _lastHeartbeatAtUtc = DateTimeOffset.UtcNow;
                    await SendFrameAsync(ws, new RelayFrame(RelayFrameTypes.Pong, frame.RequestId), ct);
                    break;

                case RelayFrameTypes.RpcRequest when !string.IsNullOrWhiteSpace(frame.PayloadJson):
                    RelayRpcRequest? parsedReq = null;
                    try { parsedReq = JsonSerializer.Deserialize<RelayRpcRequest>(frame.PayloadJson, RelayJson.Options); }
                    catch { break; }
                    if (parsedReq is null) break;

                    // Bound concurrency so a flooded/compromised Relay cannot exhaust DC thread-pool or DB connections.
                    if (!_rpcConcurrencyGate.Wait(0))
                    {
                        logger.LogWarning("Relay RPC concurrency limit reached; returning signed 429 for frame {RequestId}.", frame.RequestId);
                        var overloadResp = dispatcher.CreateSignedOverloadResponse(frame.RequestId, parsedReq);
                        string overloadJson = JsonSerializer.Serialize(overloadResp, RelayJson.Options);
                        await SendFrameAsync(ws, new RelayFrame(RelayFrameTypes.RpcResponse, frame.RequestId, overloadJson), ct);
                        break;
                    }

                    var capturedReq = parsedReq;
                    var capturedRequestId = frame.RequestId;
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            var rpcResp = await dispatcher.DispatchAsync(capturedRequestId, capturedReq, ct);
                            string respJson = JsonSerializer.Serialize(rpcResp, RelayJson.Options);
                            await SendFrameAsync(ws, new RelayFrame(RelayFrameTypes.RpcResponse, capturedRequestId, respJson), ct);
                        }
                        catch (Exception ex)
                        {
                            logger.LogWarning(ex, "Error processing Relay RPC frame {RequestId}.", capturedRequestId);
                        }
                        finally
                        {
                            _rpcConcurrencyGate.Release();
                        }
                    }, ct);
                    break;
            }
        }
    }

    private async Task RunPingLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {
            await Task.Delay(TimeSpan.FromSeconds(25), ct);
            if (ws.State != WebSocketState.Open) break;
            await SendFrameAsync(ws, new RelayFrame(RelayFrameTypes.Ping, Guid.NewGuid().ToString("N")[..8]), ct);
        }
    }

    public async Task NotifyChallengeCreatedAsync(PushChallenge challenge, IReadOnlyList<PushDevice> activeDevices, CancellationToken ct = default)
    {
        var ws = _activeSocket;
        if (ws is null || ws.State != WebSocketState.Open)
            return;

        foreach (var dev in activeDevices)
        {
            if (string.IsNullOrWhiteSpace(dev.RelayRoutingId))
                continue;

            // Strictly opaque wake-up: zero user/machine/IP details ever sent to Relay or FCM/APNs.
            var wake = new PushWakeMessage(dev.RelayRoutingId, challenge.Id, challenge.ExpiresAtUtc);
            var frame = new RelayFrame(
                RelayFrameTypes.PushWake,
                Guid.NewGuid().ToString("N")[..12],
                JsonSerializer.Serialize(wake, RelayJson.Options));
            await SendFrameAsync(ws, frame, ct);
        }
    }

    private async Task SendFrameAsync(ClientWebSocket ws, RelayFrame frame, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(frame, RelayJson.Options));
        await _sendLock.WaitAsync(ct);
        try
        {
            if (ws.State == WebSocketState.Open)
                await ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public override void Dispose()
    {
        _sendLock.Dispose();
        _rpcConcurrencyGate.Dispose();
        base.Dispose();
    }
}
