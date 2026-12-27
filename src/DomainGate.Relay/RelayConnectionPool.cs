using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using DomainGate.Relay.Protocol;

namespace DomainGate.Relay;

/// <summary>
/// Manages persistent outbound WebSocket connections from one or more HA DomainGate.Server nodes
/// for this single-tenant Relay, correlates RPC requests/responses with a strict timeout,
/// and dispatches opaque push wake-up frames to IPushNotificationSender.
/// </summary>
public sealed class RelayConnectionPool
{
    private sealed class ConnectedServer(string connectionId, WebSocket socket)
    {
        public string ConnectionId { get; } = connectionId;
        public WebSocket Socket { get; } = socket;
        public SemaphoreSlim SendLock { get; } = new(1, 1);
    }

    private readonly RelayOptions _options;
    private readonly IRelayTokenStore _tokens;
    private readonly IPushNotificationSender _pushSender;
    private readonly ILogger<RelayConnectionPool> _logger;

    private readonly ConcurrentDictionary<string, ConnectedServer> _connections = new();
    private readonly ConcurrentDictionary<string, TaskCompletionSource<RelayRpcResponse>> _pendingRpcs = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _usedConnectNonces = new();
    private long _roundRobinCounter;

    public RelayConnectionPool(
        RelayOptions options,
        IRelayTokenStore tokens,
        IPushNotificationSender pushSender,
        ILogger<RelayConnectionPool> logger)
    {
        _options = options;
        _tokens = tokens;
        _pushSender = pushSender;
        _logger = logger;
    }

    public int ConnectedServerCount => _connections.Count;

    public bool VerifyAgainstAnyAllowedServerKey(string canonicalUtf8, string signatureBase64)
    {
        var keys = _options.GetAllAllowedServerPublicKeyPems();
        if (keys.Count == 0)
            return false;
        foreach (var pem in keys)
        {
            if (RelayCrypto.VerifyUtf8SignaturePem(pem, canonicalUtf8, signatureBase64))
                return true;
        }
        return false;
    }

    public bool TryValidateConnectHandshake(string? tenant, string? tsHeader, string? nonce, string? signature)
    {
        var allowedKeys = _options.GetAllAllowedServerPublicKeyPems();
        if (allowedKeys.Count == 0)
            return false;

        if (!string.Equals(tenant?.Trim(), _options.TenantId, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!long.TryParse(tsHeader?.Trim(), out long unixSec))
            return false;

        long drift = Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - unixSec);
        if (drift > 60)
            return false;

        if (string.IsNullOrWhiteSpace(nonce) || nonce.Length is < 16 or > 64)
            return false;

        // Purge expired nonces and reject replays
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _usedConnectNonces)
        {
            if (kv.Value <= now) _usedConnectNonces.TryRemove(kv.Key, out _);
        }
        if (!_usedConnectNonces.TryAdd(nonce.Trim(), now.AddSeconds(180)))
            return false;

        string canonical = RelayCrypto.BuildConnectAuthCanonical(_options.TenantId, unixSec, nonce.Trim());
        return VerifyAgainstAnyAllowedServerKey(canonical, signature ?? string.Empty);
    }

    public async Task HandleServerSocketAsync(WebSocket socket, CancellationToken ct)
    {
        string connId = Guid.NewGuid().ToString("N")[..12];
        var server = new ConnectedServer(connId, socket);
        _connections[connId] = server;
        _logger.LogInformation("Auth Server node {ConnectionId} attached to Relay (active nodes: {Count}).", connId, _connections.Count);

        byte[] buffer = new byte[Math.Clamp(_options.MaxPayloadBytes, 4096, 131072)];
        try
        {
            while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                using var ms = new MemoryStream();
                WebSocketReceiveResult result;
                do
                {
                    result = await socket.ReceiveAsync(buffer, ct);
                    if (result.MessageType == WebSocketMessageType.Close)
                        return;
                    if (ms.Length + result.Count > _options.MaxPayloadBytes)
                    {
                        await socket.CloseAsync(WebSocketCloseStatus.MessageTooBig, "Frame exceeds limit", ct);
                        return;
                    }
                    ms.Write(buffer, 0, result.Count);
                } while (!result.EndOfMessage);

                if (result.MessageType != WebSocketMessageType.Text)
                    continue;

                string json = Encoding.UTF8.GetString(ms.ToArray());
                RelayFrame? frame;
                try { frame = JsonSerializer.Deserialize<RelayFrame>(json, RelayJson.Options); }
                catch { continue; }
                if (frame is null) continue;

                switch (frame.Type)
                {
                    case RelayFrameTypes.Ping:
                        await SendFrameAsync(server, new RelayFrame(RelayFrameTypes.Pong, frame.RequestId), ct);
                        break;

                    case RelayFrameTypes.RpcResponse:
                        if (!string.IsNullOrWhiteSpace(frame.PayloadJson) &&
                            _pendingRpcs.TryRemove(frame.RequestId, out var tcs))
                        {
                            try
                            {
                                var rpcResp = JsonSerializer.Deserialize<RelayRpcResponse>(frame.PayloadJson, RelayJson.Options);
                                if (rpcResp is not null) tcs.TrySetResult(rpcResp);
                            }
                            catch (Exception ex)
                            {
                                tcs.TrySetException(ex);
                            }
                        }
                        break;

                    case RelayFrameTypes.PushWake:
                        if (!string.IsNullOrWhiteSpace(frame.PayloadJson))
                        {
                            try
                            {
                                var wake = JsonSerializer.Deserialize<PushWakeMessage>(frame.PayloadJson, RelayJson.Options);
                                if (wake is not null)
                                {
                                    var token = _tokens.Get(wake.DeviceRoutingId);
                                    if (token is not null)
                                    {
                                        _ = Task.Run(async () =>
                                        {
                                            var delivery = await _pushSender.SendWakeupAsync(token, wake, CancellationToken.None);
                                            if (delivery.TokenUnregistered)
                                            {
                                                _tokens.Remove(token.DeviceRoutingId);
                                                _logger.LogInformation("Evicted unregistered push token for routingId {RoutingId}.", token.DeviceRoutingId);
                                            }
                                        });
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                _logger.LogWarning(ex, "Malformed push_wake frame received from node {ConnectionId}.", connId);
                            }
                        }
                        break;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally
        {
            _connections.TryRemove(connId, out _);
            server.SendLock.Dispose();
            _logger.LogInformation("Auth Server node {ConnectionId} disconnected (active nodes: {Count}).", connId, _connections.Count);
        }
    }

    public async Task<(bool ServerAvailable, RelayRpcResponse? Response)> ForwardRpcAsync(
        RelayRpcRequest rpcRequest,
        CancellationToken ct)
    {
        var live = _connections.Values.Where(c => c.Socket.State == WebSocketState.Open).ToArray();
        if (live.Length == 0)
            return (false, null);

        int idx = (int)(Interlocked.Increment(ref _roundRobinCounter) % (uint)live.Length);
        var target = live[idx];

        string requestId = Guid.NewGuid().ToString("N");
        var tcs = new TaskCompletionSource<RelayRpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingRpcs[requestId] = tcs;

        try
        {
            string payloadJson = JsonSerializer.Serialize(rpcRequest, RelayJson.Options);
            await SendFrameAsync(target, new RelayFrame(RelayFrameTypes.RpcRequest, requestId, payloadJson), ct);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(_options.RpcTimeoutSeconds, 3, 30)));
            using var reg = timeoutCts.Token.Register(() => tcs.TrySetCanceled());

            var resp = await tcs.Task;
            return (true, resp);
        }
        catch (OperationCanceledException)
        {
            return (true, null);
        }
        finally
        {
            _pendingRpcs.TryRemove(requestId, out _);
        }
    }

    private static async Task SendFrameAsync(ConnectedServer server, RelayFrame frame, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(frame, RelayJson.Options));
        await server.SendLock.WaitAsync(ct);
        try
        {
            if (server.Socket.State == WebSocketState.Open)
                await server.Socket.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
        }
        finally
        {
            server.SendLock.Release();
        }
    }
}
