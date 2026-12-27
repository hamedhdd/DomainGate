using System.Collections.Concurrent;
using System.Text.Json;

namespace DomainGate.Relay;

public sealed record StoredPushToken(string DeviceRoutingId, string Platform, string PushToken, DateTimeOffset UpdatedAtUtc);

/// <summary>
/// Zero-knowledge store mapping opaque deviceRoutingId -&gt; FCM/APNs push token.
/// Stores ZERO usernames, emails, hostnames, or authentication payloads.
/// </summary>
public interface IRelayTokenStore
{
    void Upsert(string deviceRoutingId, string platform, string pushToken);
    StoredPushToken? Get(string deviceRoutingId);
    void Remove(string deviceRoutingId);
    int Count { get; }
}

public sealed class RelayTokenStore : IRelayTokenStore
{
    private readonly ConcurrentDictionary<string, StoredPushToken> _tokens = new(StringComparer.OrdinalIgnoreCase);
    private readonly string? _persistPath;
    private readonly object _fileLock = new();

    public RelayTokenStore(RelayOptions options)
    {
        _persistPath = string.IsNullOrWhiteSpace(options.TokenStorePath) ? null : options.TokenStorePath.Trim();
        if (_persistPath is not null && File.Exists(_persistPath))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<List<StoredPushToken>>(File.ReadAllText(_persistPath));
                if (loaded is not null)
                {
                    foreach (var item in loaded)
                        _tokens[item.DeviceRoutingId] = item;
                }
            }
            catch
            {
                // Ignore corrupt optional cache; phones re-register tokens automatically on next launch.
            }
        }
    }

    public int Count => _tokens.Count;

    public void Upsert(string deviceRoutingId, string platform, string pushToken)
    {
        _tokens[deviceRoutingId] = new StoredPushToken(deviceRoutingId, platform.ToLowerInvariant(), pushToken, DateTimeOffset.UtcNow);
        PersistIfConfigured();
    }

    public StoredPushToken? Get(string deviceRoutingId) =>
        _tokens.TryGetValue(deviceRoutingId, out var entry) ? entry : null;

    public void Remove(string deviceRoutingId)
    {
        if (_tokens.TryRemove(deviceRoutingId, out _))
            PersistIfConfigured();
    }

    private void PersistIfConfigured()
    {
        if (_persistPath is null) return;
        lock (_fileLock)
        {
            try
            {
                string? dir = Path.GetDirectoryName(_persistPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                string tmp = _persistPath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(_tokens.Values.ToList()));
                File.Move(tmp, _persistPath, overwrite: true);
            }
            catch
            {
                // Best-effort persistence.
            }
        }
    }
}
