using System.Net;

namespace DomainGate.Relay;

public enum RelayBindKind
{
    AnyIp,
    Localhost,
    SpecificIp
}

public sealed record RelayListenEndpoint(
    RelayBindKind Kind,
    IPAddress? Address,
    int Port,
    string RawUrl);

/// <summary>
/// Strictly parses DomainGate.Relay public HTTP listen URLs when explicit Kestrel binding is used
/// alongside the dedicated loopback InternalStatusPort. Refuses to silently downgrade 'https://'
/// to plaintext HTTP or silently drop unrecognized hostnames.
/// </summary>
public static class RelayListenEndpointParser
{
    public static IReadOnlyList<RelayListenEndpoint> ParsePublicHttpUrls(
        string? configuredUrls,
        int internalStatusPort = 0)
    {
        string[] entries = (configuredUrls ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (entries.Length == 0)
        {
            throw new InvalidOperationException(
                "No public listen URLs configured for DomainGate.Relay. Set Urls / ASPNETCORE_URLS (e.g. 'http://0.0.0.0:8080').");
        }

        var results = new List<RelayListenEndpoint>(entries.Length);

        foreach (string raw in entries)
        {
            if (raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Refusing to serve '{raw}' as plaintext HTTP. DomainGate.Relay does not terminate TLS from an 'https://' Urls entry when InternalStatusPort is enabled; " +
                    "use 'http://...' behind a TLS reverse proxy (Nginx/Caddy/Traefik) or disable InternalStatusPort and configure Kestrel:Endpoints with a TLS certificate.");
            }

            if (!raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Unsupported scheme in Relay Urls entry '{raw}'. Only 'http://' listen addresses are supported.");
            }

            RelayListenEndpoint ep = ParseSingleHttpUrl(raw);

            if (internalStatusPort > 0 && ep.Port == internalStatusPort &&
                (ep.Kind is RelayBindKind.AnyIp or RelayBindKind.Localhost ||
                 (ep.Address is not null && IPAddress.IsLoopback(ep.Address))))
            {
                throw new InvalidOperationException(
                    $"Relay public listen URL '{raw}' collides with loopback InternalStatusPort {internalStatusPort}. Choose a separate port for InternalStatusPort.");
            }

            results.Add(ep);
        }

        return results;
    }

    private static RelayListenEndpoint ParseSingleHttpUrl(string raw)
    {
        // Support Kestrel wildcard host prefixes 'http://*:port' and 'http://+:port' (which Uri.TryCreate rejects).
        string remainder = raw["http://".Length..].TrimEnd('/');
        if (remainder.StartsWith("*:", StringComparison.Ordinal) || remainder.StartsWith("+:", StringComparison.Ordinal))
        {
            string portStr = remainder[2..];
            if (!int.TryParse(portStr, out int wildcardPort) || wildcardPort is < 1 or > 65535)
                throw new InvalidOperationException($"Invalid port in Relay Urls entry '{raw}'.");
            return new RelayListenEndpoint(RelayBindKind.AnyIp, null, wildcardPort, raw);
        }

        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) || uri.Port is < 1 or > 65535)
        {
            throw new InvalidOperationException(
                $"Invalid Relay Urls entry '{raw}'. Expected 'http://<ip|localhost|0.0.0.0|*|+:><port>'.");
        }

        string host = uri.Host.Trim();
        if (host is "0.0.0.0" or "[::]" or "::")
            return new RelayListenEndpoint(RelayBindKind.AnyIp, null, uri.Port, raw);

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            return new RelayListenEndpoint(RelayBindKind.Localhost, null, uri.Port, raw);

        if (IPAddress.TryParse(host, out var ip))
            return new RelayListenEndpoint(RelayBindKind.SpecificIp, ip, uri.Port, raw);

        throw new InvalidOperationException(
            $"Unsupported hostname '{host}' in Relay Urls entry '{raw}'. " +
            "DomainGate.Relay refuses to silently drop unbindable hostnames — specify a literal IP address (e.g. 'http://127.0.0.1:8488'), 'localhost', '0.0.0.0', '*', or '+'.");
    }
}
