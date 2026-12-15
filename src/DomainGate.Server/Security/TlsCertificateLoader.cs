using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace DomainGate.Server.Security;

/// <summary>
/// Loads the exact X.509 server certificate configured by SHA-1 thumbprint under DomainGate:Tls,
/// avoiding Kestrel's default Subject substring matching and longest-expiry tie-breaking.
/// </summary>
public static class TlsCertificateLoader
{
    public sealed record TlsEndpointOptions(
        string Thumbprint,
        int ListenPort,
        IPAddress? ListenAddress,
        StoreName StoreName,
        StoreLocation StoreLocation,
        bool AllowInvalid);

    public static TlsEndpointOptions? TryReadOptions(IConfiguration configuration)
    {
        var section = configuration.GetSection("DomainGate:Tls");
        string? rawThumbprint = section["CertificateThumbprint"];
        if (string.IsNullOrWhiteSpace(rawThumbprint))
            return null;

        string normalized = NormalizeThumbprint(rawThumbprint);
        int port = int.TryParse(section["ListenPort"], out int p) ? p : 8443;
        if (port is < 0 or > 65535)
            throw new InvalidOperationException($"Invalid DomainGate:Tls:ListenPort '{port}'. Must be 0..65535.");

        IPAddress? listenAddr = null; // null => dual-stack ListenAnyIP (IPv4 + IPv6)
        string? rawAddr = section["ListenAddress"];
        if (!string.IsNullOrWhiteSpace(rawAddr) &&
            !rawAddr.Trim().Equals("*", StringComparison.Ordinal) &&
            !rawAddr.Trim().Equals("any", StringComparison.OrdinalIgnoreCase))
        {
            listenAddr = IPAddress.Parse(rawAddr.Trim());
        }

        var storeName = Enum.TryParse<StoreName>(section["StoreName"], ignoreCase: true, out var sn)
            ? sn : StoreName.My;
        var storeLocation = Enum.TryParse<StoreLocation>(section["StoreLocation"], ignoreCase: true, out var sl)
            ? sl : StoreLocation.LocalMachine;
        bool allowInvalid = bool.TryParse(section["AllowInvalid"], out bool ai) && ai;

        return new TlsEndpointOptions(normalized, port, listenAddr, storeName, storeLocation, allowInvalid);
    }

    public static string NormalizeThumbprint(string thumbprint)
    {
        string cleaned = thumbprint.Trim().Replace(" ", "").Replace(":", "").Replace("-", "").ToUpperInvariant();
        if (cleaned.Length != 40 || !cleaned.All(Uri.IsHexDigit))
            throw new InvalidOperationException("DomainGate:Tls:CertificateThumbprint must be a valid 40-character SHA-1 hex thumbprint.");
        return cleaned;
    }

    public static X509Certificate2 LoadByThumbprint(TlsEndpointOptions options)
    {
        using var store = new X509Store(options.StoreName, options.StoreLocation);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return SelectByThumbprint(store.Certificates, options.Thumbprint, options.AllowInvalid,
            $"{options.StoreLocation}\\{options.StoreName}");
    }

    public static X509Certificate2 SelectByThumbprint(
        X509Certificate2Collection certificates,
        string thumbprint,
        bool allowInvalid,
        string storeLabel = "Certificate Store")
    {
        string normalized = NormalizeThumbprint(thumbprint);
        var matches = certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: !allowInvalid);

        foreach (var candidate in matches)
        {
            if (candidate.Thumbprint.Equals(normalized, StringComparison.OrdinalIgnoreCase))
            {
                if (!candidate.HasPrivateKey)
                {
                    throw new InvalidOperationException(
                        $"TLS certificate '{normalized}' in {storeLabel} does not have an accessible private key. " +
                        "Verify private-key Read ACL is granted to the DomainGateAuthServer service account.");
                }
                return candidate;
            }
        }

        // Give an actionable diagnostic if the cert exists in the store but failed chain validation
        if (!allowInvalid)
        {
            var rawMatches = certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: false);
            if (rawMatches.Count > 0)
            {
                throw new InvalidOperationException(
                    $"TLS certificate '{normalized}' exists in {storeLabel} but failed X.509 chain/validity verification (AllowInvalid=false). " +
                    "Ensure the certificate is not expired and its issuing CA (or lab self-signed root cert) is trusted in LocalMachine\\Root.");
            }
        }

        throw new InvalidOperationException(
            $"Configured TLS certificate thumbprint '{normalized}' was not found in {storeLabel}.");
    }
}
