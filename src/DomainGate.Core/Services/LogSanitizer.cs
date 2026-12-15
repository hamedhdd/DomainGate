using System.Text;
using DomainGate.Core.Interfaces;

namespace DomainGate.Core.Services;

/// <summary>
/// Prevents log injection (CR/LF/control character stripping) and bounds field lengths before persistence.
/// </summary>
public static class LogSanitizer
{
    public static string Sanitize(string? value, int maxLength = 256)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        var sb = new StringBuilder(Math.Min(value.Length, maxLength));
        foreach (char c in value)
        {
            if (sb.Length >= maxLength)
                break;

            if (c is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
                continue;
            }

            if (!char.IsControl(c))
            {
                sb.Append(c);
            }
        }
        return sb.ToString().Trim();
    }

    public static string NormalizeDomain(string? domain) =>
        Sanitize(domain, 64).ToUpperInvariant();

    public static string NormalizeUsername(string? username) =>
        Sanitize(username, 128).ToLowerInvariant();
}

/// <summary>
/// Default domain canonicalizer performing pure uppercase normalization without cross-domain aliasing.
/// </summary>
public sealed class IdentityDomainCanonicalizer : IDomainCanonicalizer
{
    public static IdentityDomainCanonicalizer Instance { get; } = new();
    public string Canonicalize(string? domain) => LogSanitizer.NormalizeDomain(domain);
}
