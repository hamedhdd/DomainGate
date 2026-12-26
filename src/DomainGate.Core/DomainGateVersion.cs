using System.Reflection;

namespace DomainGate.Core;

/// <summary>
/// Single source of truth for the DomainGate product version, derived at runtime from
/// Directory.Build.props assembly metadata.
/// </summary>
public static class DomainGateVersion
{
    public static string Current { get; } = ResolveVersion();

    private static string ResolveVersion()
    {
        // Always read metadata from DomainGate.Core itself (built with Directory.Build.props),
        // never Assembly.GetEntryAssembly(), which resolves to testhost.dll (17.x) under dotnet test
        // or host processes like w3wp.exe.
        var asm = typeof(DomainGateVersion).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            int plus = info.IndexOf('+');
            return plus > 0 ? info[..plus] : info;
        }
        var ver = asm.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "0.0.0";
    }

    /// <summary>
    /// Resolves the minimum expected endpoint agent version from optional configuration
    /// (DomainGate:MinimumAgentVersion), falling back to the running server version.
    /// </summary>
    public static string ResolveMinimumAgentVersion(string? configuredMinimum)
    {
        if (!string.IsNullOrWhiteSpace(configuredMinimum))
        {
            string trimmed = configuredMinimum.Trim();
            if (TryParseNumericVersion(trimmed, out _))
                return trimmed;
        }
        return Current;
    }

    /// <summary>
    /// Compares a self-reported endpoint agent version against a minimum expected version using numeric
    /// Version comparison (ignoring any -prerelease or +build suffix). Flags an endpoint as outdated
    /// ONLY when its version is strictly lower than minimumVersion (or missing/unparseable).
    /// Newer agents and equal versions are never flagged as outdated.
    /// </summary>
    public static bool IsAgentOutdated(string? agentVersion, string minimumVersion)
    {
        if (!TryParseNumericVersion(minimumVersion, out var minVer))
            return false;
        if (!TryParseNumericVersion(agentVersion, out var curVer))
            return true;
        return curVer < minVer;
    }

    public static bool TryParseNumericVersion(string? raw, out Version normalized)
    {
        normalized = new Version(0, 0, 0, 0);
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        string s = raw.Trim();
        int dash = s.IndexOf('-');
        if (dash >= 0) s = s[..dash];
        int plus = s.IndexOf('+');
        if (plus >= 0) s = s[..plus];

        if (!Version.TryParse(s, out var parsed))
            return false;

        normalized = new Version(
            parsed.Major,
            parsed.Minor,
            Math.Max(0, parsed.Build),
            Math.Max(0, parsed.Revision));
        return true;
    }
}
