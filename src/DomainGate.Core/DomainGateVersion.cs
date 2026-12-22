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
        var asm = Assembly.GetEntryAssembly() ?? typeof(DomainGateVersion).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            int plus = info.IndexOf('+');
            return plus > 0 ? info[..plus] : info;
        }
        var ver = asm.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "2.2.0";
    }
}
