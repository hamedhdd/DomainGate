using System.Diagnostics;
using System.DirectoryServices.Protocols;
using System.Net.NetworkInformation;
using System.Security.Principal;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;
using Microsoft.Win32;

namespace DomainGate.Setup.Core.Services;

/// <summary>
/// Detects Active Directory domain join status, Domain Controller role (Tier-0 detection),
/// Administrator elevation, SYSVOL Central Store availability, RSAT modules, and LocalMachine TLS certs.
/// </summary>
public sealed class WindowsEnvironmentDetector(ICertificateInspector certInspector) : IEnvironmentDetector
{
    public EnvironmentDiscoveryResult Detect()
    {
        bool isAdmin = CheckIsAdministrator();
        string computerName = Environment.MachineName;
        var ipProps = IPGlobalProperties.GetIPGlobalProperties();
        string dnsDomain = ipProps.DomainName ?? string.Empty;
        string dnsHost = string.IsNullOrWhiteSpace(dnsDomain) ? computerName : $"{computerName}.{dnsDomain}";

        int domainRole = ReadDomainRole();
        bool isDomainJoined = domainRole is 1 or 3 or 4 or 5 || !string.IsNullOrWhiteSpace(dnsDomain);
        bool isDc = domainRole is 4 or 5;

        string netBiosDomain = Environment.UserDomainName;
        if (string.IsNullOrWhiteSpace(netBiosDomain) || netBiosDomain.Equals(computerName, StringComparison.OrdinalIgnoreCase))
        {
            netBiosDomain = !string.IsNullOrWhiteSpace(dnsDomain)
                ? dnsDomain.Split('.')[0].ToUpperInvariant()
                : "CORP";
        }

        string baseDn = !string.IsNullOrWhiteSpace(dnsDomain)
            ? string.Join(",", dnsDomain.Split('.', StringSplitOptions.RemoveEmptyEntries).Select(p => $"DC={p}"))
            : "DC=corp,DC=local";

        string sysvolPath = !string.IsNullOrWhiteSpace(dnsDomain)
            ? $@"\\{dnsDomain}\SYSVOL\{dnsDomain}\Policies\PolicyDefinitions"
            : string.Empty;

        bool sysvolReachable = false;
        if (!string.IsNullOrWhiteSpace(dnsDomain))
        {
            try
            {
                string policiesRoot = $@"\\{dnsDomain}\SYSVOL\{dnsDomain}\Policies";
                sysvolReachable = Directory.Exists(policiesRoot);
            }
            catch { }
        }

        bool hasAdMod = Directory.Exists(@"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\ActiveDirectory");
        bool hasGpoMod = Directory.Exists(@"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\GroupPolicy");
        var certs = certInspector.ListLocalMachineCertificates(dnsHost);

        return new EnvironmentDiscoveryResult(
            isAdmin,
            isDomainJoined,
            isDc,
            domainRole,
            computerName,
            dnsHost,
            netBiosDomain.ToUpperInvariant(),
            dnsDomain,
            baseDn,
            sysvolPath,
            sysvolReachable,
            hasAdMod,
            hasGpoMod,
            certs);
    }

    private static bool CheckIsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(id);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static int ReadDomainRole()
    {
        // Reliable registry check for NT ProductType: "LanmanNT" => Domain Controller (role 4/5)
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions");
            var pt = key?.GetValue("ProductType")?.ToString();
            if (string.Equals(pt, "LanmanNT", StringComparison.OrdinalIgnoreCase))
                return 5; // Domain Controller
            if (string.Equals(pt, "ServerNT", StringComparison.OrdinalIgnoreCase))
                return 3; // Member Server (or standalone server)
        }
        catch { }
        return 1; // Workstation
    }
}

/// <summary>
/// Performs real LDAPS (port 636, strict TLS certificate validation) bind + BaseDN search pre-flight check.
/// </summary>
public sealed class LdapsPreflightTester : ILdapsPreflightTester
{
    public Task<LdapsPreflightResult> TestConnectionAsync(string dcFqdn, int port, string baseDn, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            if (string.IsNullOrWhiteSpace(dcFqdn) || string.IsNullOrWhiteSpace(baseDn))
                return new LdapsPreflightResult(false, "Domain Controller FQDN and Base DN are required.");

            try
            {
                var id = new LdapDirectoryIdentifier(dcFqdn.Trim(), port, fullyQualifiedDnsHostName: true, connectionless: false);
                using var conn = new LdapConnection(id) { AuthType = AuthType.Negotiate };
                conn.SessionOptions.ProtocolVersion = 3;
                conn.SessionOptions.SecureSocketLayer = true; // Strict OS TLS verification — never bypassed!
                conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                conn.Timeout = TimeSpan.FromSeconds(6);
                conn.Bind();

                var req = new SearchRequest(baseDn.Trim(), "(objectClass=domain)", SearchScope.Base, "distinguishedName");
                var resp = (SearchResponse)conn.SendRequest(req);
                return new LdapsPreflightResult(
                    true,
                    $"LDAPS TLS connection to {dcFqdn}:{port} succeeded (BaseDN verified).",
                    resp.Entries.Count);
            }
            catch (Exception ex)
            {
                return new LdapsPreflightResult(false, $"LDAPS connection failed: {ex.Message}");
            }
        }, ct);
    }
}

/// <summary>
/// Safe process runner using ProcessStartInfo.ArgumentList exclusively (zero shell string concatenation).
/// </summary>
public sealed class SafeProcessRunner : IProcessRunner
{
    public async Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        foreach (var arg in arguments)
            psi.ArgumentList.Add(arg);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start '{fileName}'.");
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);

        return new ProcessRunResult(proc.ExitCode, await stdoutTask, await stderrTask);
    }
}
