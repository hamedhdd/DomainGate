using System.Diagnostics;
using System.DirectoryServices.Protocols;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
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
/// Performs real LDAPS (port 636, strict TLS) or LdapKerberos (port 389, Kerberos Signing+Sealing encrypted)
/// bind + BaseDN search pre-flight checks with actionable diagnostics for missing DC certificates / closed port 636.
/// </summary>
public sealed class LdapsPreflightTester : ILdapsPreflightTester
{
    public Task<LdapsPreflightResult> TestConnectionAsync(
        string dcFqdn,
        int port,
        string baseDn,
        string adMode = "Ldaps",
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            if (string.IsNullOrWhiteSpace(dcFqdn) || string.IsNullOrWhiteSpace(baseDn))
                return new LdapsPreflightResult(false, "Domain Controller FQDN and Base DN are required.");

            string host = dcFqdn.Trim();
            bool useKerberosSealing = adMode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase);

            if (useKerberosSealing && System.Net.IPAddress.TryParse(host, out _))
            {
                return new LdapsPreflightResult(
                    false,
                    $"LdapKerberos requires a Domain Controller FQDN (not IP address '{host}') so Kerberos authentication cannot fall back to NTLM.");
            }

            try
            {
                var id = new LdapDirectoryIdentifier(host, port, fullyQualifiedDnsHostName: true, connectionless: false);
                using var conn = new LdapConnection(id) { AuthType = useKerberosSealing ? AuthType.Kerberos : AuthType.Negotiate };
                conn.SessionOptions.ProtocolVersion = 3;
                if (useKerberosSealing)
                {
                    conn.SessionOptions.SecureSocketLayer = false;
                    conn.SessionOptions.Signing = true;
                    conn.SessionOptions.Sealing = true;
                }
                else
                {
                    conn.SessionOptions.SecureSocketLayer = true; // Strict OS TLS verification — never bypassed!
                }
                conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                conn.Timeout = TimeSpan.FromSeconds(6);
                conn.Bind();

                var req = new SearchRequest(baseDn.Trim(), "(objectClass=domain)", SearchScope.Base, "distinguishedName");
                var resp = (SearchResponse)conn.SendRequest(req);
                string protoLabel = useKerberosSealing ? "LDAP Kerberos (Signing+Sealing encrypted)" : "LDAPS TLS";
                return new LdapsPreflightResult(
                    true,
                    $"{protoLabel} connection to {host}:{port} succeeded (BaseDN verified).",
                    resp.Entries.Count);
            }
            catch (Exception ex)
            {
                if (!useKerberosSealing)
                {
                    string diagnostic = DiagnoseLdapsFailure(host, port, ex.Message);
                    return new LdapsPreflightResult(false, diagnostic);
                }
                return new LdapsPreflightResult(false, $"LDAP Kerberos connection to {host}:{port} failed: {ex.Message}");
            }
        }, ct);
    }

    private static string DiagnoseLdapsFailure(string host, int port, string rawError)
    {
        bool ldapsOpen = CanConnectTcp(host, port, TimeSpan.FromSeconds(3));
        if (!ldapsOpen)
        {
            bool ldap389Open = port != 389 && CanConnectTcp(host, 389, TimeSpan.FromSeconds(2));
            if (ldap389Open)
            {
                return $"LDAPS port {port} is not listening on '{host}', while LDAP port 389 IS open. " +
                       "Fresh Active Directory Domain Controllers only enable LDAPS (636) after AD CS or a DC Server Authentication certificate is installed. " +
                       "Either install AD CS / a DC TLS certificate, or switch Directory mode to 'LdapKerberos' (port 389 with Kerberos Signing+Sealing encryption).";
            }
            return $"Cannot reach TCP port {port} on '{host}' ({rawError}). Verify DNS resolution, firewall rules, and that Active Directory Domain Services is running.";
        }

        // TCP 636 IS open, so failure is likely missing DC cert (NTDS Event 1220 resets TLS immediately) or TLS cert chain/hostname trust
        string? tlsReason = ProbeTlsCertificateError(host, port);
        if (!string.IsNullOrWhiteSpace(tlsReason))
        {
            if (tlsReason.Contains("forcibly closed", StringComparison.OrdinalIgnoreCase)
                || tlsReason.Contains("EOF", StringComparison.OrdinalIgnoreCase)
                || tlsReason.Contains("0 bytes", StringComparison.OrdinalIgnoreCase))
            {
                return $"LDAPS TCP {port} on '{host}' accepted the connection but immediately closed the TLS handshake (no DC Server Authentication certificate / AD CS installed yet — Directory Service Event 1220). " +
                       "Either install AD CS / a DC TLS certificate for LDAPS (636), or switch Directory mode to 'LdapKerberos' (port 389 with Kerberos Signing+Sealing encryption).";
            }

            return $"LDAPS TCP {port} on '{host}' is open, but TLS certificate validation failed: {tlsReason}. " +
                   "Ensure the DC certificate matches the FQDN and its CA is trusted in LocalMachine\\Root, or use 'LdapKerberos' (port 389 encrypted).";
        }

        return $"LDAPS connection to '{host}:{port}' failed: {rawError}";
    }

    private static bool CanConnectTcp(string host, int port, TimeSpan timeout)
    {
        try
        {
            using var tcp = new TcpClient();
            var task = tcp.ConnectAsync(host, port);
            return task.Wait(timeout) && tcp.Connected;
        }
        catch
        {
            return false;
        }
    }

    private static string? ProbeTlsCertificateError(string host, int port)
    {
        SslPolicyErrors capturedErrors = SslPolicyErrors.None;
        string? chainDetails = null;
        try
        {
            using var tcp = new TcpClient();
            if (!tcp.ConnectAsync(host, port).Wait(TimeSpan.FromSeconds(3)))
                return null;

            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, _, chain, errors) =>
            {
                capturedErrors = errors;
                if (chain is not null && chain.ChainStatus.Length > 0)
                    chainDetails = string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()).Where(s => s.Length > 0));
                return errors == SslPolicyErrors.None;
            });
            ssl.AuthenticateAsClient(host);
            return null;
        }
        catch (Exception ex)
        {
            if (capturedErrors != SslPolicyErrors.None)
                return string.IsNullOrWhiteSpace(chainDetails) ? capturedErrors.ToString() : $"{capturedErrors} ({chainDetails})";
            return ex.InnerException?.Message ?? ex.Message;
        }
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
