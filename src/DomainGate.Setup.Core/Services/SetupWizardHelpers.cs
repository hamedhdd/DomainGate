using System.Net;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;

namespace DomainGate.Setup.Core.Services;

/// <summary>
/// Validation, secret masking, default connection string, and unattended answer-file helpers
/// shared by the WPF Setup Wizard UI, headless CLI mode, and unit tests.
/// </summary>
public static partial class SetupWizardHelpers
{
    private static readonly JsonSerializerOptions AnswerJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    [GeneratedRegex(@"(?i)(Password|Pwd)\s*=\s*[^;""'\r\n]+", RegexOptions.Compiled)]
    private static partial Regex ConnStrPasswordRegex();

    [GeneratedRegex(@"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$", RegexOptions.Compiled)]
    private static partial Regex HostnameRegex();

    [GeneratedRegex(@"(?i)(?:^|,\s*)DC=[a-zA-Z0-9\-]+", RegexOptions.Compiled)]
    private static partial Regex BaseDnRegex();

    public static string MaskSecrets(string text, string? haMasterKey = null)
    {
        if (string.IsNullOrEmpty(text)) return text;
        string masked = ConnStrPasswordRegex().Replace(text, "$1=***REDACTED***");
        if (!string.IsNullOrWhiteSpace(haMasterKey) && haMasterKey.Length >= 8)
        {
            masked = masked.Replace(haMasterKey.Trim(), "***REDACTED_HA_KEY***", StringComparison.Ordinal);
        }
        return masked;
    }

    public static bool HasPlaintextDbPassword(string? connectionString) =>
        !string.IsNullOrWhiteSpace(connectionString) && ConnStrPasswordRegex().IsMatch(connectionString);

    public static string DefaultSqlServerConnectionString(string hostFqdn)
    {
        string host = string.IsNullOrWhiteSpace(hostFqdn) ? "localhost" : hostFqdn.Trim();
        return $"Server={host};Database=DomainGate;Integrated Security=True;TrustServerCertificate=False;Encrypt=True;";
    }

    public static string TryDeriveBaseDnFromDns(string? dnsDomain)
    {
        if (string.IsNullOrWhiteSpace(dnsDomain)) return string.Empty;
        var parts = dnsDomain.Trim().Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length == 0 ? string.Empty : string.Join(",", parts.Select(p => $"DC={p}"));
    }

    public static string TryDeriveNetBiosFromDns(string? dnsDomain)
    {
        if (string.IsNullOrWhiteSpace(dnsDomain)) return string.Empty;
        string first = dnsDomain.Trim().Split('.', StringSplitOptions.RemoveEmptyEntries)[0];
        return first.Length > 15 ? first[..15].ToUpperInvariant() : first.ToUpperInvariant();
    }

    public static IReadOnlyList<string> ValidateStep(int step, WizardInstallOptions opt, ICertificateInspector? certInspector = null)
    {
        var errors = new List<string>();
        switch (step)
        {
            case 1: // Active Directory & Paths
                if (string.IsNullOrWhiteSpace(opt.InstallDirectory))
                    errors.Add("Install directory is required.");
                if (!opt.AdMode.Equals("Local", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.IsNullOrWhiteSpace(opt.DomainControllerFqdn) || !HostnameRegex().IsMatch(opt.DomainControllerFqdn.Trim()))
                        errors.Add("Enter a valid Domain Controller FQDN (e.g. dc01.corp.local).");
                    if (opt.LdapsPort is < 1 or > 65535)
                        errors.Add("LDAP/LDAPS port must be between 1 and 65535.");
                    if (string.IsNullOrWhiteSpace(opt.BaseDn) || !BaseDnRegex().IsMatch(opt.BaseDn.Trim()))
                        errors.Add("Base DN must contain at least one DC= component (e.g. DC=corp,DC=local).");
                    if (string.IsNullOrWhiteSpace(opt.NetBiosDomain))
                        errors.Add("NetBIOS domain name is required.");
                }
                break;

            case 2: // TLS, Allowlist & Database
                if (string.IsNullOrWhiteSpace(opt.ListenFqdn) || !HostnameRegex().IsMatch(opt.ListenFqdn.Trim()))
                    errors.Add("Enter a valid HTTPS Listen FQDN (e.g. mfa.corp.local).");
                if (opt.Port is < 1 or > 65535)
                    errors.Add("HTTPS port must be between 1 and 65535.");
                if (!opt.CreateLabSelfSignedCert && string.IsNullOrWhiteSpace(opt.TlsCertThumbprint))
                {
                    errors.Add("Select a TLS certificate or check 'Generate a lab-only self-signed certificate'.");
                }
                else if (!opt.CreateLabSelfSignedCert && !string.IsNullOrWhiteSpace(opt.TlsCertThumbprint) && certInspector is not null)
                {
                    string normThumb = opt.TlsCertThumbprint.Trim().Replace(" ", "").Replace(":", "").ToUpperInvariant();
                    var localCerts = certInspector.ListLocalMachineCertificates(opt.ListenFqdn);
                    bool found = localCerts.Any(c => string.Equals(c.Thumbprint, normThumb, StringComparison.OrdinalIgnoreCase));
                    if (!found)
                        errors.Add($"TLS certificate thumbprint '{normThumb}' was not found in LocalMachine\\My on this server. Supply this server's certificate thumbprint via --tls-thumbprint <thumbprint>.");
                }
                if (!string.IsNullOrWhiteSpace(opt.AdminAllowedCidrs))
                {
                    foreach (var raw in opt.AdminAllowedCidrs.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        if (!IsValidCidr(raw))
                            errors.Add($"Invalid CIDR entry '{raw}' in Admin Console allowlist (expected e.g. 10.0.10.0/24 or 127.0.0.1/32).");
                    }
                }
                if (!opt.DatabaseProvider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.IsNullOrWhiteSpace(opt.DatabaseConnectionString))
                    {
                        errors.Add($"A database connection string is required when DatabaseProvider is '{opt.DatabaseProvider}'.");
                    }
                    else if (opt.DatabaseConnectionString.Contains("***REDACTED***", StringComparison.OrdinalIgnoreCase))
                    {
                        errors.Add("Database connection string contains '***REDACTED***' from a sanitized answer file. Supply the real connection string via --db-connstr-file <path> or the DOMAINGATE_DB_CONNSTR environment variable.");
                    }
                }
                break;

            case 3: // Service & GPO
                if (opt.InstallWindowsService)
                {
                    if (string.IsNullOrWhiteSpace(opt.ServiceAccount))
                        errors.Add("Windows Service account is required.");
                    else if (opt.ProvisionGmsa || opt.ServiceAccount.Trim().EndsWith('$'))
                    {
                        string acct = opt.ServiceAccount.Trim();
                        int slash = acct.IndexOf('\\');
                        string sam = (slash >= 0 ? acct[(slash + 1)..] : acct).TrimEnd('$');
                        if (sam.Length == 0 || sam.Length > 15)
                            errors.Add($"gMSA account name '{sam}' must be 1–15 characters (Windows sAMAccountName limit excluding '$').");
                    }
                }
                if (string.IsNullOrWhiteSpace(opt.BootstrapAdminUser))
                    errors.Add("Initial Admin Console username is required.");
                break;
        }
        return errors;
    }

    public static bool IsValidCidr(string entry)
    {
        if (string.IsNullOrWhiteSpace(entry)) return false;
        int slash = entry.IndexOf('/');
        if (slash <= 0 || slash == entry.Length - 1) return false;
        if (!IPAddress.TryParse(entry[..slash], out var ip)) return false;
        if (!int.TryParse(entry[(slash + 1)..], out int prefix)) return false;
        int max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
        return prefix >= 0 && prefix <= max;
    }

    public static string ExportSanitizedAnswerFileJson(WizardInstallOptions opt)
    {
        var clone = new WizardInstallOptions
        {
            InstallDirectory = opt.InstallDirectory,
            ServerSourceDirectory = opt.ServerSourceDirectory,
            AdmxSourceDirectory = opt.AdmxSourceDirectory,
            MsiSourcePath = opt.MsiSourcePath,
            ListenFqdn = opt.ListenFqdn,
            Port = opt.Port,
            TlsCertThumbprint = opt.TlsCertThumbprint,
            CreateLabSelfSignedCert = opt.CreateLabSelfSignedCert,
            AdminAllowedCidrs = opt.AdminAllowedCidrs,
            DatabaseProvider = opt.DatabaseProvider,
            DatabaseConnectionString = HasPlaintextDbPassword(opt.DatabaseConnectionString)
                ? MaskSecrets(opt.DatabaseConnectionString)
                : opt.DatabaseConnectionString,
            HaMasterKeyBase64 = string.Empty, // Never export secrets to answer files
            ForceOverwriteMasterKey = false,
            AdMode = opt.AdMode,
            DomainControllerFqdn = opt.DomainControllerFqdn,
            LdapsPort = opt.LdapsPort,
            BaseDn = opt.BaseDn,
            NetBiosDomain = opt.NetBiosDomain,
            DnsDomainName = opt.DnsDomainName,
            ExtraPrivilegedGroups = opt.ExtraPrivilegedGroups,
            BootstrapAdminUser = opt.BootstrapAdminUser,
            InstallWindowsService = opt.InstallWindowsService,
            ServiceName = opt.ServiceName,
            ServiceAccount = opt.ServiceAccount,
            ProvisionGmsa = opt.ProvisionGmsa,
            AllowLabKdsRootKeyInit = opt.AllowLabKdsRootKeyInit,
            ConfigureFirewall = opt.ConfigureFirewall,
            DeploySysvolAdmx = opt.DeploySysvolAdmx,
            SysvolPolicyDefinitionsPath = opt.SysvolPolicyDefinitionsPath,
            CreateDomainGpo = opt.CreateDomainGpo,
            GpoName = opt.GpoName,
            CreateAdSecurityGroups = opt.CreateAdSecurityGroups,
            MfaUsersGroupName = opt.MfaUsersGroupName,
            BreakGlassGroupName = opt.BreakGlassGroupName,
            StageEndpointMsi = opt.StageEndpointMsi,
            MsiStagingDirectory = opt.MsiStagingDirectory,
            DryRun = opt.DryRun
        };
        return JsonSerializer.Serialize(clone, AnswerJsonOptions);
    }

    public static WizardInstallOptions LoadAnswerFile(
        string jsonPath,
        string? haKeyFilePath = null,
        string? dbConnStrFilePath = null,
        string? tlsThumbprintOverride = null)
    {
        string json = File.ReadAllText(jsonPath);
        var opt = JsonSerializer.Deserialize<WizardInstallOptions>(json, AnswerJsonOptions)
            ?? throw new InvalidOperationException($"Failed to parse answer file '{jsonPath}'.");

        if (!string.IsNullOrWhiteSpace(haKeyFilePath))
        {
            opt.HaMasterKeyBase64 = File.ReadAllText(haKeyFilePath).Trim();
        }
        if (!string.IsNullOrWhiteSpace(dbConnStrFilePath))
        {
            opt.DatabaseConnectionString = File.ReadAllText(dbConnStrFilePath).Trim();
        }
        else if (opt.DatabaseConnectionString.Contains("***REDACTED***", StringComparison.OrdinalIgnoreCase))
        {
            string? envConn = Environment.GetEnvironmentVariable("DOMAINGATE_DB_CONNSTR");
            if (!string.IsNullOrWhiteSpace(envConn))
            {
                opt.DatabaseConnectionString = envConn.Trim();
            }
        }
        if (!string.IsNullOrWhiteSpace(tlsThumbprintOverride))
        {
            opt.TlsCertThumbprint = tlsThumbprintOverride.Trim().Replace(" ", "").Replace(":", "").ToUpperInvariant();
            opt.CreateLabSelfSignedCert = false;
        }
        return opt;
    }

    public static string GetSetupLogDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DomainGate", "Setup");

    /// <summary>
    /// Creates %ProgramData%\DomainGate\Setup and strips inherited BUILTIN\Users read access when elevated
    /// so setup logs (containing hostnames, accounts, and paths) are readable only by SYSTEM and Administrators.
    /// </summary>
    public static string EnsureHardenedSetupLogDirectory(Action<string>? onWarning = null)
    {
        string dir = GetSetupLogDirectory();
        Directory.CreateDirectory(dir);
        try
        {
            if (OperatingSystem.IsWindows() &&
                new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            {
                NtfsAclHardener.HardenDataDirectory(dir, @"NT AUTHORITY\SYSTEM", []);
            }
        }
        catch (Exception ex)
        {
            onWarning?.Invoke($"Could not harden log directory ACLs for '{dir}': {ex.Message}");
        }
        return dir;
    }
}
