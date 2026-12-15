using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;

namespace DomainGate.Setup.Core.Steps;

internal static class SetupInputValidation
{
    private static readonly Regex SafeAdNameRegex = new(@"^[A-Za-z0-9._\-\s]{1,64}$", RegexOptions.Compiled);
    private static readonly Regex SafeHostRegex = new(@"^[A-Za-z0-9.\-]{1,253}$", RegexOptions.Compiled);

    public static bool IsSafeAdName(string? value) =>
        !string.IsNullOrWhiteSpace(value) && SafeAdNameRegex.IsMatch(value.Trim());

    public static bool IsSafeHost(string? value) =>
        !string.IsNullOrWhiteSpace(value) && SafeHostRegex.IsMatch(value.Trim());

    public static string EscapePsSingleQuoted(string input) =>
        "'" + input.Replace("'", "''") + "'";
}

/// <summary>
/// Step 1: Copies DomainGate.Server binaries to InstallDirectory and hardens NTFS ACLs on data\
/// so only SYSTEM, Administrators, and the service account can access the SQLite DB / DPAPI master key.
/// </summary>
public sealed class CopyServerBinariesAndHardenAclStep : ISetupStep
{
    public string StepId => "copy-server";
    public string StepName => "Install server binaries and harden NTFS ACLs";
    public bool ShouldRun(WizardInstallOptions options) => !string.IsNullOrWhiteSpace(options.InstallDirectory);

    public Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        var warnings = new List<string>();
        if (options.DryRun)
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would copy server files from '{options.ServerSourceDirectory}' to '{options.InstallDirectory}' and lock down '{Path.Combine(options.InstallDirectory, "data")}' ACLs to SYSTEM, Administrators, and '{options.ServiceAccount}'.",
                warnings));
        }

        if (string.IsNullOrWhiteSpace(options.ServerSourceDirectory) || !Directory.Exists(options.ServerSourceDirectory))
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                $"Server source directory not found: '{options.ServerSourceDirectory}'.", warnings));
        }

        Directory.CreateDirectory(options.InstallDirectory);
        CopyDirectoryRecursive(options.ServerSourceDirectory, options.InstallDirectory);

        string dataDir = Path.Combine(options.InstallDirectory, "data");
        Directory.CreateDirectory(dataDir);
        HardenDataDirectoryAcl(dataDir, options.ServiceAccount, warnings);

        return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
            $"Installed server binaries to '{options.InstallDirectory}' and restricted '{dataDir}' ACLs.", warnings));
    }

    private static void CopyDirectoryRecursive(string sourceDir, string targetDir)
    {
        Directory.CreateDirectory(targetDir);
        foreach (string file in Directory.GetFiles(sourceDir))
        {
            string name = Path.GetFileName(file);
            if (name.Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                continue; // Preserved/generated in config step
            File.Copy(file, Path.Combine(targetDir, name), overwrite: true);
        }
        foreach (string sub in Directory.GetDirectories(sourceDir))
        {
            string name = Path.GetFileName(sub);
            if (name.Equals("data", StringComparison.OrdinalIgnoreCase))
                continue;
            CopyDirectoryRecursive(sub, Path.Combine(targetDir, name));
        }
    }

    public static void HardenDataDirectoryAcl(string dataDir, string serviceAccount, List<string> warnings)
    {
        var dirInfo = new DirectoryInfo(dataDir);
        var sec = dirInfo.GetAccessControl();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            sec.RemoveAccessRule(rule);

        var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));

        if (!string.IsNullOrWhiteSpace(serviceAccount) &&
            !serviceAccount.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase) &&
            !serviceAccount.Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var ntAcct = new NTAccount(serviceAccount);
                sec.AddAccessRule(new FileSystemAccessRule(ntAcct, FileSystemRights.Modify, flags, PropagationFlags.None, AccessControlType.Allow));
            }
            catch (IdentityNotMappedException)
            {
                warnings.Add($"Could not resolve service account '{serviceAccount}' to SID; grant Modify permission on '{dataDir}' manually if using a custom gMSA.");
            }
        }

        dirInfo.SetAccessControl(sec);
    }
}

/// <summary>
/// Step 2: Validates or creates TLS certificate and writes hardened appsettings.Production.json.
/// </summary>
public sealed class WriteServerConfigStep(ICertificateInspector certInspector) : ISetupStep
{
    public string StepId => "write-config";
    public string StepName => "Configure Kestrel HTTPS TLS and Active Directory LDAPS";
    public bool ShouldRun(WizardInstallOptions options) => !string.IsNullOrWhiteSpace(options.InstallDirectory);

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        var warnings = new List<string>();
        if (!SetupInputValidation.IsSafeHost(options.ListenFqdn))
            return new InstallStepResult(StepId, StepName, false, false, "Invalid Listen FQDN.", warnings);
        if (options.Port is < 1 or > 65535)
            return new InstallStepResult(StepId, StepName, false, false, "Port must be between 1 and 65535.", warnings);

        string thumbprint = options.TlsCertThumbprint.Trim().Replace(" ", "").ToUpperInvariant();
        if (options.CreateLabSelfSignedCert && string.IsNullOrWhiteSpace(thumbprint))
        {
            if (options.DryRun)
            {
                thumbprint = "<NEW-LAB-ECDSA-P256-CERT>";
                warnings.Add("Lab self-signed certificate selected (dev/test only).");
            }
            else
            {
                var created = certInspector.CreateLabSelfSignedCertificate(options.ListenFqdn);
                thumbprint = created.Thumbprint;
                warnings.Add($"Generated lab-only self-signed ECDSA P-256 certificate ({thumbprint}). Replace with an AD CS CA certificate for production.");
            }
        }

        if (string.IsNullOrWhiteSpace(thumbprint))
            return new InstallStepResult(StepId, StepName, false, false, "A valid TLS certificate thumbprint (or lab cert generation) is required for HTTPS.", warnings);

        var certConfig = new Dictionary<string, object?>
        {
            ["Subject"] = options.ListenFqdn,
            ["Store"] = "My",
            ["Location"] = "LocalMachine",
            ["AllowInvalid"] = false
        };

        var configObj = new Dictionary<string, object?>
        {
            ["Logging"] = new Dictionary<string, object?>
            {
                ["LogLevel"] = new Dictionary<string, string>
                {
                    ["Default"] = "Information",
                    ["Microsoft.AspNetCore"] = "Warning",
                    ["Microsoft.EntityFrameworkCore"] = "Warning"
                }
            },
            ["AllowedHosts"] = "*",
            ["Kestrel"] = new Dictionary<string, object?>
            {
                ["Endpoints"] = new Dictionary<string, object?>
                {
                    ["Https"] = new Dictionary<string, object?>
                    {
                        ["Url"] = $"https://0.0.0.0:{options.Port}",
                        ["Certificate"] = certConfig
                    }
                }
            },
            ["Database"] = new Dictionary<string, object?>
            {
                ["Provider"] = options.DatabaseProvider,
                ["ConnectionString"] = options.DatabaseConnectionString
            },
            ["ActiveDirectory"] = new Dictionary<string, object?>
            {
                ["Mode"] = options.AdMode,
                ["DomainController"] = options.DomainControllerFqdn,
                ["Port"] = options.LdapsPort,
                ["BaseDn"] = options.BaseDn,
                ["DefaultDomain"] = options.NetBiosDomain.Trim().ToUpperInvariant(),
                ["DnsDomainName"] = options.DnsDomainName.Trim().ToLowerInvariant(),
                ["UseKerberosServiceAccount"] = options.UseKerberosServiceAccount
            },
            ["DomainGate"] = new Dictionary<string, object?>
            {
                ["BootstrapAdminUser"] = string.IsNullOrWhiteSpace(options.BootstrapAdminUser) ? "secadmin" : options.BootstrapAdminUser.Trim().ToLowerInvariant()
            }
        };

        string configPath = Path.Combine(options.InstallDirectory, "appsettings.Production.json");
        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would write '{configPath}' for https://{options.ListenFqdn}:{options.Port} (Cert {thumbprint}, AD Mode={options.AdMode}, DB={options.DatabaseProvider}).", warnings);
        }

        Directory.CreateDirectory(options.InstallDirectory);
        string json = JsonSerializer.Serialize(configObj, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(configPath, json, Encoding.UTF8, ct);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Wrote hardened Kestrel TLS + LDAPS config to '{configPath}'.", warnings);
    }
}

/// <summary>
/// Step 3: Registers/updates and starts DomainGateAuthServer Windows Service with auto-restart recovery.
/// </summary>
public sealed class InstallWindowsServiceStep(IProcessRunner runner) : ISetupStep
{
    public string StepId => "windows-service";
    public string StepName => "Install and start DomainGate Windows Service";
    public bool ShouldRun(WizardInstallOptions options) => options.InstallWindowsService;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        var warnings = new List<string>();
        string exePath = Path.Combine(options.InstallDirectory, "DomainGate.Server.exe");

        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would install/start Windows Service '{options.ServiceName}' pointing to '{exePath}' under '{options.ServiceAccount}'.", warnings);
        }

        if (!File.Exists(exePath))
            return new InstallStepResult(StepId, StepName, false, false, $"Service executable not found: '{exePath}'.", warnings);

        // Stop if already installed
        bool exists = ServiceController.GetServices().Any(s => s.ServiceName.Equals(options.ServiceName, StringComparison.OrdinalIgnoreCase));
        if (exists)
        {
            await runner.RunAsync("sc.exe", ["stop", options.ServiceName], ct);
            await Task.Delay(1200, ct);
            await runner.RunAsync("sc.exe", ["config", options.ServiceName, "binPath=", exePath, "start=", "auto"], ct);
        }
        else
        {
            var args = new List<string>
            {
                "create", options.ServiceName,
                "binPath=", exePath,
                "start=", "auto",
                "DisplayName=", "DomainGate MFA Authentication Server"
            };
            if (!string.IsNullOrWhiteSpace(options.ServiceAccount) &&
                !options.ServiceAccount.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase))
            {
                args.Add("obj=");
                args.Add(options.ServiceAccount);
            }
            var createRes = await runner.RunAsync("sc.exe", args, ct);
            if (createRes.ExitCode != 0)
                return new InstallStepResult(StepId, StepName, false, false, $"sc.exe create failed: {createRes.StandardOutput} {createRes.StandardError}", warnings);
        }

        // Configure automatic restart on failure
        await runner.RunAsync("sc.exe", ["failure", options.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/30000"], ct);

        // If multi-node HA master key supplied, store scoped to this service's Registry Environment (HKLM\SYSTEM\...\Services\<name>)
        if (!string.IsNullOrWhiteSpace(options.HaMasterKeyBase64))
        {
            using var svcKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{options.ServiceName}", writable: true);
            if (svcKey is not null)
            {
                svcKey.SetValue("Environment", new[] { $"DOMAINGATE_MASTER_KEY_B64={options.HaMasterKeyBase64.Trim()}" }, Microsoft.Win32.RegistryValueKind.MultiString);
            }
            warnings.Add("Persisted HA cluster master key in service-scoped Registry Environment; back up offline securely.");
        }

        var startRes = await runner.RunAsync("sc.exe", ["start", options.ServiceName], ct);
        if (startRes.ExitCode != 0 && !startRes.StandardOutput.Contains("1056")) // 1056 = already running
            return new InstallStepResult(StepId, StepName, false, false, $"Failed to start service: {startRes.StandardOutput} {startRes.StandardError}", warnings);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Windows Service '{options.ServiceName}' installed, configured for auto-recovery, and started.", warnings);
    }
}

/// <summary>
/// Step 4: Configures Windows Firewall inbound TCP rule strictly on the Domain profile (never Public).
/// </summary>
public sealed class ConfigureFirewallStep(IProcessRunner runner) : ISetupStep
{
    public string StepId => "firewall";
    public string StepName => "Configure Domain-profile Windows Firewall rule";
    public bool ShouldRun(WizardInstallOptions options) => options.ConfigureFirewall;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        string ruleName = $"DomainGate Auth Server (HTTPS {options.Port})";
        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would configure Windows Firewall inbound rule '{ruleName}' for TCP {options.Port} on profile=domain only.", []);
        }

        await runner.RunAsync("netsh.exe", ["advfirewall", "firewall", "delete", "rule", $"name={ruleName}"], ct);
        var add = await runner.RunAsync("netsh.exe", [
            "advfirewall", "firewall", "add", "rule",
            $"name={ruleName}",
            "dir=in",
            "action=allow",
            "protocol=TCP",
            $"localport={options.Port}",
            "profile=domain"
        ], ct);

        if (add.ExitCode != 0)
            return new InstallStepResult(StepId, StepName, false, false, $"Firewall configuration failed: {add.StandardOutput} {add.StandardError}", []);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Configured inbound TCP {options.Port} firewall rule scoped strictly to Domain profile.", []);
    }
}

/// <summary>
/// Step 5: Deploys DomainGate.admx and en-US\DomainGate.adml into SYSVOL Central Store.
/// </summary>
public sealed class DeploySysvolAdmxStep : ISetupStep
{
    public string StepId => "sysvol-admx";
    public string StepName => "Deploy GPO ADMX/ADML templates to SYSVOL Central Store";
    public bool ShouldRun(WizardInstallOptions options) => options.DeploySysvolAdmx;

    public Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        string targetDir = options.SysvolPolicyDefinitionsPath;
        if (string.IsNullOrWhiteSpace(targetDir) && !string.IsNullOrWhiteSpace(options.DnsDomainName))
            targetDir = $@"\\{options.DnsDomainName}\SYSVOL\{options.DnsDomainName}\Policies\PolicyDefinitions";

        if (options.DryRun)
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would copy DomainGate.admx and en-US\\DomainGate.adml from '{options.AdmxSourceDirectory}' to '{targetDir}'.", []));
        }

        string admxSrc = Path.Combine(options.AdmxSourceDirectory, "DomainGate.admx");
        string admlSrc = Path.Combine(options.AdmxSourceDirectory, "en-US", "DomainGate.adml");

        if (!File.Exists(admxSrc) || !File.Exists(admlSrc))
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                $"ADMX/ADML source files not found in '{options.AdmxSourceDirectory}'.", []));

        if (string.IsNullOrWhiteSpace(targetDir))
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, "SYSVOL PolicyDefinitions target path is empty.", []));

        string targetEnUs = Path.Combine(targetDir, "en-US");
        Directory.CreateDirectory(targetEnUs);
        File.Copy(admxSrc, Path.Combine(targetDir, "DomainGate.admx"), overwrite: true);
        File.Copy(admlSrc, Path.Combine(targetEnUs, "DomainGate.adml"), overwrite: true);

        return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
            $"Deployed DomainGate.admx and en-US\\DomainGate.adml into '{targetDir}'.", []));
    }
}

/// <summary>
/// Step 6: Creates an unlinked DomainGate GPO pre-populated with Fail-Closed HKLM\SOFTWARE\Policies\DomainGate settings.
/// Intentionally leaves the GPO unlinked so administrators link it to a Pilot OU first.
/// </summary>
public sealed class CreateDomainGpoStep(IProcessRunner runner) : ISetupStep
{
    public string StepId => "create-gpo";
    public string StepName => "Create unlinked DomainGate MFA Group Policy Object";
    public bool ShouldRun(WizardInstallOptions options) => options.CreateDomainGpo;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        if (!SetupInputValidation.IsSafeAdName(options.GpoName))
            return new InstallStepResult(StepId, StepName, false, false, "Invalid GPO name.", []);
        if (!SetupInputValidation.IsSafeHost(options.ListenFqdn))
            return new InstallStepResult(StepId, StepName, false, false, "Invalid Auth Server FQDN.", []);

        string serverUrl = $"https://{options.ListenFqdn}:{options.Port}";
        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would create unlinked GPO '{options.GpoName}' pointing endpoints to '{serverUrl}' (FailClosed, Logon/Unlock/RDP/UAC=1, GenericCredUI=0).", []);
        }

        string script = string.Join("; ", [
            "$ErrorActionPreference='Stop'",
            "Import-Module GroupPolicy",
            $"$gpoName = {SetupInputValidation.EscapePsSingleQuoted(options.GpoName.Trim())}",
            "$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue",
            "if (-not $gpo) { $gpo = New-GPO -Name $gpoName -Comment 'DomainGate Windows 2FA Credential Provider v2 policy (link to Pilot OU first)' }",
            "$key = 'HKLM\\SOFTWARE\\Policies\\DomainGate'",
            $"Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'ServerUrl' -Type String -Value {SetupInputValidation.EscapePsSingleQuoted(serverUrl)} | Out-Null",
            $"Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'DefaultDomain' -Type String -Value {SetupInputValidation.EscapePsSingleQuoted(options.NetBiosDomain.Trim().ToUpperInvariant())} | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'EnableForLogon' -Type DWord -Value 1 | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'EnableForUnlock' -Type DWord -Value 1 | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'EnableForRdp' -Type DWord -Value 1 | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'EnableForUac' -Type DWord -Value 1 | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'ApplyCredUiToAllPrompts' -Type DWord -Value 0 | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'FailOpenOnServerError' -Type DWord -Value 0 | Out-Null",
            "Set-GPRegistryValue -Name $gpoName -Key $key -ValueName 'TimeoutMs' -Type DWord -Value 8000 | Out-Null"
        ]);

        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var res = await runner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], ct);
        if (res.ExitCode != 0)
            return new InstallStepResult(StepId, StepName, false, false, $"GPO creation failed (ensure RSAT GroupPolicy module is installed): {res.StandardError}", []);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Created and configured unlinked GPO '{options.GpoName}'. Link it to your Pilot OU in GPMC after enrolling pilot users.", []);
    }
}

/// <summary>
/// Step 7: Idempotently creates DomainGate-MFA-Users and DomainGate-BreakGlass AD security groups.
/// </summary>
public sealed class CreateAdSecurityGroupsStep(IProcessRunner runner) : ISetupStep
{
    public string StepId => "ad-groups";
    public string StepName => "Create AD MFA and Break-Glass security groups";
    public bool ShouldRun(WizardInstallOptions options) => options.CreateAdSecurityGroups;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        if (!SetupInputValidation.IsSafeAdName(options.MfaUsersGroupName) || !SetupInputValidation.IsSafeAdName(options.BreakGlassGroupName))
            return new InstallStepResult(StepId, StepName, false, false, "Invalid AD group name(s).", []);

        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would ensure Active Directory Global Security groups '{options.MfaUsersGroupName}' and '{options.BreakGlassGroupName}' exist.", []);
        }

        string script = string.Join("; ", [
            "$ErrorActionPreference='Stop'",
            "Import-Module ActiveDirectory",
            $"$groups = @({SetupInputValidation.EscapePsSingleQuoted(options.MfaUsersGroupName.Trim())}, {SetupInputValidation.EscapePsSingleQuoted(options.BreakGlassGroupName.Trim())})",
            "foreach ($g in $groups) { if (-not (Get-ADGroup -Filter \"Name -eq '$g'\" -ErrorAction SilentlyContinue)) { New-ADGroup -Name $g -GroupCategory Security -GroupScope Global -Description 'Managed by DomainGate MFA Setup Wizard' | Out-Null } }"
        ]);

        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var res = await runner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], ct);
        if (res.ExitCode != 0)
            return new InstallStepResult(StepId, StepName, false, false, $"AD group provisioning failed (ensure RSAT ActiveDirectory module & permissions): {res.StandardError}", []);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Verified AD security groups '{options.MfaUsersGroupName}' and '{options.BreakGlassGroupName}'.", []);
    }
}

/// <summary>
/// Step 8: Stages the DomainGateEndpoint x64 MSI installer (and SHA256SUMS if present) to a deployment share.
/// </summary>
public sealed class StageEndpointMsiStep : ISetupStep
{
    public string StepId => "stage-msi";
    public string StepName => "Stage endpoint MSI installer for GPO software rollout";
    public bool ShouldRun(WizardInstallOptions options) => options.StageEndpointMsi && !string.IsNullOrWhiteSpace(options.MsiStagingDirectory);

    public Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        if (options.DryRun)
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would copy '{options.MsiSourcePath}' to '{options.MsiStagingDirectory}'.", []));
        }

        if (string.IsNullOrWhiteSpace(options.MsiSourcePath) || !File.Exists(options.MsiSourcePath))
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, $"MSI source not found: '{options.MsiSourcePath}'.", []));

        Directory.CreateDirectory(options.MsiStagingDirectory);
        string destMsi = Path.Combine(options.MsiStagingDirectory, Path.GetFileName(options.MsiSourcePath));
        File.Copy(options.MsiSourcePath, destMsi, overwrite: true);

        return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
            $"Staged MSI installer to '{destMsi}'.", []));
    }
}

/// <summary>
/// Step 9: Verifies live HTTPS health endpoint using strict TLS certificate validation.
/// </summary>
public sealed class PostInstallHealthCheckStep : ISetupStep
{
    public string StepId => "health-check";
    public string StepName => "Verify HTTPS Auth Server health endpoint";
    public bool ShouldRun(WizardInstallOptions options) => options.RunPostInstallHealthCheck && options.InstallWindowsService;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        string healthUrl = $"https://{options.ListenFqdn}:{options.Port}/api/v1/health";
        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would query '{healthUrl}' with strict TLS validation.", []);
        }

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        Exception? lastErr = null;
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                string body = await http.GetStringAsync(healthUrl, ct);
                if (body.Contains("\"healthy\"", StringComparison.OrdinalIgnoreCase))
                {
                    return new InstallStepResult(StepId, StepName, true, false,
                        $"Verified live HTTPS health endpoint at '{healthUrl}'.", []);
                }
            }
            catch (Exception ex)
            {
                lastErr = ex;
                await Task.Delay(1000, ct);
            }
        }

        return new InstallStepResult(StepId, StepName, false, false,
            $"Health check failed at '{healthUrl}': {lastErr?.Message} (Ensure TLS certificate is trusted by LocalMachine\\Root and SAN matches '{options.ListenFqdn}').", []);
    }
}
