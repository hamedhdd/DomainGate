using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;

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
/// Strips Windows PowerShell -EncodedCommand CLIXML progress noise from stderr and returns crisp, human-readable error text.
/// </summary>
public static class PowerShellErrorFormatter
{
    public static string CleanStderr(string? rawStderr)
    {
        if (string.IsNullOrWhiteSpace(rawStderr))
            return string.Empty;

        string text = rawStderr.Trim();
        if (!text.StartsWith("#< CLIXML", StringComparison.OrdinalIgnoreCase) && !text.Contains("<Objs ", StringComparison.Ordinal))
            return text;

        try
        {
            int xmlStart = text.IndexOf('<');
            if (xmlStart < 0) return text;
            // CLIXML starts with "#< CLIXML\r\n<Objs ...>" — skip the leading "#< CLIXML" header line
            int objsIdx = text.IndexOf("<Objs", StringComparison.OrdinalIgnoreCase);
            if (objsIdx < 0) return text;

            var doc = XDocument.Parse(text[objsIdx..]);
            var errorLines = doc.Descendants()
                .Where(e => e.Name.LocalName == "S" && string.Equals(e.Attribute("S")?.Value, "Error", StringComparison.OrdinalIgnoreCase))
                .Select(e => DecodeCliXmlNewlines(e.Value))
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .ToList();

            if (errorLines.Count > 0)
            {
                string combined = string.Concat(errorLines).Trim();
                // Keep only the actual error message lines before PowerShell's "At line:" / "+ CategoryInfo" footer
                var cleanLines = new List<string>();
                foreach (string rawLine in combined.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    string trimmed = rawLine.Trim();
                    if (trimmed.StartsWith("At line:", StringComparison.OrdinalIgnoreCase)
                        || trimmed.StartsWith("+ CategoryInfo", StringComparison.OrdinalIgnoreCase)
                        || trimmed.StartsWith("+ FullyQualifiedErrorId", StringComparison.OrdinalIgnoreCase)
                        || trimmed.StartsWith('+'))
                    {
                        break;
                    }
                    cleanLines.Add(trimmed);
                }
                string summary = string.Join(" ", cleanLines.Take(3));
                return string.IsNullOrWhiteSpace(summary) ? combined : summary;
            }
        }
        catch
        {
            // Fall through if XML is truncated
        }

        return text;
    }

    private static string DecodeCliXmlNewlines(string value) =>
        value.Replace("_x000D__x000A_", "\n").Replace("_x000A_", "\n").Replace("_x000D_", "\r");
}

/// <summary>
/// Shared per-run transactional state tracking stopped service status, pre-upgrade binary/config backups,
/// and safe restoration on failure so a failed upgrade never leaves mixed assemblies or a stopped MFA service.
/// </summary>
public sealed class UpgradeRollbackContext : IDisposable
{
    public bool ServiceWasStoppedForUpgrade { get; set; }
    public bool ServiceCreatedByThisRun { get; set; }
    public bool ServiceRestartedByUpgrade { get; set; }
    public bool BinariesModified { get; set; }
    public bool ConfigModified { get; set; }
    public bool AclsModified { get; set; }
    public bool ServiceConfigModified { get; set; }
    public string? BinaryBackupDirectory { get; set; }
    public string? ConfigBackupPath { get; set; }
    public string? DbConnStrBackupPath { get; set; }
    public bool DbConnStrExistedBeforeUpgrade { get; set; }
    public bool DbConnStrModified { get; set; }
    public string? PreviousTlsThumbprint { get; set; }
    public string? GrantedTlsPrivateKeyPath { get; set; }
    public string? GrantedTlsPrivateKeyAccount { get; set; }
    public ServiceConfigSnapshot? PreviousServiceSnapshot { get; set; }
    public bool DeferredNonElevatedAclHardening { get; set; }
    public string? InstallDirectory { get; set; }
    public string? ServiceAccount { get; set; }

    public void SnapshotExistingBinaries(string installDir)
    {
        if (!Directory.Exists(installDir)) return;
        bool hasAny = Directory.EnumerateFiles(installDir)
            .Any(f => !Path.GetFileName(f).Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
            || Directory.EnumerateDirectories(installDir)
                .Any(d => !Path.GetFileName(d).Equals("data", StringComparison.OrdinalIgnoreCase));
        if (!hasAny) return;

        string backupRoot = CreateHardenedBackupRoot();
        CopyServerBinariesAndHardenAclStep.CopyDirectoryRecursive(installDir, backupRoot);
        BinaryBackupDirectory = backupRoot;
    }

    public void SnapshotExistingConfig(string configPath)
    {
        if (!File.Exists(configPath)) return;
        string backupRoot = BinaryBackupDirectory ?? CreateHardenedBackupRoot();
        BinaryBackupDirectory = backupRoot;
        string backupCfg = Path.Combine(backupRoot, ".backup-appsettings.Production.json");
        File.Copy(configPath, backupCfg, overwrite: true);
        ConfigBackupPath = backupCfg;

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(backupCfg));
            if (doc.RootElement.TryGetProperty("DomainGate", out var dg)
                && dg.TryGetProperty("Tls", out var tls)
                && tls.TryGetProperty("CertificateThumbprint", out var tp))
            {
                PreviousTlsThumbprint = tp.GetString();
            }
        }
        catch { }
    }

    public void SnapshotExistingSealedDbConnStr(string sealedPath)
    {
        if (!File.Exists(sealedPath))
        {
            DbConnStrExistedBeforeUpgrade = false;
            return;
        }
        DbConnStrExistedBeforeUpgrade = true;
        string backupRoot = BinaryBackupDirectory ?? CreateHardenedBackupRoot();
        BinaryBackupDirectory = backupRoot;
        string backupFile = Path.Combine(backupRoot, ".backup-db.connstr.dpapi");
        File.Copy(sealedPath, backupFile, overwrite: true);
        DbConnStrBackupPath = backupFile;
    }

    /// <summary>
    /// Best-effort rollback of binaries and config that records any per-file error into warnings
    /// instead of throwing mid-restore, ensuring callers can still restore ACLs, SCM config, and restart the old service.
    /// </summary>
    public bool RestoreBinariesAndConfig(string installDir, List<string>? warnings = null)
    {
        bool allRestored = true;
        warnings ??= [];

        if (BinariesModified && !string.IsNullOrWhiteSpace(BinaryBackupDirectory) && Directory.Exists(BinaryBackupDirectory))
        {
            if (Directory.Exists(installDir))
            {
                foreach (string file in Directory.GetFiles(installDir))
                {
                    string name = Path.GetFileName(file);
                    if (name.Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                        continue;
                    try
                    {
                        File.Delete(file);
                    }
                    catch (Exception ex)
                    {
                        allRestored = false;
                        warnings.Add($"Rollback warning: could not remove '{file}': {ex.Message}");
                    }
                }
                foreach (string sub in Directory.GetDirectories(installDir))
                {
                    string name = Path.GetFileName(sub);
                    if (name.Equals("data", StringComparison.OrdinalIgnoreCase))
                        continue;
                    try
                    {
                        Directory.Delete(sub, recursive: true);
                    }
                    catch (Exception ex)
                    {
                        allRestored = false;
                        warnings.Add($"Rollback warning: could not remove directory '{sub}': {ex.Message}");
                    }
                }
            }

            // Restore each backed-up binary file individually so one locked file never aborts the rest
            if (!CopyDirectoryBestEffort(BinaryBackupDirectory, installDir, excludeBackupMarker: true, warnings))
                allRestored = false;
        }

        if (ConfigModified && !string.IsNullOrWhiteSpace(ConfigBackupPath) && File.Exists(ConfigBackupPath))
        {
            try
            {
                File.Copy(ConfigBackupPath, Path.Combine(installDir, "appsettings.Production.json"), overwrite: true);
            }
            catch (Exception ex)
            {
                allRestored = false;
                warnings.Add($"Rollback warning: could not restore appsettings.Production.json: {ex.Message}");
            }
        }

        if (DbConnStrModified)
        {
            string sealedDest = Path.Combine(installDir, "data", DpapiDbConnectionStringSealer.SealedFileName);
            try
            {
                if (DbConnStrExistedBeforeUpgrade && !string.IsNullOrWhiteSpace(DbConnStrBackupPath) && File.Exists(DbConnStrBackupPath))
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(sealedDest)!);
                    File.Copy(DbConnStrBackupPath, sealedDest, overwrite: true);
                }
                else if (!DbConnStrExistedBeforeUpgrade && File.Exists(sealedDest))
                {
                    File.Delete(sealedDest);
                }
            }
            catch (Exception ex)
            {
                allRestored = false;
                warnings.Add($"Rollback warning: could not restore data\\{DpapiDbConnectionStringSealer.SealedFileName}: {ex.Message}");
            }
        }

        return allRestored;
    }

    private static bool CopyDirectoryBestEffort(string sourceDir, string targetDir, bool excludeBackupMarker, List<string> warnings)
    {
        bool ok = true;
        try { Directory.CreateDirectory(targetDir); }
        catch (Exception ex)
        {
            warnings.Add($"Rollback warning: could not create '{targetDir}': {ex.Message}");
            return false;
        }

        foreach (string file in Directory.GetFiles(sourceDir))
        {
            string name = Path.GetFileName(file);
            if (name.Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                continue;
            if (excludeBackupMarker && name.Equals(".backup-appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                continue;
            try
            {
                File.Copy(file, Path.Combine(targetDir, name), overwrite: true);
            }
            catch (Exception ex)
            {
                ok = false;
                warnings.Add($"Rollback warning: could not restore '{name}': {ex.Message}");
            }
        }
        foreach (string sub in Directory.GetDirectories(sourceDir))
        {
            string name = Path.GetFileName(sub);
            if (name.Equals("data", StringComparison.OrdinalIgnoreCase))
                continue;
            if (!CopyDirectoryBestEffort(sub, Path.Combine(targetDir, name), excludeBackupMarker, warnings))
                ok = false;
        }
        return ok;
    }

    private static string CreateHardenedBackupRoot()
    {
        string baseDir = Path.Combine(SetupWizardHelpers.GetSetupLogDirectory(), "Backups");
        string backupRoot = Path.Combine(baseDir, "Upgrade_" + Guid.NewGuid().ToString("N")[..10]);
        try
        {
            Directory.CreateDirectory(backupRoot);
            if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            {
                NtfsAclHardener.HardenDataDirectory(backupRoot, @"NT AUTHORITY\SYSTEM", []);
            }
            return backupRoot;
        }
        catch
        {
            // Non-elevated test fallback
            string fallback = Path.Combine(Path.GetTempPath(), "DomainGateUpgradeBackup_" + Guid.NewGuid().ToString("N")[..10]);
            Directory.CreateDirectory(fallback);
            return fallback;
        }
    }

    public void Dispose()
    {
        if (!string.IsNullOrWhiteSpace(BinaryBackupDirectory) && Directory.Exists(BinaryBackupDirectory))
        {
            try { Directory.Delete(BinaryBackupDirectory, recursive: true); } catch { }
        }
    }
}

/// <summary>
/// Step 0a: Strictly read-only preflight checks (source directory, host/port/TLS parameters, and ALL master key checks:
/// supplied key vs data\master.key.dpapi vs legacy v1.3.0 Registry key) executed BEFORE stopping any running service.
/// </summary>
public sealed class PreflightUpgradeValidationStep(IServiceRegistryKeyStore? registryKeyStore = null) : ISetupStep
{
    private readonly IServiceRegistryKeyStore _registryKeyStore = registryKeyStore ?? new WindowsServiceRegistryKeyStore();

    public string StepId => "preflight-upgrade";
    public string StepName => "Run read-only preflight and master key conflict checks";
    public bool ShouldRun(WizardInstallOptions options) => !string.IsNullOrWhiteSpace(options.InstallDirectory);

    public Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        var warnings = new List<string>();
        if (!SetupInputValidation.IsSafeHost(options.ListenFqdn))
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, "Invalid Listen FQDN.", warnings));
        if (options.Port is < 1 or > 65535)
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, "Port must be between 1 and 65535.", warnings));

        if (!options.DryRun)
        {
            if (string.IsNullOrWhiteSpace(options.ServerSourceDirectory) || !Directory.Exists(options.ServerSourceDirectory))
            {
                return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                    $"Server source directory not found: '{options.ServerSourceDirectory}'.", warnings));
            }

            string thumb = options.TlsCertThumbprint.Trim().Replace(" ", "").Replace(":", "");
            if (string.IsNullOrWhiteSpace(thumb) && !options.CreateLabSelfSignedCert)
            {
                return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                    "A valid TLS certificate thumbprint (or lab cert generation) is required for HTTPS.", warnings));
            }
        }

        string dataDir = Path.Combine(options.InstallDirectory, "data");
        var keyCheck = DpapiMasterKeySealer.ValidateReadOnly(
            dataDir, options.ServiceName, options.HaMasterKeyBase64, _registryKeyStore, options.ForceOverwriteMasterKey);
        if (!keyCheck.Succeeded)
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, keyCheck.Message, warnings));
        }

        string msg = options.DryRun
            ? "[Dry-Run] Read-only preflight and master key conflict checks passed."
            : "Read-only preflight and master key conflict checks passed (existing service untouched).";
        return Task.FromResult(new InstallStepResult(StepId, StepName, true, false, msg, warnings));
    }
}

/// <summary>
/// Step 0b (Optional): Idempotently provisions and installs a dedicated least-privilege Active Directory gMSA
/// (e.g. CORP\gmsa-domaingate$) before NTFS ACLs and Windows Service registration run.
/// </summary>
public sealed class ProvisionGmsaStep(IProcessRunner runner) : ISetupStep
{
    public string StepId => "provision-gmsa";
    public string StepName => "Provision dedicated AD Group Managed Service Account (gMSA)";
    public bool ShouldRun(WizardInstallOptions options) =>
        options.ProvisionGmsa
        && !string.IsNullOrWhiteSpace(options.ServiceAccount)
        && options.ServiceAccount.Trim().EndsWith('$');

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        string rawAcct = options.ServiceAccount.Trim();
        string sam = rawAcct.Contains('\\') ? rawAcct[(rawAcct.LastIndexOf('\\') + 1)..] : rawAcct;
        string gmsaName = sam.TrimEnd('$');

        if (!SetupInputValidation.IsSafeAdName(gmsaName) || gmsaName.Length > 15)
            return new InstallStepResult(StepId, StepName, false, false, $"Invalid gMSA name '{gmsaName}' (must be <= 15 alphanumeric/hyphen characters).", []);
        if (!SetupInputValidation.IsSafeHost(options.ListenFqdn))
            return new InstallStepResult(StepId, StepName, false, false, "Invalid Listen FQDN for gMSA DNSHostName.", []);

        string hostComputer = Environment.MachineName + "$";
        string haGroup = options.GmsaAllowedPrincipalsGroup?.Trim() ?? string.Empty;
        string haGroupOu = options.AdGroupsTargetOu?.Trim() ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(haGroup) && !SetupInputValidation.IsSafeAdName(haGroup))
            return new InstallStepResult(StepId, StepName, false, false, $"Invalid gMSA allowed principals group name '{haGroup}'.", []);

        var preWarnings = new List<string>();
        if (!string.IsNullOrWhiteSpace(haGroup) && string.IsNullOrWhiteSpace(haGroupOu))
        {
            preWarnings.Add($"No target OU specified for HA gMSA group '{haGroup}'; it will be created in CN=Users. Place it in a restricted Tier-0 OU (via AdGroupsTargetOu) so only Tier-0 admins can add computers allowed to retrieve the gMSA password.");
        }

        if (options.DryRun)
        {
            string principalDesc = string.IsNullOrWhiteSpace(haGroup) ? $"'{hostComputer}'" : $"dedicated HA group '{haGroup}' (containing '{hostComputer}')";
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would ensure AD gMSA '{gmsaName}' exists, audit PrincipalsAllowedToRetrieveManagedPassword and DNSHostName, authorize {principalDesc}, and run Install-ADServiceAccount.", preWarnings);
        }

        string allowLabKdsLiteral = options.AllowLabKdsRootKeyInit ? "$true" : "$false";
        string script = string.Join("; ", [
            "$ErrorActionPreference='Stop'",
            "$ProgressPreference='SilentlyContinue'",
            "Import-Module ActiveDirectory",
            "Import-Module Kds -ErrorAction SilentlyContinue",
            $"$name = {SetupInputValidation.EscapePsSingleQuoted(gmsaName)}",
            $"$fqdn = {SetupInputValidation.EscapePsSingleQuoted(options.ListenFqdn.Trim())}",
            $"$hostComp = {SetupInputValidation.EscapePsSingleQuoted(hostComputer)}",
            $"$haGroup = {SetupInputValidation.EscapePsSingleQuoted(haGroup)}",
            $"$targetOu = {SetupInputValidation.EscapePsSingleQuoted(haGroupOu)}",
            $"$allowLabKdsInit = {allowLabKdsLiteral}",
            "$hostObj = Get-ADComputer -Identity $env:COMPUTERNAME -ErrorAction Stop",
            "$targetPrincipal = $hostComp",
            "if ($haGroup) { " +
                "$grp = Get-ADGroup -Filter \"Name -eq '$haGroup'\" -ErrorAction SilentlyContinue; " +
                "if (-not $grp) { if ($targetOu) { $grp = New-ADGroup -Name $haGroup -Path $targetOu -GroupCategory Security -GroupScope Global -Description 'DomainGate Auth Server HA nodes authorized to retrieve gMSA password' -PassThru } else { $grp = New-ADGroup -Name $haGroup -GroupCategory Security -GroupScope Global -Description 'DomainGate Auth Server HA nodes authorized to retrieve gMSA password' -PassThru } }; " +
                "$isMember = @(Get-ADGroupMember -Identity $grp -ErrorAction SilentlyContinue | Where-Object { $_.DistinguishedName -eq $hostObj.DistinguishedName }).Count -gt 0; " +
                "if (-not $isMember) { Add-ADGroupMember -Identity $grp -Members $hostObj -ErrorAction Stop; Write-Output 'DG_NOTE:Added computer account to HA gMSA group; run klist -li 0x3e7 purge or reboot this node before starting the service if Install-ADServiceAccount fails.' }; " +
                "$targetPrincipal = $grp.SamAccountName " +
            "}",
            "$acct = Get-ADServiceAccount -Filter \"Name -eq '$name'\" -Properties PrincipalsAllowedToRetrieveManagedPassword,DNSHostName -ErrorAction SilentlyContinue",
            "if (-not $acct) { " +
                "$forest = Get-ADForest; " +
                "$forestDcCount = 0; " +
                "foreach ($dom in @($forest.Domains)) { $forestDcCount += @(Get-ADDomainController -Filter * -Server $dom).Count }; " +
                "$readyCutoffUtc = [DateTime]::UtcNow.AddHours(-11); " +
                "$readyKds = @(Get-KdsRootKey -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ -and ($_.EffectiveTime -is [DateTime]) -and $_.EffectiveTime.ToUniversalTime() -le $readyCutoffUtc }); " +
                "$addedKds = $false; " +
                "if ($readyKds.Count -eq 0) { " +
                    "if ($allowLabKdsInit -and $forestDcCount -le 1) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24)) | Out-Null; $addedKds = $true; Start-Sleep -Seconds 3 } " +
                    "elseif ($forestDcCount -gt 1) { throw \"No mature AD KDS Root Key exists in this multi-DC forest ($forestDcCount DCs across $($forest.Domains.Count) domain(s)). Run 'Add-KdsRootKey -EffectiveTime (Get-Date)' on a DC and wait 10 hours for forest-wide replication, or switch Service Account to NT SERVICE\\DomainGateAuthServer.\" } " +
                    "else { throw \"No mature AD KDS Root Key exists in this forest. Because KDS Root Key creation is a permanent forest-wide change, either run 'Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24))' manually (or re-run with AllowLabKdsRootKeyInit enabled in a single-DC lab), or switch Service Account to NT SERVICE\\DomainGateAuthServer.\" } " +
                "}; " +
                "for ($attempt = 1; $attempt -le 3; $attempt++) { " +
                    "try { New-ADServiceAccount -Name $name -DNSHostName $fqdn -PrincipalsAllowedToRetrieveManagedPassword $targetPrincipal -Description 'Dedicated least-privilege gMSA for DomainGate Auth Server' | Out-Null; break } " +
                    "catch { " +
                        "$isNoKey = ($_.Exception.Message -match 'Key does not exist') -or ($_.FullyQualifiedErrorId -match '-2146893811'); " +
                        "if ($isNoKey -and $allowLabKdsInit -and $forestDcCount -le 1 -and $attempt -lt 3) { " +
                            "if (-not $addedKds) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24)) | Out-Null; $addedKds = $true }; " +
                            "Start-Sleep -Seconds 3; continue " +
                        "}; " +
                        "throw " +
                    "} " +
                "} " +
            "} else { " +
                "if ($acct.DNSHostName -and ($acct.DNSHostName -ine $fqdn)) { Write-Output \"DG_WARN:Existing gMSA '$name' has DNSHostName '$($acct.DNSHostName)' (expected '$fqdn'). Verify this is intentional (e.g. shared HA FQDN).\" }; " +
                "$allowed = @($acct.PrincipalsAllowedToRetrieveManagedPassword); " +
                "$broadSids = @('S-1-1-0','S-1-5-11','S-1-5-7'); " +
                "$broadRids = @('-513','-515','-516'); " +
                "$unexpected = @(); " +
                "foreach ($pDn in $allowed) { " +
                    "try { $obj = Get-ADObject -Identity $pDn -Properties objectSid,sAMAccountName,objectClass -ErrorAction Stop; $sidStr = $obj.objectSid.Value; " +
                        "$isBroad = ($broadSids -contains $sidStr) -or (@($broadRids | Where-Object { $sidStr.EndsWith($_) }).Count -gt 0); " +
                        "if ($isBroad) { throw \"Existing gMSA '$name' allows overly broad principal '$($obj.sAMAccountName)' ($sidStr) to retrieve its managed password. Restrict PrincipalsAllowedToRetrieveManagedPassword to this host or a dedicated server group before continuing.\" }; " +
                        "$isThisHost = ($obj.DistinguishedName -eq $hostObj.DistinguishedName); " +
                        "$isConfiguredGroup = ($haGroup -and ($obj.sAMAccountName -ieq $haGroup)); " +
                        "if (-not $isThisHost -and -not $isConfiguredGroup) { $unexpected += \"$($obj.sAMAccountName) ($($obj.objectClass))\" } " +
                    "} catch { if ($_.Exception.Message -like 'Existing gMSA*') { throw }; $unexpected += $pDn } " +
                "}; " +
                "if ($unexpected.Count -gt 0) { Write-Output \"DG_WARN:Existing gMSA '$name' also allows other principal(s) to retrieve its password: $($unexpected -join ', '). Ensure only authorized DomainGate server nodes/groups are listed.\" } " +
            "}",
            "Install-ADServiceAccount -Identity $name",
            "if (-not (Test-ADServiceAccount -Identity $name)) { throw \"gMSA '$name' failed Test-ADServiceAccount on $hostComp. If you just added this computer to an HA server group, run 'klist -li 0x3e7 purge' or reboot and retry.\" }",
            "try { $gmsaObj = Get-ADServiceAccount -Identity $name; $waag = Get-ADGroup -Identity 'S-1-5-32-560' -ErrorAction Stop; $isWaagMember = @(Get-ADGroupMember -Identity $waag -ErrorAction SilentlyContinue | Where-Object { $_.DistinguishedName -eq $gmsaObj.DistinguishedName }).Count -gt 0; if (-not $isWaagMember) { Add-ADGroupMember -Identity $waag -Members $gmsaObj -ErrorAction Stop } } catch { Write-Warning \"Could not add gMSA '$name' to Windows Authorization Access Group (S-1-5-32-560): $($_.Exception.Message)\" }"
        ]);

        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var res = await runner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], ct);
        if (res.ExitCode != 0)
        {
            string cleanErr = PowerShellErrorFormatter.CleanStderr(res.StandardError);
            if (string.IsNullOrWhiteSpace(cleanErr)) cleanErr = res.StandardOutput.Trim();
            string tip = cleanErr.Contains("0x80070032", StringComparison.OrdinalIgnoreCase) || cleanErr.Contains("not supported", StringComparison.OrdinalIgnoreCase)
                ? "Tip: Sign out/in or reboot if this DC was just promoted (to refresh the Enterprise Admins token), verify Forest Functional Level >= 2012, or switch Service Account to 'NT SERVICE\\DomainGateAuthServer'."
                : "Tip: On a fresh DC run 'Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24))', wait 5s, and retry; for HA nodes added to a server group, run 'klist -li 0x3e7 purge' or reboot; or switch Service Account to 'NT SERVICE\\DomainGateAuthServer'.";
            return new InstallStepResult(StepId, StepName, false, false,
                $"gMSA provisioning failed: {cleanErr} ({tip})", []);
        }

        var gmsaWarnings = new List<string>(preWarnings);
        foreach (string line in (res.StandardOutput ?? string.Empty).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("DG_WARN:", StringComparison.Ordinal))
                gmsaWarnings.Add(line["DG_WARN:".Length..].Trim());
            else if (line.StartsWith("DG_NOTE:", StringComparison.Ordinal))
                gmsaWarnings.Add(line["DG_NOTE:".Length..].Trim());
        }

        return new InstallStepResult(StepId, StepName, true, false,
            $"Verified and installed AD gMSA '{rawAcct}' on '{hostComputer}'.", gmsaWarnings);
    }
}

/// <summary>
/// Step 0c: Stops an existing running DomainGateAuthServer Windows Service and waits until it fully exits
/// (releasing .exe/.dll file handles) BEFORE any upgrade binaries are copied.
/// </summary>
public sealed class StopExistingServiceStep(
    IWindowsServiceLifecycle serviceLifecycle,
    UpgradeRollbackContext? rollbackContext = null) : ISetupStep
{
    public string StepId => "stop-service";
    public string StepName => "Stop running DomainGate service before binary upgrade";
    public bool ShouldRun(WizardInstallOptions options) => options.InstallWindowsService;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        if (options.DryRun)
        {
            bool running = serviceLifecycle.IsServiceRunning(options.ServiceName);
            string msg = running
                ? $"[Dry-Run] Would stop running service '{options.ServiceName}' and wait for process exit before copying binaries."
                : $"[Dry-Run] Service '{options.ServiceName}' is not currently running.";
            return new InstallStepResult(StepId, StepName, true, false, msg, []);
        }

        if (!serviceLifecycle.ServiceExists(options.ServiceName) || !serviceLifecycle.IsServiceRunning(options.ServiceName))
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"Service '{options.ServiceName}' is not running; ready for binary installation.", []);
        }

        // Capture pre-upgrade service account/binPath/sidtype snapshot BEFORE stopping or changing ACLs/SCM config
        if (rollbackContext is not null)
        {
            rollbackContext.PreviousServiceSnapshot ??= serviceLifecycle.CaptureSnapshot(options.ServiceName);
        }

        bool stopped = await serviceLifecycle.StopAndWaitAsync(options.ServiceName, TimeSpan.FromSeconds(15), ct);
        if (!stopped)
        {
            return new InstallStepResult(StepId, StepName, false, false,
                $"Timed out waiting for running service '{options.ServiceName}' to stop; aborted before modifying any files.", []);
        }

        if (rollbackContext is not null)
        {
            rollbackContext.ServiceWasStoppedForUpgrade = true;
            rollbackContext.InstallDirectory = options.InstallDirectory;
            rollbackContext.ServiceAccount = options.ServiceAccount;
        }

        return new InstallStepResult(StepId, StepName, true, false,
            $"Stopped running service '{options.ServiceName}' cleanly before copying binaries.", []);
    }
}

/// <summary>
/// Step 1: Backs up existing binaries, hardens NTFS ACLs on both InstallDirectory (ReadAndExecute for service account; zero Users/Authenticated Users access)
/// and data\ (Modify for service account), copies DomainGate.Server binaries, and seals/verifies any supplied HA cluster master key
/// via Windows DPAPI into data\master.key.dpapi (never plaintext Registry Environment).
/// </summary>
public sealed class CopyServerBinariesAndHardenAclStep(
    IServiceRegistryKeyStore? registryKeyStore = null,
    UpgradeRollbackContext? rollbackContext = null,
    IWindowsServiceLifecycle? serviceLifecycle = null) : ISetupStep
{
    private readonly IServiceRegistryKeyStore _registryKeyStore = registryKeyStore ?? new WindowsServiceRegistryKeyStore();
    private readonly IWindowsServiceLifecycle? _serviceLifecycle = serviceLifecycle;
    /// <summary>
    /// Test-only opt-in allowing non-elevated unit tests to exercise copy/ACL logic.
    /// Production wizard and CLI always require Administrator elevation and leave this false.
    /// </summary>
    internal static bool AllowNonElevatedTestFallback { get; set; }

    public string StepId => "copy-server";
    public string StepName => "Install server binaries and harden NTFS ACLs";
    public bool ShouldRun(WizardInstallOptions options) => !string.IsNullOrWhiteSpace(options.InstallDirectory);

    public Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        var warnings = new List<string>();
        if (ServiceAccountSidResolver.IsSharedNetworkService(options.ServiceAccount))
        {
            warnings.Add("NT AUTHORITY\\NetworkService is shared with other Windows services and acts as the host/DC computer account on the network. Use a dedicated AD gMSA (recommended on Domain Controllers) or NT SERVICE\\DomainGateAuthServer.");
        }

        string dataDir = Path.Combine(options.InstallDirectory, "data");
        if (options.DryRun)
        {
            string haNote = string.IsNullOrWhiteSpace(options.HaMasterKeyBase64)
                ? string.Empty
                : (options.ForceOverwriteMasterKey
                    ? " and seal/force-overwrite the 32-byte HA cluster master key in DPAPI-encrypted data\\master.key.dpapi"
                    : " and seal/verify the 32-byte HA cluster master key in DPAPI-encrypted data\\master.key.dpapi (refusing if a different key already exists)");
            return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would harden '{options.InstallDirectory}' (Administrators owner, SYSTEM/Admins Full, '{options.ServiceAccount}' ReadAndExecute), copy server files from '{options.ServerSourceDirectory}', lock down '{dataDir}' (Modify for '{options.ServiceAccount}'){haNote}.",
                warnings));
        }

        if (string.IsNullOrWhiteSpace(options.ServerSourceDirectory) || !Directory.Exists(options.ServerSourceDirectory))
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                $"Server source directory not found: '{options.ServerSourceDirectory}'.", warnings));
        }

        // Re-validate read-only key constraints (defense-in-depth if step is invoked standalone outside SetupOrchestrator)
        var preCheck = DpapiMasterKeySealer.ValidateReadOnly(
            dataDir, options.ServiceName, options.HaMasterKeyBase64, _registryKeyStore, options.ForceOverwriteMasterKey);
        if (!preCheck.Succeeded)
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, preCheck.Message, warnings));
        }

        string? legacyRegKey = _registryKeyStore.TryReadLegacyMasterKey(options.ServiceName);
        bool isElevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        if (!isElevated && !AllowNonElevatedTestFallback)
        {
            return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                "Administrator elevation is required to set folder ownership and harden NTFS permissions on the install directory.", warnings));
        }

        // Fresh-install DLL/data-planting guard: if no existing service is installed and the target folder already exists
        // with unexpected files (including any pre-planted files inside data\ such as db.connstr.dpapi, domaingate.db,
        // or master.key.dpapi, or non-package DLLs like version.dll), refuse to install.
        bool isExistingService = (rollbackContext?.ServiceWasStoppedForUpgrade == true)
            || (_serviceLifecycle is not null && _serviceLifecycle.ServiceExists(options.ServiceName));
        if (!isExistingService && Directory.Exists(options.InstallDirectory))
        {
            string? unexpected = FindUnexpectedPreExistingFile(options.InstallDirectory, options.ServerSourceDirectory, isFreshInstall: true);
            if (unexpected is not null)
            {
                return Task.FromResult(new InstallStepResult(StepId, StepName, false, false,
                    $"Refusing fresh install into existing folder '{options.InstallDirectory}' because it contains unexpected pre-existing file '{unexpected}' not in the server package. If this folder was left behind by a previous failed DomainGate install, you can safely delete it and retry; otherwise empty the folder or use the default under %ProgramFiles%\\DomainGate\\Server to prevent DLL/data planting.", warnings));
            }
        }

        Directory.CreateDirectory(options.InstallDirectory);
        if (rollbackContext is not null)
        {
            rollbackContext.InstallDirectory = options.InstallDirectory;
            rollbackContext.ServiceAccount = options.ServiceAccount;
            rollbackContext.SnapshotExistingBinaries(options.InstallDirectory);
        }

        if (isElevated)
        {
            // Harden BEFORE copying binaries/config so inherited C:\ Authenticated Users / Users ACEs are stripped with zero TOCTOU window
            if (rollbackContext is not null)
                rollbackContext.AclsModified = true;
            NtfsAclHardener.HardenInstallDirectory(options.InstallDirectory, options.ServiceAccount, warnings);
        }

        if (rollbackContext is not null)
            rollbackContext.BinariesModified = true;

        CopyDirectoryRecursive(options.ServerSourceDirectory, options.InstallDirectory);

        Directory.CreateDirectory(dataDir);
        if (isElevated)
        {
            NtfsAclHardener.HardenDataDirectory(dataDir, options.ServiceAccount, warnings);
        }

        if (!string.IsNullOrWhiteSpace(options.HaMasterKeyBase64))
        {
            var sealRes = DpapiMasterKeySealer.SealOrVerify(dataDir, options.HaMasterKeyBase64, options.ForceOverwriteMasterKey, legacyRegKey);
            if (!sealRes.Succeeded)
                return Task.FromResult(new InstallStepResult(StepId, StepName, false, false, sealRes.Message, warnings));
            warnings.Add(sealRes.Message);
        }

        if (!isElevated)
        {
            if (rollbackContext is not null)
            {
                // Defer non-elevated ACL strip until after WriteServerConfigStep / InstallWindowsServiceStep complete in orchestrator
                rollbackContext.DeferredNonElevatedAclHardening = true;
            }
            else
            {
                // Standalone test invocation: apply identical protected ACLs immediately
                NtfsAclHardener.HardenDataDirectory(dataDir, options.ServiceAccount, warnings);
                NtfsAclHardener.HardenInstallDirectory(options.InstallDirectory, options.ServiceAccount, warnings);
            }
        }

        return Task.FromResult(new InstallStepResult(StepId, StepName, true, false,
            $"Installed server binaries to '{options.InstallDirectory}' with protected NTFS ACLs on both install root (ReadAndExecute) and data\\ (Modify).", warnings));
    }

    internal static string? FindUnexpectedPreExistingFile(string installDir, string sourceDir, bool isFreshInstall = true)
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string srcFile in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
        {
            allowed.Add(Path.GetRelativePath(sourceDir, srcFile));
        }

        foreach (string existing in Directory.EnumerateFiles(installDir, "*", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(installDir, existing);
            // Only skip data\ and appsettings.Production.json during upgrades; on a fresh install,
            // pre-planted files in data\ (e.g. db.connstr.dpapi, domaingate.db, master.key.dpapi) MUST be refused.
            if (!isFreshInstall)
            {
                if (rel.Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (rel.StartsWith("data" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                    || rel.StartsWith("data/", StringComparison.OrdinalIgnoreCase))
                    continue;
            }
            if (!allowed.Contains(rel))
                return rel;
        }
        return null;
    }

    internal static void CopyDirectoryRecursive(string sourceDir, string targetDir, bool excludeBackupMarker = false)
    {
        Directory.CreateDirectory(targetDir);
        foreach (string file in Directory.GetFiles(sourceDir))
        {
            string name = Path.GetFileName(file);
            if (name.Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                continue; // Preserved/generated in config step
            if (excludeBackupMarker && name.Equals(".backup-appsettings.Production.json", StringComparison.OrdinalIgnoreCase))
                continue;
            File.Copy(file, Path.Combine(targetDir, name), overwrite: true);
        }
        foreach (string sub in Directory.GetDirectories(sourceDir))
        {
            string name = Path.GetFileName(sub);
            if (name.Equals("data", StringComparison.OrdinalIgnoreCase))
                continue;
            CopyDirectoryRecursive(sub, Path.Combine(targetDir, name), excludeBackupMarker);
        }
    }

    public static void HardenInstallDirectoryAcl(string installDir, string serviceAccount, List<string> warnings) =>
        NtfsAclHardener.HardenInstallDirectory(installDir, serviceAccount, warnings);

    public static void HardenDataDirectoryAcl(string dataDir, string serviceAccount, List<string> warnings) =>
        NtfsAclHardener.HardenDataDirectory(dataDir, serviceAccount, warnings);
}

/// <summary>
/// Step 2: Validates or creates TLS certificate (trusting lab certs in LocalMachine\Root),
/// grants private-key Read ACL to the service account, and writes thumbprint-pinned appsettings.Production.json.
/// </summary>
public sealed class WriteServerConfigStep(
    ICertificateInspector certInspector,
    UpgradeRollbackContext? rollbackContext = null) : ISetupStep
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

        string thumbprint = options.TlsCertThumbprint.Trim().Replace(" ", "").Replace(":", "").ToUpperInvariant();
        if (options.CreateLabSelfSignedCert && string.IsNullOrWhiteSpace(thumbprint))
        {
            if (options.DryRun)
            {
                thumbprint = "<NEW-LAB-ECDSA-P256-CERT>";
                warnings.Add("Lab self-signed certificate selected (will install public cert into LocalMachine\\Root so strict AllowInvalid=false passes in lab).");
            }
            else
            {
                var created = certInspector.CreateLabSelfSignedCertificate(options.ListenFqdn, System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine, installToTrustedRoot: true);
                thumbprint = created.Thumbprint;
                warnings.Add($"Generated lab-only self-signed ECDSA P-256 certificate ({thumbprint}) and trusted its public cert in LocalMachine\\Root. Replace with an AD CS CA certificate in production.");
            }
        }

        if (string.IsNullOrWhiteSpace(thumbprint))
            return new InstallStepResult(StepId, StepName, false, false, "A valid TLS certificate thumbprint (or lab cert generation) is required for HTTPS.", warnings);

        if (!options.DryRun)
        {
            var aclRes = certInspector.GrantPrivateKeyReadAccess(thumbprint, options.ServiceAccount);
            if (!aclRes.Succeeded)
            {
                warnings.Add(aclRes.Message);
            }
            else if (rollbackContext is not null && !string.IsNullOrWhiteSpace(aclRes.KeyFilePath))
            {
                rollbackContext.GrantedTlsPrivateKeyPath = aclRes.KeyFilePath;
                rollbackContext.GrantedTlsPrivateKeyAccount = options.ServiceAccount;
            }
        }

        var domainGateSection = new Dictionary<string, object?>
        {
            ["BootstrapAdminUser"] = string.IsNullOrWhiteSpace(options.BootstrapAdminUser) ? "secadmin" : options.BootstrapAdminUser.Trim().ToLowerInvariant(),
            ["Tls"] = new Dictionary<string, object?>
            {
                ["ListenPort"] = options.Port,
                ["CertificateThumbprint"] = thumbprint,
                ["StoreName"] = "My",
                ["StoreLocation"] = "LocalMachine",
                ["AllowInvalid"] = false
            }
        };

        if (!string.IsNullOrWhiteSpace(options.AdminAllowedCidrs))
        {
            var cidrs = options.AdminAllowedCidrs
                .Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var c in cidrs)
            {
                if (!System.Net.IPNetwork.TryParse(c, out _) && !System.Net.IPAddress.TryParse(c, out _))
                {
                    return new InstallStepResult(StepId, StepName, false, false,
                        $"Invalid CIDR/IP entry '{c}' in AdminAllowedCidrs. Use valid IPv4/IPv6 CIDR syntax (e.g. 127.0.0.1/32,::1/128,10.0.10.0/24).", warnings);
                }
            }
            if (cidrs.Length > 0)
            {
                domainGateSection["AdminAllowedCidrs"] = cidrs;
            }
        }

        var adSection = new Dictionary<string, object?>
        {
            ["Mode"] = options.AdMode,
            ["DomainController"] = options.DomainControllerFqdn,
            ["Port"] = options.LdapsPort,
            ["BaseDn"] = options.BaseDn,
            ["DefaultDomain"] = options.NetBiosDomain.Trim().ToUpperInvariant(),
            ["DnsDomainName"] = options.DnsDomainName.Trim().ToLowerInvariant(),
            ["UseKerberosServiceAccount"] = options.UseKerberosServiceAccount
        };

        if (!string.IsNullOrWhiteSpace(options.ExtraPrivilegedGroups))
        {
            var extraGroups = options.ExtraPrivilegedGroups
                .Split([';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (extraGroups.Length > 0)
            {
                adSection["ExtraPrivilegedGroups"] = extraGroups;
            }
        }

        string effectiveConnStrForJson = options.DatabaseConnectionString;
        bool keepExistingSealedDb = string.Equals(
            options.DatabaseConnectionString?.Trim(),
            DpapiDbConnectionStringSealer.SealedPlaceholder,
            StringComparison.Ordinal);
        bool sealDbConnStr = !keepExistingSealedDb
            && DpapiDbConnectionStringSealer.ContainsPlaintextPassword(options.DatabaseConnectionString);
        if (sealDbConnStr)
        {
            effectiveConnStrForJson = DpapiDbConnectionStringSealer.SealedPlaceholder;
            warnings.Add("Database connection string contains a SQL password; it will be sealed via Windows DPAPI into data\\db.connstr.dpapi instead of plaintext appsettings.Production.json. For SQL Server, Integrated Security with the gMSA is recommended.");
        }

        string dataDir = Path.Combine(options.InstallDirectory, "data");
        string sealedDbPath = Path.Combine(dataDir, DpapiDbConnectionStringSealer.SealedFileName);
        if (keepExistingSealedDb && !options.DryRun && !File.Exists(sealedDbPath))
        {
            return new InstallStepResult(StepId, StepName, false, false,
                $"Database:ConnectionString is set to '{DpapiDbConnectionStringSealer.SealedPlaceholder}', but '{sealedDbPath}' does not exist. Supply the real connection string so setup can seal it, or switch to Integrated Security.", warnings);
        }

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
            ["Urls"] = "",
            ["Database"] = new Dictionary<string, object?>
            {
                ["Provider"] = options.DatabaseProvider,
                ["ConnectionString"] = effectiveConnStrForJson
            },
            ["ActiveDirectory"] = adSection,
            ["DomainGate"] = domainGateSection
        };

        string configPath = Path.Combine(options.InstallDirectory, "appsettings.Production.json");
        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would grant TLS private-key Read ACL to '{options.ServiceAccount}' and write '{configPath}' pinned to exact thumbprint '{thumbprint}' for https://{options.ListenFqdn}:{options.Port} (AD Mode={options.AdMode}, DB={options.DatabaseProvider}).", warnings);
        }

        Directory.CreateDirectory(options.InstallDirectory);
        if (sealDbConnStr)
        {
            if (rollbackContext is not null)
            {
                rollbackContext.SnapshotExistingSealedDbConnStr(sealedDbPath);
                rollbackContext.DbConnStrModified = true;
            }
            DpapiDbConnectionStringSealer.SealAndVerify(dataDir, options.DatabaseConnectionString!);
        }
        else if (!keepExistingSealedDb && File.Exists(sealedDbPath))
        {
            // Connection string no longer carries a SQL password (e.g. switched to Integrated Security) — remove stale sealed password file.
            if (rollbackContext is not null)
            {
                rollbackContext.SnapshotExistingSealedDbConnStr(sealedDbPath);
                rollbackContext.DbConnStrModified = true;
            }
            File.Delete(sealedDbPath);
        }
        if (rollbackContext is not null)
        {
            rollbackContext.SnapshotExistingConfig(configPath);
            rollbackContext.ConfigModified = true;
        }
        string json = JsonSerializer.Serialize(configObj, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(configPath, json, Encoding.UTF8, ct);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Wrote thumbprint-pinned HTTPS TLS ({thumbprint}) + LDAPS config to '{configPath}'.", warnings);
    }
}

/// <summary>
/// Step 3: Registers/updates and starts DomainGateAuthServer Windows Service with explicit service identity,
/// unrestricted service SID, auto-restart recovery, and legacy plaintext registry key cleanup.
/// </summary>
public sealed class InstallWindowsServiceStep(
    IProcessRunner runner,
    IServiceRegistryKeyStore? registryKeyStore = null,
    IWindowsServiceLifecycle? serviceLifecycle = null,
    UpgradeRollbackContext? rollbackContext = null) : ISetupStep
{
    private readonly IServiceRegistryKeyStore _registryKeyStore = registryKeyStore ?? new WindowsServiceRegistryKeyStore();
    private readonly IWindowsServiceLifecycle _serviceLifecycle = serviceLifecycle ?? new WindowsServiceLifecycle(runner);

    public string StepId => "windows-service";
    public string StepName => "Configure service, migrate key, and start DomainGate";
    public bool ShouldRun(WizardInstallOptions options) => options.InstallWindowsService;

    public async Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default)
    {
        var warnings = new List<string>();
        string exePath = Path.Combine(options.InstallDirectory, "DomainGate.Server.exe");

        if (options.DryRun)
        {
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would install/update Windows Service '{options.ServiceName}' pointing to '{exePath}' under '{options.ServiceAccount}' with unrestricted service SID, safe legacy key migration, and auto-recovery.", warnings);
        }

        if (!File.Exists(exePath))
            return new InstallStepResult(StepId, StepName, false, false, $"Service executable not found: '{exePath}'.", warnings);

        var accountArgs = BuildServiceAccountArguments(options.ServiceAccount, warnings);

        // Service was already stopped cleanly in StopExistingServiceStep when orchestrated; handle standalone stop cleanly too
        bool exists = _serviceLifecycle.ServiceExists(options.ServiceName);
        if (exists)
        {
            if (_serviceLifecycle.IsServiceRunning(options.ServiceName))
            {
                bool stopped = await _serviceLifecycle.StopAndWaitAsync(options.ServiceName, TimeSpan.FromSeconds(15), ct);
                if (!stopped)
                    return new InstallStepResult(StepId, StepName, false, false, $"Timed out stopping running service '{options.ServiceName}'.", warnings);
            }

            var cfgArgs = new List<string>
            {
                "config", options.ServiceName,
                "binPath=", exePath,
                "start=", "auto",
                "DisplayName=", "DomainGate MFA Authentication Server"
            };
            cfgArgs.AddRange(accountArgs);
            if (rollbackContext is not null)
                rollbackContext.ServiceConfigModified = true;
            var cfgRes = await runner.RunAsync("sc.exe", cfgArgs, ct);
            if (cfgRes.ExitCode != 0)
                return new InstallStepResult(StepId, StepName, false, false, $"sc.exe config failed: {cfgRes.StandardOutput} {cfgRes.StandardError}", warnings);
        }
        else
        {
            bool isVirtualSvcAcct = !string.IsNullOrWhiteSpace(options.ServiceAccount)
                && options.ServiceAccount.Trim().StartsWith(@"NT SERVICE\", StringComparison.OrdinalIgnoreCase);

            var createArgs = new List<string>
            {
                "create", options.ServiceName,
                "binPath=", exePath,
                // Create virtual-account services with start= demand until obj= "NT SERVICE\<name>" succeeds,
                // so a failed sidtype/config or cancellation can never leave a LocalSystem service set to auto-start at boot.
                "start=", isVirtualSvcAcct ? "demand" : "auto",
                "DisplayName=", "DomainGate MFA Authentication Server"
            };
            // On Windows SCM, CreateService with obj= "NT SERVICE\<name>" fails with error 1057 until
            // the service exists and its virtual SID is enabled via 'sc.exe sidtype <name> unrestricted'.
            if (!isVirtualSvcAcct)
            {
                createArgs.AddRange(accountArgs);
            }
            var createRes = await runner.RunAsync("sc.exe", createArgs, ct);
            if (createRes.ExitCode != 0)
                return new InstallStepResult(StepId, StepName, false, false, $"sc.exe create failed: {createRes.StandardOutput} {createRes.StandardError}", warnings);

            if (rollbackContext is not null)
                rollbackContext.ServiceCreatedByThisRun = true;

            if (isVirtualSvcAcct)
            {
                var sidRes = await runner.RunAsync("sc.exe", ["sidtype", options.ServiceName, "unrestricted"], ct);
                if (sidRes.ExitCode != 0)
                {
                    bool deleted = await TryDeleteCreatedServiceAsync(runner, options.ServiceName);
                    if (deleted && rollbackContext is not null) rollbackContext.ServiceCreatedByThisRun = false;
                    return new InstallStepResult(StepId, StepName, false, false,
                        $"sc.exe sidtype unrestricted failed ({(deleted ? $"deleted partially created service '{options.ServiceName}'" : $"failed to delete '{options.ServiceName}'; orchestrator rollback will retry")}): {sidRes.StandardOutput} {sidRes.StandardError}".Trim(), warnings);
                }

                var vCfgArgs = new List<string> { "config", options.ServiceName, "start=", "auto" };
                vCfgArgs.AddRange(accountArgs);
                var vCfgRes = await runner.RunAsync("sc.exe", vCfgArgs, ct);
                if (vCfgRes.ExitCode != 0)
                {
                    bool deleted = await TryDeleteCreatedServiceAsync(runner, options.ServiceName);
                    if (deleted && rollbackContext is not null) rollbackContext.ServiceCreatedByThisRun = false;
                    return new InstallStepResult(StepId, StepName, false, false,
                        $"sc.exe config (virtual service account) failed ({(deleted ? $"deleted partially created service '{options.ServiceName}'" : $"failed to delete '{options.ServiceName}'; orchestrator rollback will retry")}): {vCfgRes.StandardOutput} {vCfgRes.StandardError}".Trim(), warnings);
                }
            }
        }

        // Enable dedicated per-service SID (S-1-5-80-...), and disarm SCM crash-recovery restarts UNTIL boot is verified
        // so a crashing new binary cannot race rollback with a scheduled 5-second SCM restart.
        await runner.RunAsync("sc.exe", ["sidtype", options.ServiceName, "unrestricted"], ct);
        await runner.RunAsync("sc.exe", ["failure", options.ServiceName, "reset=", "0", "actions=", string.Empty], ct);

        // Safe legacy v1.3.0 migration: migrate DOMAINGATE_MASTER_KEY_B64 -> data\master.key.dpapi (or verify exact match) BEFORE deleting Registry entry
        string dataDir = Path.Combine(options.InstallDirectory, "data");
        var migrateRes = DpapiMasterKeySealer.MigrateAndScrubLegacyRegistryKey(
            dataDir, options.ServiceName, _registryKeyStore, options.ForceOverwriteMasterKey);
        if (!migrateRes.Succeeded)
            return new InstallStepResult(StepId, StepName, false, false, migrateRes.Message, warnings);
        if (migrateRes.Status != MasterKeyActionStatus.None)
            warnings.Add(migrateRes.Message);

        bool startedAndHealthy = await _serviceLifecycle.StartAndVerifyRunningAsync(options.ServiceName, TimeSpan.FromSeconds(15), ct);
        if (!startedAndHealthy)
            return new InstallStepResult(StepId, StepName, false, false, $"Service '{options.ServiceName}' failed to start or crashed immediately on startup.", warnings);

        // Arm automatic crash recovery ONLY after the upgraded binary has passed startup verification
        await runner.RunAsync("sc.exe", ["failure", options.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/30000"], ct);

        if (rollbackContext is not null)
            rollbackContext.ServiceRestartedByUpgrade = true;

        return new InstallStepResult(StepId, StepName, true, false,
            $"Windows Service '{options.ServiceName}' configured under '{options.ServiceAccount}' with auto-recovery and started.", warnings);
    }

    private static async Task<bool> TryDeleteCreatedServiceAsync(IProcessRunner runner, string serviceName)
    {
        try
        {
            using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var delRes = await runner.RunAsync("sc.exe", ["delete", serviceName], cleanupCts.Token);
            return delRes.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public static List<string> BuildServiceAccountArguments(string? serviceAccount, List<string> warnings)
    {
        var args = new List<string>();
        if (ServiceAccountSidResolver.IsSystemAccount(serviceAccount))
        {
            args.Add("obj=");
            args.Add("LocalSystem");
            return args;
        }

        string acct = serviceAccount!.Trim();
        args.Add("obj=");
        args.Add(acct);

        if (acct.EndsWith('$'))
        {
            // gMSA accounts (DOMAIN\acct$) accept password= "" in sc.exe
            args.Add("password=");
            args.Add(string.Empty);
        }
        else if (ServiceAccountSidResolver.IsPasswordlessServiceAccount(acct))
        {
            // NT SERVICE\<name>, NetworkService, and LocalService MUST omit password= in sc.exe;
            // passing password= "" causes ChangeServiceConfig to fail with SCM error 1057.
        }
        else
        {
            warnings.Add($"Service account '{acct}' is not a gMSA or virtual account; configure its service password manually in services.msc or migrate to a gMSA.");
        }

        return args;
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
            "$ProgressPreference='SilentlyContinue'",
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
            return new InstallStepResult(StepId, StepName, false, false, $"GPO creation failed (ensure RSAT GroupPolicy module is installed): {PowerShellErrorFormatter.CleanStderr(res.StandardError)}", []);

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

        var warnings = new List<string>();
        string targetOu = options.AdGroupsTargetOu?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(targetOu))
        {
            warnings.Add("No target OU specified for AD security groups; groups will be created in CN=Users. Move the Break-Glass group into a Tier-0 OU (restricted from Account Operators / delegated helpdesk) and alert on Security Event IDs 4728/4732.");
        }

        if (options.DryRun)
        {
            string ouNote = string.IsNullOrWhiteSpace(targetOu) ? "default CN=Users container" : $"OU '{targetOu}'";
            return new InstallStepResult(StepId, StepName, true, false,
                $"[Dry-Run] Would ensure Active Directory Global Security groups '{options.MfaUsersGroupName}' and '{options.BreakGlassGroupName}' exist in {ouNote}.", warnings);
        }

        string script = string.Join("; ", [
            "$ErrorActionPreference='Stop'",
            "$ProgressPreference='SilentlyContinue'",
            "Import-Module ActiveDirectory",
            $"$targetOu = {SetupInputValidation.EscapePsSingleQuoted(targetOu)}",
            $"$groups = @({SetupInputValidation.EscapePsSingleQuoted(options.MfaUsersGroupName.Trim())}, {SetupInputValidation.EscapePsSingleQuoted(options.BreakGlassGroupName.Trim())})",
            "foreach ($g in $groups) { if (-not (Get-ADGroup -Filter \"Name -eq '$g'\" -ErrorAction SilentlyContinue)) { if ($targetOu) { New-ADGroup -Name $g -Path $targetOu -GroupCategory Security -GroupScope Global -Description 'Managed by DomainGate MFA Setup Wizard' | Out-Null } else { New-ADGroup -Name $g -GroupCategory Security -GroupScope Global -Description 'Managed by DomainGate MFA Setup Wizard' | Out-Null } } }"
        ]);

        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var res = await runner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], ct);
        if (res.ExitCode != 0)
            return new InstallStepResult(StepId, StepName, false, false, $"AD group provisioning failed (ensure RSAT ActiveDirectory module & permissions): {PowerShellErrorFormatter.CleanStderr(res.StandardError)}", warnings);

        return new InstallStepResult(StepId, StepName, true, false,
            $"Verified AD security groups '{options.MfaUsersGroupName}' and '{options.BreakGlassGroupName}'.", warnings);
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
/// Polls until HealthCheckTimeoutSeconds (default 240s) with a 2s interval after every
/// non-healthy or failed attempt, and fails immediately if the Windows service stops.
/// </summary>
public sealed class PostInstallHealthCheckStep(
    IWindowsServiceLifecycle? serviceLifecycle = null,
    Func<string, CancellationToken, Task<string>>? httpGetAsync = null,
    TimeSpan? pollInterval = null) : ISetupStep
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

        int timeoutSec = Math.Clamp(options.HealthCheckTimeoutSeconds, 5, 600);
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(timeoutSec);
        var interval = pollInterval ?? TimeSpan.FromSeconds(2);

        // Bypass system/corporate HTTP proxies so local/DC HTTPS health checks never route out via proxy and trigger false rollbacks.
        using var handler = httpGetAsync is null ? new HttpClientHandler { UseProxy = false } : null;
        using var http = handler is not null ? new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) } : null;
        string? lastErr = null;

        while (true)
        {
            ct.ThrowIfCancellationRequested();

            if (serviceLifecycle is not null && serviceLifecycle.IsServiceStopped(options.ServiceName))
            {
                return new InstallStepResult(StepId, StepName, false, false,
                    $"Service '{options.ServiceName}' stopped during database initialization — see Application event log / DomainGate logs.", []);
            }

            try
            {
                string body = httpGetAsync is not null
                    ? await httpGetAsync(healthUrl, ct)
                    : await http!.GetStringAsync(healthUrl, ct);

                if (body.Contains("\"healthy\"", StringComparison.OrdinalIgnoreCase))
                {
                    return new InstallStepResult(StepId, StepName, true, false,
                        $"Verified live HTTPS health endpoint at '{healthUrl}'.", []);
                }

                lastErr = "Health endpoint responded without '\"healthy\"' status.";
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                if (ContainsAuthenticationException(ex))
                {
                    return new InstallStepResult(StepId, StepName, false, false,
                        $"TLS certificate validation failed at '{healthUrl}': {ex.Message} (Ensure TLS certificate is trusted by LocalMachine\\Root and SAN matches '{options.ListenFqdn}').", []);
                }
                lastErr = ex.Message;
            }

            if (serviceLifecycle is not null && serviceLifecycle.IsServiceStopped(options.ServiceName))
            {
                return new InstallStepResult(StepId, StepName, false, false,
                    $"Service '{options.ServiceName}' stopped during database initialization — see Application event log / DomainGate logs.", []);
            }

            var remaining = deadline - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero)
                break;

            await Task.Delay(remaining < interval ? remaining : interval, ct);
        }

        return new InstallStepResult(StepId, StepName, false, false,
            $"Health check timed out after {timeoutSec}s at '{healthUrl}': {lastErr} (Ensure TLS certificate is trusted by LocalMachine\\Root and SAN matches '{options.ListenFqdn}').", []);
    }

    private static bool ContainsAuthenticationException(Exception ex)
    {
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is System.Security.Authentication.AuthenticationException)
                return true;
            if (cur is AggregateException agg)
            {
                foreach (var inner in agg.InnerExceptions)
                {
                    if (ContainsAuthenticationException(inner))
                        return true;
                }
            }
        }
        return false;
    }
}
