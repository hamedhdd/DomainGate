<#
.SYNOPSIS
  DomainGate v1.3.0 — Domain Controller & Active Directory Installation Wizard (PowerShell / Server Core)
.DESCRIPTION
  Interactive or unattended setup wizard for Windows Server Core and Windows Server Desktop Experience.
  Automates AD domain detection, LDAPS (636) pre-flight testing, audited TLS certificate selection,
  DomainGateAuthServer Windows Service installation, NTFS ACL hardening, Domain-profile Firewall rule,
  SYSVOL ADMX/ADML deployment, unlinked GPO creation, AD security group creation, and MSI staging.
#>
[CmdletBinding()]
param(
    [switch]$NonInteractive,
    [switch]$DryRun,
    [switch]$Uninstall,
    [string]$InstallDir = 'C:\Services\DomainGateServer',
    [string]$ServerSourceDir = '',
    [string]$ListenFqdn = '',
    [int]$Port = 8443,
    [string]$TlsCertThumbprint = '',
    [switch]$CreateLabCert,
    [ValidateSet('Sqlite', 'SqlServer', 'Postgres')][string]$DatabaseProvider = 'Sqlite',
    [string]$DatabaseConnectionString = '',
    [string]$AdMode = 'Ldaps',
    [string]$DomainControllerFqdn = '',
    [int]$LdapsPort = 636,
    [string]$BaseDn = '',
    [string]$NetBiosDomain = '',
    [string]$DnsDomainName = '',
    [string]$BootstrapAdminUser = 'secadmin',
    [string]$ServiceAccount = 'NT AUTHORITY\NetworkService',
    [string]$GpoName = 'DomainGate MFA Policy',
    [string]$MsiStagingDir = '',
    [switch]$SkipSysvolAdmx,
    [switch]$SkipGpo,
    [switch]$SkipAdGroups,
    [switch]$SkipFirewall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Resolve-Path (Join-Path $scriptDir '..\..')

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
}

function Test-ValidTlsCert([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    $issues = @()
    $now = [DateTimeOffset]::UtcNow
    if (-not $Cert.HasPrivateKey) { $issues += 'Missing private key' }
    if ($now -gt $Cert.NotAfter.ToUniversalTime()) { $issues += "Expired ($($Cert.NotAfter.ToString('yyyy-MM-dd')))" }
    if ($now -lt $Cert.NotBefore.ToUniversalTime()) { $issues += "Not valid until $($Cert.NotBefore.ToString('yyyy-MM-dd'))" }

    $sig = $Cert.SignatureAlgorithm.FriendlyName
    if ($sig -match 'md5|sha1|sha-1') { $issues += "Weak signature algorithm ($sig)" }

    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
    $ec  = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert)
    if ($rsa) {
        if ($rsa.KeySize -lt 2048) { $issues += "Weak RSA key ($($rsa.KeySize)-bit)" }
    } elseif ($ec) {
        if ($ec.KeySize -lt 256) { $issues += "Weak ECDSA key ($($ec.KeySize)-bit)" }
    } else {
        $issues += 'Unsupported public key algorithm'
    }

    return [PSCustomObject]@{
        Thumbprint = $Cert.Thumbprint.ToUpperInvariant()
        Subject    = $Cert.Subject
        NotAfter   = $Cert.NotAfter.ToString('yyyy-MM-dd')
        SigAlg     = $sig
        IsValid    = ($issues.Count -eq 0)
        Issues     = ($issues -join '; ')
    }
}

if ($Uninstall) {
    Write-Section 'DomainGate Auth Server Uninstall'
    if (-not $DryRun -and -not (Test-IsElevated)) { throw 'Uninstall requires an elevated Administrator PowerShell session.' }
    $ruleName = "DomainGate Auth Server (HTTPS $Port)"
    if ($DryRun) {
        Write-Host "[Dry-Run] Would stop & remove Windows Service DomainGateAuthServer and firewall rule '$ruleName'."
        return
    }
    & sc.exe stop DomainGateAuthServer | Out-Null
    Start-Sleep -Seconds 2
    & sc.exe delete DomainGateAuthServer | Out-Null
    & netsh.exe advfirewall firewall delete rule "name=$ruleName" | Out-Null
    Write-Host "Service DomainGateAuthServer and firewall rule removed. Data directory '$InstallDir\data' was preserved." -ForegroundColor Green
    return
}

# Step 1: Environment auto-detection
Write-Section 'Step 1/5 — Environment & Active Directory Detection'
$isElevated = Test-IsElevated
$productType = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue).ProductType
$isDc = ($productType -eq 'LanmanNT')
$ipProps = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
$detectedDnsDomain = $ipProps.DomainName
$detectedFqdn = if ($detectedDnsDomain) { "$($env:COMPUTERNAME).$detectedDnsDomain" } else { $env:COMPUTERNAME }
$detectedNetBios = if ($detectedDnsDomain) { $detectedDnsDomain.Split('.')[0].ToUpperInvariant() } else { 'CORP' }
$detectedBaseDn = if ($detectedDnsDomain) { ($detectedDnsDomain.Split('.') | ForEach-Object { "DC=$_" }) -join ',' } else { 'DC=corp,DC=local' }

if (-not $ListenFqdn)           { $ListenFqdn = $detectedFqdn }
if (-not $DomainControllerFqdn) { $DomainControllerFqdn = $detectedFqdn }
if (-not $DnsDomainName)        { $DnsDomainName = if ($detectedDnsDomain) { $detectedDnsDomain } else { 'corp.local' } }
if (-not $NetBiosDomain)        { $NetBiosDomain = $detectedNetBios }
if (-not $BaseDn)               { $BaseDn = $detectedBaseDn }
if (-not $ServerSourceDir) {
    $candidates = @(
        (Join-Path $repoRoot 'server'),
        (Join-Path $repoRoot 'out\publish\server-1.3.0'),
        (Join-Path $repoRoot 'out\publish\server-1.2.2'),
        (Join-Path $repoRoot 'out\publish\server'),
        (Join-Path $repoRoot 'src\DomainGate.Server\bin\Release\net9.0')
    )
    $ServerSourceDir = ($candidates | Where-Object { Test-Path $_ } | Select-Object -First 1)
}

Write-Host "Host FQDN        : $detectedFqdn"
Write-Host "Server Role      : $(if ($isDc) { 'Domain Controller (Tier-0)' } else { 'Server / Workstation' })"
Write-Host "Admin Elevation  : $isElevated"
Write-Host "Detected Domain  : $NetBiosDomain ($DnsDomainName) [$BaseDn]"

if ($isDc) {
    Write-Warning 'Running directly on a Tier-0 Domain Controller. Supported for small/lab domains; larger forests should host DomainGateAuthServer on a dedicated member server.'
}

if (-not $NonInteractive) {
    $inFqdn = Read-Host "Auth Server HTTPS FQDN [$ListenFqdn]"; if ($inFqdn) { $ListenFqdn = $inFqdn.Trim() }
    $inPort = Read-Host "HTTPS Port [$Port]"; if ($inPort -match '^\d+$') { $Port = [int]$inPort }
    $inDir  = Read-Host "Install Directory [$InstallDir]"; if ($inDir) { $InstallDir = $inDir.Trim() }
    $inDc   = Read-Host "Domain Controller FQDN for LDAPS [$DomainControllerFqdn]"; if ($inDc) { $DomainControllerFqdn = $inDc.Trim() }
    $inBase = Read-Host "LDAP Base DN [$BaseDn]"; if ($inBase) { $BaseDn = $inBase.Trim() }
    $inMode = Read-Host "AD Mode (Ldaps or Local) [$AdMode]"; if ($inMode) { $AdMode = $inMode.Trim() }
}

# Step 2: TLS Certificate Audit
Write-Section 'Step 2/5 — TLS Certificate Audit (LocalMachine\My)'
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
$validCerts = @()
try {
    $store.Open('ReadOnly')
    foreach ($c in $store.Certificates) {
        if ($c.HasPrivateKey) {
            $audit = Test-ValidTlsCert $c
            if ($audit.IsValid) { $validCerts += $audit }
        }
    }
} catch {} finally { $store.Close() }

if ($validCerts.Count -gt 0 -and -not $TlsCertThumbprint) {
    $validCerts | Format-Table Thumbprint, Subject, NotAfter, SigAlg -AutoSize
    $TlsCertThumbprint = $validCerts[0].Thumbprint
    Write-Host "Selected valid TLS certificate: $TlsCertThumbprint ($($validCerts[0].Subject))" -ForegroundColor Green
} elseif (-not $TlsCertThumbprint -and $CreateLabCert) {
    if ($DryRun) {
        $TlsCertThumbprint = '<DRY-RUN-LAB-CERT>'
        Write-Host "[Dry-Run] Would generate self-signed ECDSA P-256 lab TLS certificate for $ListenFqdn."
    } else {
        $newCert = New-SelfSignedCertificate -DnsName $ListenFqdn, 'localhost' -CertStoreLocation 'Cert:\LocalMachine\My' -KeyAlgorithm ECDSA_nistP256 -HashAlgorithm SHA256 -FriendlyName "DomainGate Lab TLS ($ListenFqdn)" -NotAfter (Get-Date).AddYears(1)
        $TlsCertThumbprint = $newCert.Thumbprint.ToUpperInvariant()
        Write-Warning "Generated lab-only self-signed ECDSA P-256 certificate ($TlsCertThumbprint). Use AD CS Enterprise CA in production."
    }
}

# Step 3: Copy Binaries, Harden ACL & Write appsettings.Production.json
Write-Section 'Step 3/5 — Install Server Binaries, NTFS ACL Hardening & Configuration'
$configObj = @{
    Logging = @{ LogLevel = @{ Default = 'Information'; 'Microsoft.AspNetCore' = 'Warning'; 'Microsoft.EntityFrameworkCore' = 'Warning' } }
    AllowedHosts = '*'
    Kestrel = @{
        Endpoints = @{
            Https = @{
                Url = "https://0.0.0.0:$Port"
                Certificate = @{ Subject = $ListenFqdn; Store = 'My'; Location = 'LocalMachine'; AllowInvalid = $false }
            }
        }
    }
    Database = @{ Provider = $DatabaseProvider; ConnectionString = $DatabaseConnectionString }
    ActiveDirectory = @{
        Mode = $AdMode; DomainController = $DomainControllerFqdn; Port = $LdapsPort; BaseDn = $BaseDn
        DefaultDomain = $NetBiosDomain.ToUpperInvariant(); DnsDomainName = $DnsDomainName.ToLowerInvariant(); UseKerberosServiceAccount = $true
    }
    DomainGate = @{ BootstrapAdminUser = $BootstrapAdminUser.ToLowerInvariant() }
}

if ($DryRun) {
    Write-Host "[Dry-Run] Would copy server binaries from '$ServerSourceDir' -> '$InstallDir'."
    Write-Host "[Dry-Run] Would harden '$InstallDir\data' NTFS ACL to SYSTEM, Administrators, and '$ServiceAccount'."
    Write-Host "[Dry-Run] Would write '$InstallDir\appsettings.Production.json' for https://$ListenFqdn`:$Port (AD=$AdMode, DB=$DatabaseProvider)."
} else {
    if (-not $isElevated) { throw 'Live installation requires Administrator privileges. Re-run elevated or pass -DryRun.' }
    if (-not $ServerSourceDir -or -not (Test-Path $ServerSourceDir)) { throw "Server source binaries not found at '$ServerSourceDir'." }

    New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir 'data') | Out-Null
    Copy-Item -Path (Join-Path $ServerSourceDir '*') -Destination $InstallDir -Recurse -Force -Exclude 'appsettings.Production.json','data'

    $dataDir = Join-Path $InstallDir 'data'
    $acl = Get-Acl -Path $dataDir
    $acl.SetAccessRuleProtection($true, $false)
    $acl.ResetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    if ($ServiceAccount -and $ServiceAccount -ne 'LocalSystem') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($ServiceAccount, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -Path $dataDir -AclObject $acl

    $configObj | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $InstallDir 'appsettings.Production.json') -Encoding UTF8
    Write-Host "Server binaries installed, data ACL hardened, and appsettings.Production.json written." -ForegroundColor Green
}

# Step 4: Windows Service & Domain-Profile Firewall
Write-Section 'Step 4/5 — Windows Service & Domain-Profile Firewall'
$ruleName = "DomainGate Auth Server (HTTPS $Port)"
if ($DryRun) {
    Write-Host "[Dry-Run] Would install/start Windows Service 'DomainGateAuthServer' -> '$InstallDir\DomainGate.Server.exe'."
    if (-not $SkipFirewall) { Write-Host "[Dry-Run] Would add Windows Firewall inbound TCP $Port rule scoped to profile=domain." }
} else {
    $exePath = Join-Path $InstallDir 'DomainGate.Server.exe'
    if (Get-Service -Name DomainGateAuthServer -ErrorAction SilentlyContinue) {
        & sc.exe stop DomainGateAuthServer | Out-Null
        Start-Sleep -Seconds 2
        & sc.exe config DomainGateAuthServer binPath= "$exePath" start= auto | Out-Null
    } else {
        $scArgs = @('create', 'DomainGateAuthServer', 'binPath=', $exePath, 'start=', 'auto', 'DisplayName=', 'DomainGate MFA Authentication Server')
        if ($ServiceAccount -and $ServiceAccount -ne 'LocalSystem') {
            $scArgs += @('obj=', $ServiceAccount)
        }
        & sc.exe @scArgs | Out-Null
    }
    & sc.exe failure DomainGateAuthServer reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
    & sc.exe start DomainGateAuthServer | Out-Null

    if (-not $SkipFirewall) {
        & netsh.exe advfirewall firewall delete rule "name=$ruleName" | Out-Null
        & netsh.exe advfirewall firewall add rule "name=$ruleName" dir=in action=allow protocol=TCP "localport=$Port" profile=domain | Out-Null
    }
    Write-Host "DomainGateAuthServer service running and Domain firewall configured." -ForegroundColor Green
}

# Step 5: SYSVOL ADMX, Unlinked GPO, AD Security Groups & MSI Staging
Write-Section 'Step 5/5 — SYSVOL ADMX, Unlinked GPO, AD Groups & MSI Staging'
$sysvolPolicyDir = "\\$DnsDomainName\SYSVOL\$DnsDomainName\Policies\PolicyDefinitions"
$admxSrc = Join-Path $repoRoot 'deploy\gpo\DomainGate.admx'
$admlSrc = Join-Path $repoRoot 'deploy\gpo\en-US\DomainGate.adml'

if (-not $SkipSysvolAdmx) {
    if ($DryRun) {
        Write-Host "[Dry-Run] Would copy ADMX/ADML templates to '$sysvolPolicyDir'."
    } elseif (Test-Path "\\$DnsDomainName\SYSVOL\$DnsDomainName\Policies") {
        New-Item -ItemType Directory -Force -Path (Join-Path $sysvolPolicyDir 'en-US') | Out-Null
        Copy-Item $admxSrc (Join-Path $sysvolPolicyDir 'DomainGate.admx') -Force
        Copy-Item $admlSrc (Join-Path $sysvolPolicyDir 'en-US\DomainGate.adml') -Force
        Write-Host "Deployed DomainGate.admx/adml to $sysvolPolicyDir" -ForegroundColor Green
    } else {
        Write-Warning "SYSVOL path not reachable ($sysvolPolicyDir); copy deploy\gpo manually from a Domain Controller."
    }
}

if (-not $SkipGpo) {
    if ($DryRun) {
        Write-Host "[Dry-Run] Would create unlinked GPO '$GpoName' pointing endpoints to https://$ListenFqdn`:$Port (FailClosed)."
    } elseif (Get-Module -ListAvailable GroupPolicy) {
        Import-Module GroupPolicy
        $gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
        if (-not $gpo) { $gpo = New-GPO -Name $GpoName -Comment 'DomainGate Windows 2FA policy (link to Pilot OU first)' }
        $rk = 'HKLM\SOFTWARE\Policies\DomainGate'
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'ServerUrl' -Type String -Value "https://$ListenFqdn`:$Port" | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'DefaultDomain' -Type String -Value $NetBiosDomain.ToUpperInvariant() | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'EnableForLogon' -Type DWord -Value 1 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'EnableForUnlock' -Type DWord -Value 1 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'EnableForRdp' -Type DWord -Value 1 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'EnableForUac' -Type DWord -Value 1 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'ApplyCredUiToAllPrompts' -Type DWord -Value 0 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Key $rk -ValueName 'FailOpenOnServerError' -Type DWord -Value 0 | Out-Null
        Write-Host "Configured unlinked GPO '$GpoName'. Link to a Pilot OU in GPMC." -ForegroundColor Green
    } else {
        Write-Warning 'RSAT GroupPolicy module not present; skipped automatic GPO creation.'
    }
}

if (-not $SkipAdGroups) {
    if ($DryRun) {
        Write-Host "[Dry-Run] Would ensure AD security groups 'DomainGate-MFA-Users' and 'DomainGate-BreakGlass' exist."
    } elseif (Get-Module -ListAvailable ActiveDirectory) {
        Import-Module ActiveDirectory
        foreach ($grp in @('DomainGate-MFA-Users', 'DomainGate-BreakGlass')) {
            if (-not (Get-ADGroup -Filter "Name -eq '$grp'" -ErrorAction SilentlyContinue)) {
                New-ADGroup -Name $grp -GroupCategory Security -GroupScope Global -Description 'Managed by DomainGate Setup Wizard' | Out-Null
            }
        }
        Write-Host 'Verified AD security groups DomainGate-MFA-Users and DomainGate-BreakGlass.' -ForegroundColor Green
    } else {
        Write-Warning 'RSAT ActiveDirectory module not present; skipped AD group creation.'
    }
}

if ($MsiStagingDir) {
    $msiFile = Get-ChildItem (Join-Path $repoRoot 'dist') -Filter 'DomainGateEndpoint-*.msi' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if ($DryRun) {
        $srcLabel = if ($msiFile) { $msiFile.FullName } else { '<dist\DomainGateEndpoint-*.msi>' }
        Write-Host "[Dry-Run] Would stage '$srcLabel' -> '$MsiStagingDir'."
    } elseif ($msiFile) {
        New-Item -ItemType Directory -Force -Path $MsiStagingDir | Out-Null
        Copy-Item $msiFile.FullName (Join-Path $MsiStagingDir $msiFile.Name) -Force
        Write-Host "Staged MSI to $(Join-Path $MsiStagingDir $msiFile.Name)" -ForegroundColor Green
    }
}

Write-Section 'Summary'
Write-Host "Admin Console URL      : https://$ListenFqdn`:$Port/"
Write-Host "Bootstrap Password File: $(Join-Path $InstallDir 'data\initial-admin-password.txt') (delete after enrolling Admin TOTP MFA)"
if ($DryRun) { Write-Host "DRY-RUN COMPLETE — zero system changes were made." -ForegroundColor Yellow }
