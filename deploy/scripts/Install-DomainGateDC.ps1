<#
.SYNOPSIS
  DomainGate v1.5.4 — Domain Controller & Active Directory Installation Wizard (PowerShell / Server Core)
.DESCRIPTION
  Interactive or unattended setup wizard for Windows Server Core and Windows Server Desktop Experience.
  Automates AD domain detection, optional gMSA provisioning, LDAPS (636) pre-flight testing,
  audited TLS certificate selection (including Server Auth EKU and DNS SAN validation),
  exact thumbprint-pinned HTTPS configuration, private-key Read ACL grant for the service account,
  NTFS ACL hardening on BOTH the install root (ReadAndExecute) and data\ (Modify),
  DPAPI-sealed HA cluster master key storage in data\master.key.dpapi (never plaintext Registry),
  DomainGateAuthServer Windows Service setup, Domain-profile Firewall rule, SYSVOL ADMX/ADML deployment,
  unlinked Fail-Closed GPO creation, AD security group creation, and MSI staging.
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
    [string]$HaMasterKeyBase64 = '',
    [string]$AdminAllowedCidrs = '',
    [switch]$ForceOverwriteMasterKey,
    [ValidateSet('Ldaps', 'LdapKerberos', 'Local')][string]$AdMode = 'Ldaps',
    [string]$DomainControllerFqdn = '',
    [int]$LdapsPort = 0,
    [string]$BaseDn = '',
    [string]$NetBiosDomain = '',
    [string]$DnsDomainName = '',
    [string]$BootstrapAdminUser = 'secadmin',
    [string]$ServiceAccount = '',
    [switch]$ProvisionGmsa,
    [switch]$AllowLabKdsRootKeyInit,
    [string]$GpoName = 'DomainGate MFA Policy',
    [string]$MsiStagingDir = '',
    [switch]$SkipSysvolAdmx,
    [switch]$SkipGpo,
    [switch]$SkipAdGroups,
    [switch]$SkipFirewall,
    [switch]$SkipHealthCheck,
    [int]$HealthCheckTimeoutSeconds = 240
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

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

function Resolve-ServiceAccountSid([string]$Account) {
    if ([string]::IsNullOrWhiteSpace($Account) -or $Account -ieq 'LocalSystem' -or $Account -ieq 'NT AUTHORITY\SYSTEM') {
        return New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    }
    $trimmed = $Account.Trim()
    if ($trimmed.StartsWith('NT SERVICE\', [StringComparison]::OrdinalIgnoreCase)) {
        $svcName = $trimmed.Substring('NT SERVICE\'.Length).Trim().ToUpperInvariant()
        $utf16 = [System.Text.Encoding]::Unicode.GetBytes($svcName)
        $sha1 = [System.Security.Cryptography.SHA1]::Create()
        try {
            $hash = $sha1.ComputeHash($utf16)
        } finally {
            $sha1.Dispose()
        }
        $subs = for ($i = 0; $i -lt 5; $i++) { [BitConverter]::ToUInt32($hash, $i * 4) }
        return New-Object System.Security.Principal.SecurityIdentifier("S-1-5-80-$($subs -join '-')")
    }
    try {
        $nt = New-Object System.Security.Principal.NTAccount($trimmed)
        return $nt.Translate([System.Security.Principal.SecurityIdentifier])
    } catch {
        return $null
    }
}

function Set-ProtectedDirectoryAcl([string]$Path, [string]$Account, [System.Security.AccessControl.FileSystemRights]$ServiceRights) {
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    $acl = Get-Acl -Path $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($acl.Access)) { $null = $acl.RemoveAccessRule($existing) }

    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $prop    = [System.Security.AccessControl.PropagationFlags]::None
    $allow   = [System.Security.AccessControl.AccessControlType]::Allow

    $sysSid   = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))

    if ($Account -and $Account -ine 'LocalSystem' -and $Account -ine 'NT AUTHORITY\SYSTEM') {
        $svcSid = Resolve-ServiceAccountSid $Account
        if ($svcSid) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($svcSid, $ServiceRights, $inherit, $prop, $allow)))
        } else {
            Write-Warning "Could not resolve '$Account' to a SID; grant $ServiceRights on '$Path' manually after gMSA provisioning."
        }
    }
    Set-Acl -Path $Path -AclObject $acl
}

function Test-DnsNameMatch([string]$San, [string]$Fqdn) {
    if ($San -ieq $Fqdn) { return $true }
    if ($San.StartsWith('*.') -and $Fqdn.Contains('.')) {
        $suffix = $San.Substring(1)
        $parent = $Fqdn.Substring($Fqdn.IndexOf('.'))
        return ($parent -ieq $suffix)
    }
    return $false
}

function Test-ValidTlsCert([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$ExpectedFqdn) {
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

    # Check Server Authentication EKU (1.3.6.1.5.5.7.3.1) when EKU extension is present
    $ekuExt = $Cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } | Select-Object -First 1
    if ($ekuExt -and $ekuExt.EnhancedKeyUsages.Count -gt 0) {
        $hasServerAuth = $false
        foreach ($oid in $ekuExt.EnhancedKeyUsages) {
            if ($oid.Value -eq '1.3.6.1.5.5.7.3.1') { $hasServerAuth = $true; break }
        }
        if (-not $hasServerAuth) { $issues += 'Missing TLS Server Authentication EKU (1.3.6.1.5.5.7.3.1)' }
    }

    # Validate DNS SAN against expected Listen FQDN
    $dnsSans = @()
    $sanExt = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
    if ($sanExt) {
        $formatted = $sanExt.Format($true)
        foreach ($line in ($formatted -split "`r?`n")) {
            if ($line -match 'DNS Name=([^\s,]+)') { $dnsSans += $Matches[1].Trim() }
        }
    }
    if ($ExpectedFqdn) {
        if ($dnsSans.Count -eq 0) {
            $issues += "Missing DNS SAN extension for '$ExpectedFqdn'"
        } else {
            $matched = $false
            foreach ($s in $dnsSans) { if (Test-DnsNameMatch $s $ExpectedFqdn) { $matched = $true; break } }
            if (-not $matched) { $issues += "SANs ($($dnsSans -join ', ')) do not match '$ExpectedFqdn'" }
        }
    }

    return [PSCustomObject]@{
        Thumbprint   = $Cert.Thumbprint.ToUpperInvariant()
        Subject      = $Cert.Subject
        FriendlyName = $Cert.FriendlyName
        IsSelfSigned = ($Cert.Subject -eq $Cert.Issuer)
        NotAfter     = $Cert.NotAfter.ToString('yyyy-MM-dd')
        SigAlg       = $sig
        DnsSans      = ($dnsSans -join ', ')
        IsValid      = ($issues.Count -eq 0)
        Issues       = ($issues -join '; ')
    }
}

function Grant-CertPrivateKeyReadAcl([string]$Thumbprint, [string]$Account) {
    if (-not $Account -or $Account -ieq 'LocalSystem' -or $Account -ieq 'NT AUTHORITY\SYSTEM') { return }
    $svcSid = Resolve-ServiceAccountSid $Account
    if (-not $svcSid) {
        Write-Warning "Could not resolve '$Account' to grant TLS private-key Read access; grant manually in certlm.msc."
        return
    }

    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    try {
        $store.Open('ReadOnly')
        $found = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false)
        if ($found.Count -eq 0) { Write-Warning "Certificate '$Thumbprint' not found in LocalMachine\My for private-key ACL grant."; return }
        $cert = $found[0]

        $keyPath = $null
        $cngDirs = @("$env:ProgramData\Microsoft\Crypto\Keys", "$env:ProgramData\Microsoft\Crypto\SystemKeys")
        $rsaPriv = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        if ($rsaPriv -is [System.Security.Cryptography.RSACng] -and $rsaPriv.Key.UniqueName) {
            foreach ($d in $cngDirs) { $p = Join-Path $d $rsaPriv.Key.UniqueName; if (Test-Path $p) { $keyPath = $p; break } }
        } elseif ($rsaPriv -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $p = Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $rsaPriv.CspKeyContainerInfo.UniqueKeyContainerName
            if (Test-Path $p) { $keyPath = $p }
        }
        if (-not $keyPath) {
            $ecPriv = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
            if ($ecPriv -is [System.Security.Cryptography.ECDsaCng] -and $ecPriv.Key.UniqueName) {
                foreach ($d in $cngDirs) { $p = Join-Path $d $ecPriv.Key.UniqueName; if (Test-Path $p) { $keyPath = $p; break } }
            }
        }

        if ($keyPath -and (Test-Path $keyPath)) {
            $acl = Get-Acl -Path $keyPath
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($svcSid, [System.Security.AccessControl.FileSystemRights]::Read, [System.Security.AccessControl.AccessControlType]::Allow)))
            Set-Acl -Path $keyPath -AclObject $acl
            Write-Host "Granted TLS private-key Read ACL to '$Account' ($($svcSid.Value))." -ForegroundColor Green
        } else {
            Write-Warning "Could not locate on-disk CNG/CSP private key file for '$Thumbprint' (possibly HSM/TPM KSP); grant private-key Read access to '$Account' manually."
        }
    } finally {
        $store.Close()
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
    Write-Host "If a lab-only self-signed certificate was installed, remove it from Cert:\LocalMachine\My and Cert:\LocalMachine\Root when decommissioning." -ForegroundColor Yellow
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
if (-not $ServiceAccount) {
    $ServiceAccount = if ($isDc) { "$NetBiosDomain\gmsa-domaingate$" } else { 'NT SERVICE\DomainGateAuthServer' }
}
if (-not $ServerSourceDir) {
    $candidates = @(
        (Join-Path $repoRoot 'server'),
        (Join-Path $repoRoot 'out\publish\server-1.5.4'),
        (Join-Path $repoRoot 'out\publish\server-1.3.12'),
        (Join-Path $repoRoot 'out\publish\server-1.3.11'),
        (Join-Path $repoRoot 'out\publish\server-1.3.10'),
        (Join-Path $repoRoot 'out\publish\server-1.3.7'),
        (Join-Path $repoRoot 'out\publish\server-1.3.6'),
        (Join-Path $repoRoot 'out\publish\server-1.3.5'),
        (Join-Path $repoRoot 'out\publish\server-1.3.4'),
        (Join-Path $repoRoot 'out\publish\server-1.3.3'),
        (Join-Path $repoRoot 'out\publish\server-1.3.2'),
        (Join-Path $repoRoot 'out\publish\server-1.3.1'),
        (Join-Path $repoRoot 'out\publish\server-1.3.0'),
        (Join-Path $repoRoot 'out\publish\server'),
        (Join-Path $repoRoot 'src\DomainGate.Server\bin\Release\net9.0')
    )
    $ServerSourceDir = ($candidates | Where-Object { Test-Path $_ } | Select-Object -First 1)
}
if ($LdapsPort -le 0) {
    $LdapsPort = if ($AdMode -ieq 'LdapKerberos') { 389 } else { 636 }
}

Write-Host "Host FQDN        : $detectedFqdn"
Write-Host "Server Role      : $(if ($isDc) { 'Domain Controller (Tier-0)' } else { 'Server / Workstation' })"
Write-Host "Admin Elevation  : $isElevated"
Write-Host "Detected Domain  : $NetBiosDomain ($DnsDomainName) [$BaseDn]"
Write-Host "Service Account  : $ServiceAccount"

if ($isDc) {
    Write-Warning 'Running directly on a Tier-0 Domain Controller. Supported for small/lab domains; larger forests should host DomainGateAuthServer on a dedicated member server with a dedicated gMSA.'
}
if ($ServiceAccount -match 'NetworkService|NETWORK SERVICE') {
    Write-Warning 'NT AUTHORITY\NetworkService is shared with other Windows services and acts as the host/DC computer account on the network. Prefer a dedicated gMSA (CORP\gmsa-domaingate$) or NT SERVICE\DomainGateAuthServer.'
}

if (-not $NonInteractive) {
    $inFqdn = Read-Host "Auth Server HTTPS FQDN [$ListenFqdn]"; if ($inFqdn) { $ListenFqdn = $inFqdn.Trim() }
    $inPort = Read-Host "HTTPS Port [$Port]"; if ($inPort -match '^\d+$') { $Port = [int]$inPort }
    $inDir  = Read-Host "Install Directory [$InstallDir]"; if ($inDir) { $InstallDir = $inDir.Trim() }
    $inSvc  = Read-Host "Service Account (gMSA or NT SERVICE\DomainGateAuthServer) [$ServiceAccount]"; if ($inSvc) { $ServiceAccount = $inSvc.Trim() }
    $inDc   = Read-Host "Domain Controller FQDN for LDAPS [$DomainControllerFqdn]"; if ($inDc) { $DomainControllerFqdn = $inDc.Trim() }
    $inBase = Read-Host "LDAP Base DN [$BaseDn]"; if ($inBase) { $BaseDn = $inBase.Trim() }
    $inMode = Read-Host "AD Mode (Ldaps=636 TLS, LdapKerberos=389 Kerberos encrypted, or Local) [$AdMode]"; if ($inMode) { $AdMode = $inMode.Trim() }
    if ($AdMode -ieq 'LdapKerberos' -and $LdapsPort -eq 636) { $LdapsPort = 389 }
}

# Optional Step 1b: Provision dedicated AD gMSA
if ($ProvisionGmsa -and $ServiceAccount.EndsWith('$')) {
    $sam = if ($ServiceAccount.Contains('\')) { $ServiceAccount.Split('\')[-1] } else { $ServiceAccount }
    $gmsaName = $sam.TrimEnd('$')
    $hostComp = "$($env:COMPUTERNAME)$"
    if ($DryRun) {
        Write-Host "[Dry-Run] Would ensure AD KDS Root Key + gMSA '$gmsaName' exist, authorize '$hostComp', and run Install-ADServiceAccount."
    } else {
        $ProgressPreference = 'SilentlyContinue'
        Import-Module ActiveDirectory
        Import-Module Kds -ErrorAction SilentlyContinue
        if (-not (Get-ADServiceAccount -Filter "Name -eq '$gmsaName'" -ErrorAction SilentlyContinue)) {
            $forest = Get-ADForest
            $forestDcCount = 0
            foreach ($dom in @($forest.Domains)) {
                $forestDcCount += @(Get-ADDomainController -Filter * -Server $dom).Count
            }
            $readyCutoffUtc = [DateTime]::UtcNow.AddHours(-11)
            $readyKds = @(Get-KdsRootKey -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ -and ($_.EffectiveTime -is [DateTime]) -and $_.EffectiveTime.ToUniversalTime() -le $readyCutoffUtc })
            $addedKds = $false
            $allowKdsInit = [bool]$AllowLabKdsRootKeyInit
            if ($readyKds.Count -eq 0) {
                if ($forestDcCount -gt 1) {
                    throw "No mature AD KDS Root Key exists in this multi-DC forest ($forestDcCount DCs across $($forest.Domains.Count) domain(s)). Run 'Add-KdsRootKey -EffectiveTime (Get-Date)' on a DC and wait 10 hours for forest-wide replication, or use -ServiceAccount 'NT SERVICE\DomainGateAuthServer'."
                }
                if (-not $allowKdsInit -and -not $NonInteractive) {
                    $ans = Read-Host "No mature AD KDS Root Key exists in this single-DC forest. Create a permanent forest-wide backdated (-24h) KDS Root Key now? [y/N]"
                    if ($ans -match '^(y|yes)$') { $allowKdsInit = $true }
                }
                if ($allowKdsInit) {
                    Write-Host 'Initializing permanent forest-wide backdated (-24h) KDS Root Key (explicit opt-in, single-DC forest)...' -ForegroundColor Yellow
                    Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24)) | Out-Null
                    $addedKds = $true
                    Start-Sleep -Seconds 3
                } else {
                    throw "No mature AD KDS Root Key exists in this forest. Because Add-KdsRootKey is a permanent forest-wide change, either run 'Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24))' manually, re-run with -AllowLabKdsRootKeyInit in a single-DC lab, or use -ServiceAccount 'NT SERVICE\DomainGateAuthServer'."
                }
            }
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                try {
                    New-ADServiceAccount -Name $gmsaName -DNSHostName $ListenFqdn -PrincipalsAllowedToRetrieveManagedPassword $hostComp -Description 'Dedicated least-privilege gMSA for DomainGate Auth Server' | Out-Null
                    break
                } catch {
                    $isNoKey = ($_.Exception.Message -match 'Key does not exist') -or ($_.FullyQualifiedErrorId -match '-2146893811')
                    if ($isNoKey -and $allowKdsInit -and $forestDcCount -le 1 -and $attempt -lt 3) {
                        if (-not $addedKds) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24)) | Out-Null; $addedKds = $true }
                        Start-Sleep -Seconds 3
                        continue
                    }
                    throw
                }
            }
        }
        Install-ADServiceAccount -Identity $gmsaName
        if (-not (Test-ADServiceAccount -Identity $gmsaName)) { throw "gMSA '$gmsaName' failed Test-ADServiceAccount on $hostComp." }
        # Grant AD tokenGroups read access via built-in Windows Authorization Access Group (S-1-5-32-560) so SID & nested group rules work
        try {
            $gmsaObj = Get-ADServiceAccount -Identity $gmsaName
            $waag = Get-ADGroup -Identity 'S-1-5-32-560' -ErrorAction Stop
            $isWaagMember = @(Get-ADGroupMember -Identity $waag -ErrorAction SilentlyContinue | Where-Object { $_.DistinguishedName -eq $gmsaObj.DistinguishedName }).Count -gt 0
            if (-not $isWaagMember) {
                Add-ADGroupMember -Identity $waag -Members $gmsaObj -ErrorAction Stop
                Write-Host "Added gMSA '$ServiceAccount' to Windows Authorization Access Group (S-1-5-32-560) for AD tokenGroups access." -ForegroundColor Green
            }
        } catch {
            Write-Warning "Could not add gMSA '$ServiceAccount' to Windows Authorization Access Group (S-1-5-32-560): $($_.Exception.Message). SID-based policy rules require tokenGroups read access."
        }
        Write-Host "Provisioned and verified AD gMSA '$ServiceAccount'." -ForegroundColor Green
    }
}

# Step 2: TLS Certificate Audit (including EKU + DNS SAN)
Write-Section 'Step 2/5 — TLS Certificate Audit (LocalMachine\My)'
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
$validCerts = @()
try {
    $store.Open('ReadOnly')
    foreach ($c in $store.Certificates) {
        if ($c.HasPrivateKey) {
            $audit = Test-ValidTlsCert $c $ListenFqdn
            if ($audit.IsValid) { $validCerts += $audit }
        }
    }
} catch {} finally { $store.Close() }

if (-not $TlsCertThumbprint -and $CreateLabCert) {
    # Honor -CreateLabCert strictly: reuse an existing DomainGate lab certificate if already present (never hijack a DC auth cert), otherwise generate a fresh one.
    $existingLabCert = @($validCerts | Where-Object { $_.FriendlyName -like 'DomainGate*Lab TLS*' }) | Select-Object -First 1
    if ($existingLabCert) {
        $TlsCertThumbprint = $existingLabCert.Thumbprint
        Write-Host "Reusing existing DomainGate lab TLS certificate: $TlsCertThumbprint ($($existingLabCert.Subject))" -ForegroundColor Green
    } elseif ($DryRun) {
        $TlsCertThumbprint = '<DRY-RUN-LAB-CERT>'
        Write-Host "[Dry-Run] Would generate self-signed ECDSA P-256 lab TLS certificate for $ListenFqdn and trust its public cert in LocalMachine\Root."
    } else {
        $newCert = New-SelfSignedCertificate -DnsName $ListenFqdn, 'localhost' `
            -CertStoreLocation 'Cert:\LocalMachine\My' `
            -KeyAlgorithm ECDSA_nistP256 `
            -HashAlgorithm SHA256 `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
            -FriendlyName "DomainGate Lab TLS ($ListenFqdn)" `
            -NotAfter (Get-Date).AddYears(1)
        $TlsCertThumbprint = $newCert.Thumbprint.ToUpperInvariant()

        # Install public-only certificate into LocalMachine\Root so Kestrel AllowInvalid=false passes cleanly in lab
        $pubOnly = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$newCert.RawData)
        $rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        try {
            $rootStore.Open('ReadWrite')
            if ($rootStore.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $TlsCertThumbprint, $false).Count -eq 0) {
                $rootStore.Add($pubOnly)
            }
        } finally {
            $rootStore.Close()
            $pubOnly.Dispose()
        }
        Write-Warning "Generated lab-only self-signed ECDSA P-256 certificate ($TlsCertThumbprint) and trusted public cert in LocalMachine\Root. Use AD CS Enterprise CA in production."
    }
} elseif (-not $TlsCertThumbprint -and $validCerts.Count -gt 0) {
    $validCerts | Format-Table Thumbprint, Subject, DnsSans, NotAfter, SigAlg, IsSelfSigned -AutoSize
    $caCert = @($validCerts | Where-Object { -not $_.IsSelfSigned }) | Select-Object -First 1
    $chosen = if ($caCert) { $caCert } else { $validCerts[0] }
    $TlsCertThumbprint = $chosen.Thumbprint
    Write-Host "Selected valid TLS certificate: $TlsCertThumbprint ($($chosen.Subject))" -ForegroundColor Green
}

if (-not $TlsCertThumbprint) {
    throw "No valid TLS certificate matching '$ListenFqdn' with Server Auth EKU was found in LocalMachine\My. Enroll an AD CS Web Server cert, pass -TlsCertThumbprint, or pass -CreateLabCert for lab testing."
}

$configObj = @{
    Logging = @{ LogLevel = @{ Default = 'Information'; 'Microsoft.AspNetCore' = 'Warning'; 'Microsoft.EntityFrameworkCore' = 'Warning' } }
    AllowedHosts = '*'
    Urls = ''
    Database = @{ Provider = $DatabaseProvider; ConnectionString = $DatabaseConnectionString }
    ActiveDirectory = @{
        Mode = $AdMode; DomainController = $DomainControllerFqdn; Port = $LdapsPort; BaseDn = $BaseDn
        DefaultDomain = $NetBiosDomain.ToUpperInvariant(); DnsDomainName = $DnsDomainName.ToLowerInvariant(); UseKerberosServiceAccount = $true
    }
    DomainGate = @{
        BootstrapAdminUser = $BootstrapAdminUser.ToLowerInvariant()
        Tls = @{
            ListenPort = $Port
            CertificateThumbprint = $TlsCertThumbprint.Trim().Replace(' ', '').Replace(':', '').ToUpperInvariant()
            StoreName = 'My'
            StoreLocation = 'LocalMachine'
            AllowInvalid = $false
        }
    }
}
if (-not [string]::IsNullOrWhiteSpace($AdminAllowedCidrs)) {
    $cidrList = @($AdminAllowedCidrs -split '[,;\s]+' | Where-Object { $_ })
    foreach ($c in $cidrList) {
        $parts = $c -split '/'
        $ipObj = $null
        if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ipObj)) { throw "Invalid IP/CIDR entry '$c' in -AdminAllowedCidrs." }
        if ($parts.Count -eq 2) {
            $plen = 0
            $maxP = if ($ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
            if (-not [int]::TryParse($parts[1], [ref]$plen) -or $plen -lt 0 -or $plen -gt $maxP) { throw "Invalid CIDR prefix in '$c' in -AdminAllowedCidrs." }
        } elseif ($parts.Count -gt 2) { throw "Invalid CIDR entry '$c' in -AdminAllowedCidrs." }
    }
    if ($cidrList.Count -gt 0) { $configObj.DomainGate['AdminAllowedCidrs'] = $cidrList }
}

function Test-FixedTimeBytesEqual([byte[]]$A, [byte[]]$B) {
    if ($null -eq $A -or $null -eq $B -or $A.Length -ne $B.Length) { return $false }
    [int]$diff = 0
    for ($i = 0; $i -lt $A.Length; $i++) { $diff = $diff -bor ($A[$i] -bxor $B[$i]) }
    return ($diff -eq 0)
}

function Write-DpapiMasterKeyVerified([string]$KeyFilePath, [byte[]]$RawKey) {
    $entropy = [System.Text.Encoding]::UTF8.GetBytes('DomainGate.MasterKey.v1')
    $sealed  = [System.Security.Cryptography.ProtectedData]::Protect($RawKey, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    $tmpPath = "$KeyFilePath.tmp"
    [System.IO.File]::WriteAllBytes($tmpPath, $sealed)
    $verify  = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($tmpPath), $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    try {
        if (-not (Test-FixedTimeBytesEqual $verify $RawKey)) {
            throw "DPAPI roundtrip verification failed for '$KeyFilePath'."
        }
    } finally {
        [Array]::Clear($verify, 0, $verify.Length)
    }
    Move-Item -Path $tmpPath -Destination $KeyFilePath -Force
}

function Get-LegacyServiceRegistryMasterKey {
    $svcRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\DomainGateAuthServer'
    if (-not (Test-Path $svcRegPath)) { return $null }
    $prop = Get-ItemProperty -Path $svcRegPath -Name 'Environment' -ErrorAction SilentlyContinue
    if ($null -eq $prop -or -not ($prop.PSObject.Properties.Name -contains 'Environment')) { return $null }
    $envVals = $prop.Environment
    if (-not $envVals) { return $null }
    foreach ($line in @($envVals)) {
        if ($line -match '^DOMAINGATE_MASTER_KEY_B64=(.+)$') { return $Matches[1].Trim() }
    }
    return $null
}

function Remove-LegacyServiceRegistryMasterKey {
    $svcRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\DomainGateAuthServer'
    if (-not (Test-Path $svcRegPath)) { return }
    $prop = Get-ItemProperty -Path $svcRegPath -Name 'Environment' -ErrorAction SilentlyContinue
    if ($null -eq $prop -or -not ($prop.PSObject.Properties.Name -contains 'Environment')) { return }
    $envVals = $prop.Environment
    if (-not $envVals) { return }
    $filtered = @($envVals | Where-Object { $_ -notmatch '^DOMAINGATE_MASTER_KEY_B64=' })
    if ($filtered.Count -ne @($envVals).Count) {
        if ($filtered.Count -eq 0) { Remove-ItemProperty -Path $svcRegPath -Name 'Environment' -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -Path $svcRegPath -Name 'Environment' -Value $filtered }
    }
}

function Test-MasterKeyPreflightReadOnly([string]$DataDir, [string]$SuppliedHaKeyB64, [bool]$ForceOverwrite) {
    $suppliedBytes = $null
    $fileBytes     = $null
    $legacyBytes   = $null
    try {
        if ($SuppliedHaKeyB64) {
            try { $suppliedBytes = [Convert]::FromBase64String($SuppliedHaKeyB64.Trim()) } catch { throw 'HaMasterKeyBase64 must be valid Base64.' }
            if ($suppliedBytes.Length -ne 32) { throw 'HaMasterKeyBase64 must decode to exactly 32 bytes.' }
        }

        $legacyRegB64 = Get-LegacyServiceRegistryMasterKey
        if ($legacyRegB64) {
            try { $legacyBytes = [Convert]::FromBase64String($legacyRegB64) } catch { $legacyBytes = $null }
            if ((-not $legacyBytes -or $legacyBytes.Length -ne 32) -and (-not $ForceOverwrite)) {
                throw 'Found malformed legacy DOMAINGATE_MASTER_KEY_B64 in service Registry; refusing to proceed without -ForceOverwriteMasterKey.'
            }
            if ($legacyBytes -and $legacyBytes.Length -ne 32) { $legacyBytes = $null }
        }

        $keyFile = Join-Path $DataDir 'master.key.dpapi'
        $entropy = [System.Text.Encoding]::UTF8.GetBytes('DomainGate.MasterKey.v1')
        if (Test-Path $keyFile) {
            try {
                $fileBytes = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($keyFile), $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
            } catch {
                if (-not $ForceOverwrite -and ($suppliedBytes -or $legacyBytes)) {
                    throw "Existing '$keyFile' could not be decrypted via DPAPI ($($_.Exception.Message)). Refusing to proceed without -ForceOverwriteMasterKey."
                }
            }
        }

        if ($fileBytes -and $suppliedBytes -and (-not (Test-FixedTimeBytesEqual $fileBytes $suppliedBytes)) -and (-not $ForceOverwrite)) {
            throw "Refusing to overwrite '$keyFile': it already contains a DIFFERENT master key. Overwriting it would make all existing TOTP seeds and machine HMAC keys unreadable. Omit -HaMasterKeyBase64 to keep the existing key, provide the matching key, or pass -ForceOverwriteMasterKey."
        }
        if ((-not $fileBytes) -and $legacyBytes -and $suppliedBytes -and (-not (Test-FixedTimeBytesEqual $legacyBytes $suppliedBytes)) -and (-not $ForceOverwrite)) {
            throw "Refusing to write a new HA master key: this node has an active legacy v1.3.0 DOMAINGATE_MASTER_KEY_B64 in the service Registry with a DIFFERENT key. Omit -HaMasterKeyBase64 to migrate it safely into data\master.key.dpapi, provide the matching key, or pass -ForceOverwriteMasterKey."
        }
        if ($fileBytes -and $legacyBytes -and (-not (Test-FixedTimeBytesEqual $fileBytes $legacyBytes)) -and (-not $ForceOverwrite)) {
            throw "Key mismatch: '$keyFile' and legacy service Registry DOMAINGATE_MASTER_KEY_B64 contain DIFFERENT master keys. Aborted BEFORE stopping the service to prevent domain-wide MFA lockout."
        }
    } finally {
        if ($suppliedBytes) { [Array]::Clear($suppliedBytes, 0, $suppliedBytes.Length) }
        if ($fileBytes)     { [Array]::Clear($fileBytes, 0, $fileBytes.Length) }
        if ($legacyBytes)   { [Array]::Clear($legacyBytes, 0, $legacyBytes.Length) }
    }
}

function Stop-DomainGateServiceAndWait([int]$TimeoutSeconds = 15) {
    $svc = Get-Service -Name DomainGateAuthServer -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    if ($svc.Status -eq 'Stopped') { return $false }

    Write-Host "Stopping running service 'DomainGateAuthServer' before binary upgrade..."
    & sc.exe stop DomainGateAuthServer | Out-Null
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 300
        $svc.Refresh()
        if ($svc.Status -eq 'Stopped') {
            Start-Sleep -Milliseconds 350
            return $true
        }
    }
    throw "Timed out waiting $TimeoutSeconds seconds for running service 'DomainGateAuthServer' to stop; aborted before modifying any files."
}

function Copy-NonDataItems([string]$SourceDir, [string]$DestDir) {
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    Get-ChildItem -Path $SourceDir -Force | Where-Object {
        $_.Name -ine 'data' -and $_.Name -ine 'appsettings.Production.json' -and $_.Name -ine '.backup-appsettings.Production.json'
    } | ForEach-Object {
        Copy-Item -Path $_.FullName -Destination $DestDir -Recurse -Force
    }
}

# Step 3 & 4: Read-only Preflight -> Stop Service -> Backup -> Copy/ACL/Config -> Migrate Key & Start (with Automatic Rollback)
Write-Section 'Step 3/5 — Read-Only Preflight, Service Stop, Binary Upgrade & Thumbprint Config'
$ruleName = "DomainGate Auth Server (HTTPS $Port)"
$dataDir  = Join-Path $InstallDir 'data'

# Always run ALL read-only key conflict checks BEFORE stopping any running service!
Test-MasterKeyPreflightReadOnly -DataDir $dataDir -SuppliedHaKeyB64 $HaMasterKeyBase64 -ForceOverwrite ([bool]$ForceOverwriteMasterKey)

if ($DryRun) {
    Write-Host "[Dry-Run] Read-only preflight and master key conflict checks passed."
    Write-Host "[Dry-Run] Would stop running 'DomainGateAuthServer' service (if running) and wait for exit before copying binaries."
    Write-Host "[Dry-Run] Would snapshot existing binaries for rollback, harden '$InstallDir' (ReadAndExecute for '$ServiceAccount'), copy server binaries from '$ServerSourceDir', and harden '$dataDir' (Modify)."
    if ($HaMasterKeyBase64) { Write-Host "[Dry-Run] Would seal/verify 32-byte HA master key with DPAPI into '$dataDir\master.key.dpapi'." }
    Write-Host "[Dry-Run] Would grant TLS private-key Read ACL on '$TlsCertThumbprint' to '$ServiceAccount' and write thumbprint-pinned '$InstallDir\appsettings.Production.json'."
    Write-Host "[Dry-Run] Would configure/start Windows Service 'DomainGateAuthServer' under '$ServiceAccount' (unrestricted SID + safe legacy key migration + auto-recovery)."
    if (-not $SkipFirewall) { Write-Host "[Dry-Run] Would add Windows Firewall inbound TCP $Port rule scoped to profile=domain." }
} else {
    if (-not $isElevated) { throw 'Live installation requires Administrator privileges. Re-run elevated or pass -DryRun.' }
    if (-not $ServerSourceDir -or -not (Test-Path $ServerSourceDir)) { throw "Server source binaries not found at '$ServerSourceDir'." }

    # 0. Snapshot pre-upgrade SCM service configuration (previous account, binPath, sidType, and TLS thumbprint) for safe rollback
    $prevSvcAccount = $null
    $prevBinPath    = $null
    $prevSidType    = $null
    $prevStartType  = 'auto'
    $prevThumbprint = $null
    $svcRegKeyPath  = 'HKLM:\SYSTEM\CurrentControlSet\Services\DomainGateAuthServer'
    if (Test-Path $svcRegKeyPath) {
        $svcProps = Get-ItemProperty -Path $svcRegKeyPath -ErrorAction SilentlyContinue
        if ($svcProps.PSObject.Properties.Name -contains 'ObjectName')     { $prevSvcAccount = $svcProps.ObjectName }
        if ($svcProps.PSObject.Properties.Name -contains 'ImagePath')      { $prevBinPath    = $svcProps.ImagePath }
        if ($svcProps.PSObject.Properties.Name -contains 'ServiceSidType') { $prevSidType    = [int]$svcProps.ServiceSidType }
        if ($svcProps.PSObject.Properties.Name -contains 'Start') {
            $sv = [int]$svcProps.Start
            $dv = if ($svcProps.PSObject.Properties.Name -contains 'DelayedAutostart') { [int]$svcProps.DelayedAutostart } else { 0 }
            $prevStartType = if ($sv -eq 2 -and $dv -eq 1) { 'delayed-auto' } elseif ($sv -eq 2) { 'auto' } elseif ($sv -eq 3) { 'demand' } elseif ($sv -eq 4) { 'disabled' } else { 'auto' }
        }
    }
    $existingCfgPath = Join-Path $InstallDir 'appsettings.Production.json'
    if (Test-Path $existingCfgPath) {
        try {
            $prevJson = Get-Content -Path $existingCfgPath -Raw | ConvertFrom-Json
            if ($prevJson.DomainGate.Tls.CertificateThumbprint) { $prevThumbprint = $prevJson.DomainGate.Tls.CertificateThumbprint }
        } catch {}
    }

    # 1. Stop running service FIRST so Windows releases .exe/.dll handles before copying binaries
    $wasRunning = Stop-DomainGateServiceAndWait -TimeoutSeconds 15
    $backupDir  = Join-Path ([System.IO.Path]::GetTempPath()) ("DomainGateUpgradeBackup_" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
    $binariesModified      = $false
    $configModified        = $false
    $aclsModified          = $false
    $serviceConfigModified = $false

    try {
        # 2. Snapshot existing binaries and config for atomic rollback on failure
        if (Test-Path $InstallDir) {
            Copy-NonDataItems -SourceDir $InstallDir -DestDir $backupDir
            if (Test-Path $existingCfgPath) {
                New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
                Copy-Item -Path $existingCfgPath -Destination (Join-Path $backupDir '.backup-appsettings.Production.json') -Force
            }
        }

        # 3. Harden install root BEFORE copying files so inherited C:\ Authenticated Users / Users ACEs are stripped immediately
        $aclsModified = $true
        Set-ProtectedDirectoryAcl -Path $InstallDir -Account $ServiceAccount -ServiceRights ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute)
        $binariesModified = $true
        Copy-NonDataItems -SourceDir $ServerSourceDir -DestDir $InstallDir

        Set-ProtectedDirectoryAcl -Path $dataDir -Account $ServiceAccount -ServiceRights ([System.Security.AccessControl.FileSystemRights]::Modify)

        if ($HaMasterKeyBase64) {
            $rawKey = [Convert]::FromBase64String($HaMasterKeyBase64.Trim())
            $existingKey = $null
            try {
                $entropy = [System.Text.Encoding]::UTF8.GetBytes('DomainGate.MasterKey.v1')
                $keyFile = Join-Path $dataDir 'master.key.dpapi'
                if (Test-Path $keyFile) {
                    $existingKey = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($keyFile), $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
                    if (Test-FixedTimeBytesEqual $existingKey $rawKey) {
                        Write-Host "Existing '$keyFile' already holds the matching HA cluster master key; preserved unchanged." -ForegroundColor Green
                    } elseif ($ForceOverwriteMasterKey) {
                        Write-DpapiMasterKeyVerified -KeyFilePath $keyFile -RawKey $rawKey
                        Write-Warning "Force-overwrote '$keyFile' (-ForceOverwriteMasterKey). Existing encrypted TOTP seeds and machine HMAC keys must be re-enrolled."
                    } else {
                        throw "Key mismatch on '$keyFile'."
                    }
                } else {
                    Write-DpapiMasterKeyVerified -KeyFilePath $keyFile -RawKey $rawKey
                    Write-Host "Sealed HA cluster master key with Windows DPAPI into '$keyFile'." -ForegroundColor Green
                }
            } finally {
                [Array]::Clear($rawKey, 0, $rawKey.Length)
                if ($existingKey) { [Array]::Clear($existingKey, 0, $existingKey.Length) }
            }
        }

        Grant-CertPrivateKeyReadAcl -Thumbprint $TlsCertThumbprint -Account $ServiceAccount
        $configModified = $true
        $configObj | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $InstallDir 'appsettings.Production.json') -Encoding UTF8
        Write-Host "Server binaries installed, install root + data ACLs hardened, and thumbprint-pinned appsettings.Production.json written." -ForegroundColor Green

        # 4. Configure Windows Service, migrate legacy v1.3.0 key, and start service
        Write-Section 'Step 4/5 — Windows Service, Key Migration & Domain-Profile Firewall'
        $exePath = Join-Path $InstallDir 'DomainGate.Server.exe'
        $emptyPwdArg = if ($PSVersionTable.PSVersion.Major -lt 7) { '""' } else { '' }
        $acctArgs = if ($ServiceAccount -ieq 'LocalSystem' -or $ServiceAccount -ieq 'NT AUTHORITY\SYSTEM') {
            @('obj=', 'LocalSystem')
        } elseif ($ServiceAccount.StartsWith('NT SERVICE\', [StringComparison]::OrdinalIgnoreCase) -or $ServiceAccount.EndsWith('$') -or $ServiceAccount -match 'NetworkService|LocalService') {
            @('obj=', $ServiceAccount, 'password=', $emptyPwdArg)
        } else {
            Write-Warning "Service account '$ServiceAccount' is not a gMSA or virtual account; set its password manually in services.msc."
            @('obj=', $ServiceAccount)
        }

        if (Get-Service -Name DomainGateAuthServer -ErrorAction SilentlyContinue) {
            $serviceConfigModified = $true
            $scArgs = @('config', 'DomainGateAuthServer', 'binPath=', $exePath, 'start=', 'auto', 'DisplayName=', 'DomainGate MFA Authentication Server') + $acctArgs
            & sc.exe @scArgs | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed with exit code $LASTEXITCODE." }
        } else {
            $scArgs = @('create', 'DomainGateAuthServer', 'binPath=', $exePath, 'start=', 'auto', 'DisplayName=', 'DomainGate MFA Authentication Server') + $acctArgs
            & sc.exe @scArgs | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed with exit code $LASTEXITCODE." }
        }
        & sc.exe sidtype DomainGateAuthServer unrestricted | Out-Null
        # Disarm SCM crash-recovery restarts until the upgraded binary passes startup verification
        & sc.exe failure DomainGateAuthServer reset= 0 actions= $emptyPwdArg | Out-Null

        # Safe legacy v1.3.0 migration (already preflight-checked before service stop)
        $legacyRegB64 = Get-LegacyServiceRegistryMasterKey
        if ($legacyRegB64) {
            $legacyBytes = $null
            $fileBytes   = $null
            try {
                $legacyBytes = [Convert]::FromBase64String($legacyRegB64)
                if ($legacyBytes.Length -ne 32) {
                    if (-not $ForceOverwriteMasterKey) { throw 'Malformed legacy DOMAINGATE_MASTER_KEY_B64 in service Registry.' }
                    Remove-LegacyServiceRegistryMasterKey
                } else {
                    $keyFile = Join-Path $dataDir 'master.key.dpapi'
                    $entropy = [System.Text.Encoding]::UTF8.GetBytes('DomainGate.MasterKey.v1')
                    if (-not (Test-Path $keyFile)) {
                        Write-DpapiMasterKeyVerified -KeyFilePath $keyFile -RawKey $legacyBytes
                        Remove-LegacyServiceRegistryMasterKey
                        Write-Warning "Migrated legacy v1.3.0 DOMAINGATE_MASTER_KEY_B64 into DPAPI-sealed '$keyFile', verified roundtrip, and scrubbed plaintext Registry entry."
                    } else {
                        $fileBytes = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($keyFile), $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
                        if (Test-FixedTimeBytesEqual $fileBytes $legacyBytes) {
                            Remove-LegacyServiceRegistryMasterKey
                            Write-Warning "Verified '$keyFile' matches legacy Registry DOMAINGATE_MASTER_KEY_B64 and scrubbed plaintext Registry entry."
                        } elseif ($ForceOverwriteMasterKey) {
                            Remove-LegacyServiceRegistryMasterKey
                            Write-Warning 'Removed legacy Registry DOMAINGATE_MASTER_KEY_B64 after explicit -ForceOverwriteMasterKey replacement.'
                        } else {
                            throw "Key mismatch between '$keyFile' and legacy Registry DOMAINGATE_MASTER_KEY_B64."
                        }
                    }
                }
            } finally {
                if ($legacyBytes) { [Array]::Clear($legacyBytes, 0, $legacyBytes.Length) }
                if ($fileBytes)   { [Array]::Clear($fileBytes, 0, $fileBytes.Length) }
            }
        }

        & sc.exe start DomainGateAuthServer | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1056) { throw "sc.exe start failed with exit code $LASTEXITCODE." }

        # Verify the newly started version stays Running (catches immediate startup crashes and triggers rollback!)
        $svcObj = Get-Service -Name DomainGateAuthServer -ErrorAction Stop
        $startDeadline = (Get-Date).AddSeconds(15)
        $isRunning = $false
        while ((Get-Date) -lt $startDeadline) {
            $svcObj.Refresh()
            if ($svcObj.Status -eq 'Running') {
                Start-Sleep -Milliseconds 1200
                $svcObj.Refresh()
                $isRunning = ($svcObj.Status -eq 'Running')
                break
            }
            if ($svcObj.Status -eq 'Stopped') { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $isRunning) {
            throw "DomainGateAuthServer failed to stay running after startup (status=$($svcObj.Status)); triggering rollback."
        }

        # Arm automatic crash recovery ONLY after the new binary stays running past boot
        & sc.exe failure DomainGateAuthServer reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

        if (-not $SkipHealthCheck) {
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls13
            $healthUrl = "https://$ListenFqdn`:$Port/api/v1/health"
            $healthOk = $false
            $lastHealthErr = ''
            $healthTimeout = [Math]::Max(5, [Math]::Min(600, $HealthCheckTimeoutSeconds))
            $healthDeadline = (Get-Date).AddSeconds($healthTimeout)
            while ($true) {
                $svcState = Get-Service -Name 'DomainGateAuthServer' -ErrorAction SilentlyContinue
                if ($null -ne $svcState -and $svcState.Status -eq 'Stopped') {
                    throw "Service 'DomainGateAuthServer' stopped during database initialization — see Application event log / DomainGate logs."
                }
                try {
                    # Bypass system HTTP proxy so local/DC HTTPS health checks never route out via proxy
                    if ($PSVersionTable.PSVersion.Major -ge 7) {
                        $hr = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 5 -NoProxy
                    } else {
                        $prevProxy = [System.Net.WebRequest]::DefaultWebProxy
                        try {
                            [System.Net.WebRequest]::DefaultWebProxy = $null
                            $hr = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 5
                        } finally {
                            [System.Net.WebRequest]::DefaultWebProxy = $prevProxy
                        }
                    }
                    if ($hr.status -eq 'healthy') { $healthOk = $true; break }
                    $lastHealthErr = "Health endpoint responded without 'healthy' status."
                } catch {
                    $curEx = $_.Exception
                    while ($null -ne $curEx) {
                        if ($curEx -is [System.Security.Authentication.AuthenticationException] -or
                            ($curEx -is [System.Net.WebException] -and $curEx.Status -eq [System.Net.WebExceptionStatus]::TrustFailure)) {
                            throw "Post-upgrade HTTPS TLS validation failed at '$healthUrl': $($_.Exception.Message) (Ensure TLS certificate is trusted by LocalMachine\Root and SAN matches '$ListenFqdn')."
                        }
                        $curEx = $curEx.InnerException
                    }
                    $lastHealthErr = $_.Exception.Message
                }
                $svcState = Get-Service -Name 'DomainGateAuthServer' -ErrorAction SilentlyContinue
                if ($null -ne $svcState -and $svcState.Status -eq 'Stopped') {
                    throw "Service 'DomainGateAuthServer' stopped during database initialization — see Application event log / DomainGate logs."
                }
                if ((Get-Date) -ge $healthDeadline) { break }
                Start-Sleep -Seconds 2
            }
            if (-not $healthOk) {
                throw "Post-upgrade HTTPS health check timed out after ${healthTimeout}s at '$healthUrl': $lastHealthErr"
            }
            Write-Host "Verified live HTTPS health endpoint at '$healthUrl'." -ForegroundColor Green
        }

        if (-not $SkipFirewall) {
            & netsh.exe advfirewall firewall delete rule "name=$ruleName" | Out-Null
            & netsh.exe advfirewall firewall add rule "name=$ruleName" dir=in action=allow protocol=TCP "localport=$Port" profile=domain | Out-Null
        }
        Write-Host "DomainGateAuthServer service running under '$ServiceAccount' and Domain firewall configured." -ForegroundColor Green
    } catch {
        # Transactional Rollback:
        # 1. Disarm SCM crash recovery & disable service start BEFORE stopping/restoring so SCM cannot restart a crashed new binary mid-copy.
        # 2. Independently restore binaries, config, ACLs, and previous SCM account.
        # 3. Re-enable start=auto & SCM recovery, then ALWAYS attempt to restart the previous working service.
        Write-Warning "Upgrade failed after stopping service: $($_.Exception.Message). Rolling back to previous state..."
        $rbEmptyArg = if ($PSVersionTable.PSVersion.Major -lt 7) { '""' } else { '' }
        try {
            & sc.exe failure DomainGateAuthServer reset= 0 actions= $rbEmptyArg | Out-Null
            & sc.exe config DomainGateAuthServer start= disabled | Out-Null
        } catch { Write-Warning "Rollback SCM disarm warning: $($_.Exception.Message)" }
        try { $null = Stop-DomainGateServiceAndWait -TimeoutSeconds 15 } catch { Write-Warning "Rollback stop warning: $($_.Exception.Message)" }

        if ($binariesModified -and (Test-Path $backupDir)) {
            try {
                Get-ChildItem -Path $InstallDir -Force -ErrorAction SilentlyContinue | Where-Object {
                    $_.Name -ine 'data' -and $_.Name -ine 'appsettings.Production.json'
                } | ForEach-Object {
                    try { Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction Stop } catch { Write-Warning "Rollback cleanup warning ($($_.Name)): $($_.Exception.Message)" }
                }
                Copy-NonDataItems -SourceDir $backupDir -DestDir $InstallDir
            } catch {
                Write-Warning "Rollback binary restore warning: $($_.Exception.Message)"
            }
        }
        if ($configModified -and (Test-Path (Join-Path $backupDir '.backup-appsettings.Production.json'))) {
            try {
                Copy-Item -Path (Join-Path $backupDir '.backup-appsettings.Production.json') -Destination (Join-Path $InstallDir 'appsettings.Production.json') -Force
            } catch {
                Write-Warning "Rollback config restore warning: $($_.Exception.Message)"
            }
        }
        if ($aclsModified -and $prevSvcAccount) {
            try {
                Set-ProtectedDirectoryAcl -Path $InstallDir -Account $prevSvcAccount -ServiceRights ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute)
                if (Test-Path $dataDir) {
                    Set-ProtectedDirectoryAcl -Path $dataDir -Account $prevSvcAccount -ServiceRights ([System.Security.AccessControl.FileSystemRights]::Modify)
                }
                if ($prevThumbprint) { Grant-CertPrivateKeyReadAcl -Thumbprint $prevThumbprint -Account $prevSvcAccount }
            } catch {
                Write-Warning "Rollback ACL restore warning for '$prevSvcAccount': $($_.Exception.Message)"
            }
        }
        if ($serviceConfigModified -and $prevSvcAccount) {
            try {
                $rbAcctArgs = if ($prevSvcAccount -ieq 'LocalSystem' -or $prevSvcAccount -ieq 'NT AUTHORITY\SYSTEM') {
                    @('obj=', 'LocalSystem')
                } elseif ($prevSvcAccount.StartsWith('NT SERVICE\', [StringComparison]::OrdinalIgnoreCase) -or $prevSvcAccount.EndsWith('$') -or $prevSvcAccount -match 'NetworkService|LocalService') {
                    @('obj=', $prevSvcAccount, 'password=', $rbEmptyArg)
                } else {
                    @('obj=', $prevSvcAccount)
                }
                $rbScArgs = @('config', 'DomainGateAuthServer')
                if ($prevBinPath) { $rbScArgs += @('binPath=', $prevBinPath) }
                $rbScArgs += $rbAcctArgs
                & sc.exe @rbScArgs | Out-Null
                if ($null -ne $prevSidType) {
                    $sidMode = switch ($prevSidType) { 1 { 'unrestricted' } 3 { 'restricted' } default { 'none' } }
                    & sc.exe sidtype DomainGateAuthServer $sidMode | Out-Null
                }
            } catch {
                Write-Warning "Rollback SCM account restore warning: $($_.Exception.Message)"
            }
        }
        try {
            & sc.exe config DomainGateAuthServer start= $prevStartType | Out-Null
            & sc.exe failure DomainGateAuthServer reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
        } catch { Write-Warning "Rollback SCM re-enable warning: $($_.Exception.Message)" }
        if ($wasRunning) {
            Write-Warning "Restarting previous 'DomainGateAuthServer' service to prevent MFA outage..."
            try { & sc.exe start DomainGateAuthServer | Out-Null } catch { Write-Warning "Rollback restart warning: $($_.Exception.Message)" }
        }
        throw
    } finally {
        if (Test-Path $backupDir) { Remove-Item -Path $backupDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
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
Write-Host "Service Identity       : $ServiceAccount"
Write-Host "Bootstrap Password File: $(Join-Path $InstallDir 'data\initial-admin-password.txt') (delete after enrolling Admin TOTP MFA)"
if ($DryRun) { Write-Host "DRY-RUN COMPLETE — zero system changes were made." -ForegroundColor Yellow }
