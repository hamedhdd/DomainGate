#requires -Version 5.1
Set-StrictMode -Version Latest

Add-Type -AssemblyName System.Security

$script:LocalRegPath  = 'HKLM:\SOFTWARE\DomainGate'
$script:PolicyRegPath = 'HKLM:\SOFTWARE\Policies\DomainGate'
$script:ProviderGuid  = '{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}'
$script:FilterGuid    = '{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}'

function Get-RegValue {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Protect-DomainGateSecret {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Plaintext
    )
    $bytes = [System.Text.Encoding]::Unicode.GetBytes($Plaintext)
    try {
        return [System.Security.Cryptography.ProtectedData]::Protect(
            $bytes,
            $null,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}

function Set-DomainGateRegistryAcl {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RegistryPath)

    $acl = Get-Acl -Path $RegistryPath
    $acl.SetAccessRuleProtection($true, $false)

    $systemRule = New-Object System.Security.AccessControl.RegistryAccessRule(
        'NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $adminRule = New-Object System.Security.AccessControl.RegistryAccessRule(
        'BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')

    $acl.ResetAccessRule($systemRule)
    $acl.AddAccessRule($adminRule)
    Set-Acl -Path $RegistryPath -AclObject $acl
}

function Register-DomainGateMachine {
    <#
    .SYNOPSIS
      Configures the local Windows machine to authenticate to a DomainGate Auth Server.
      Stores the machine API key encrypted with Windows DPAPI (LocalMachine) under an ACL-hardened HKLM key.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$ServerUrl,
        [string]$SecondaryServerUrls = '',
        [Parameter(Mandatory)][string]$MachineApiKey,
        [Parameter(Mandatory)][string]$MachineHmacKey,
        [string]$DefaultDomain = $env:USERDOMAIN,
        [string]$ClientCertThumbprint = '',
        [bool]$EnableForLogon = $true,
        [bool]$EnableForUnlock = $true,
        [bool]$EnableForRdp = $true,
        [bool]$EnableForUac = $true,
        [bool]$ApplyCredUiToAllPrompts = $false,
        [bool]$FailOpenOnServerError = $false,
        [int]$TimeoutMs = 8000
    )

    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Register-DomainGateMachine must be executed from an elevated Administrator PowerShell session.'
    }
    if ($MachineApiKey -match 'PASTE_REAL|<API_KEY>' -or $MachineHmacKey -match 'PASTE_REAL|<HMAC') {
        throw 'Replace the placeholder API Key and HMAC Key with the real values generated in Admin Console -> Endpoints -> Register endpoint.'
    }
    try {
        $hmacRaw = [Convert]::FromBase64String($MachineHmacKey.Trim())
        if ($hmacRaw.Length -lt 16) { throw 'too short' }
        [Array]::Clear($hmacRaw, 0, $hmacRaw.Length)
    } catch {
        throw 'MachineHmacKey must be the valid Base64 HMAC key generated in Admin Console -> Endpoints.'
    }

    if ($PSCmdlet.ShouldProcess($script:LocalRegPath, 'Write DPAPI-protected DomainGate endpoint configuration')) {
        if (-not (Test-Path $script:LocalRegPath)) {
            New-Item -Path $script:LocalRegPath -Force | Out-Null
        }

        Set-ItemProperty -Path $script:LocalRegPath -Name 'ServerUrl' -Value $ServerUrl -Type String
        Set-ItemProperty -Path $script:LocalRegPath -Name 'SecondaryServerUrls' -Value $SecondaryServerUrls -Type String
        Set-ItemProperty -Path $script:LocalRegPath -Name 'DefaultDomain' -Value $DefaultDomain -Type String
        Set-ItemProperty -Path $script:LocalRegPath -Name 'ClientCertThumbprint' -Value $ClientCertThumbprint -Type String

        $dpapiBytes = Protect-DomainGateSecret -Plaintext $MachineApiKey
        Set-ItemProperty -Path $script:LocalRegPath -Name 'MachineApiKeyDpapi' -Value $dpapiBytes -Type Binary
        Remove-ItemProperty -Path $script:LocalRegPath -Name 'MachineApiKey' -ErrorAction SilentlyContinue

        $hmacBytes = Protect-DomainGateSecret -Plaintext $MachineHmacKey
        Set-ItemProperty -Path $script:LocalRegPath -Name 'MachineHmacKeyDpapi' -Value $hmacBytes -Type Binary
        Remove-ItemProperty -Path $script:LocalRegPath -Name 'MachineHmacKey' -ErrorAction SilentlyContinue

        Set-ItemProperty -Path $script:LocalRegPath -Name 'EnableForLogon' -Value ([int]$EnableForLogon) -Type DWord
        Set-ItemProperty -Path $script:LocalRegPath -Name 'EnableForUnlock' -Value ([int]$EnableForUnlock) -Type DWord
        Set-ItemProperty -Path $script:LocalRegPath -Name 'EnableForRdp' -Value ([int]$EnableForRdp) -Type DWord
        Set-ItemProperty -Path $script:LocalRegPath -Name 'EnableForUac' -Value ([int]$EnableForUac) -Type DWord
        Set-ItemProperty -Path $script:LocalRegPath -Name 'ApplyCredUiToAllPrompts' -Value ([int]$ApplyCredUiToAllPrompts) -Type DWord
        Set-ItemProperty -Path $script:LocalRegPath -Name 'FailOpenOnServerError' -Value ([int]$FailOpenOnServerError) -Type DWord
        Set-ItemProperty -Path $script:LocalRegPath -Name 'TimeoutMs' -Value ([Math]::Min(30000, [Math]::Max(2000, $TimeoutMs))) -Type DWord

        Set-DomainGateRegistryAcl -RegistryPath $script:LocalRegPath

        [PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            ServerUrl    = $ServerUrl
            DefaultDomain = $DefaultDomain
            ProtectedBy  = 'DPAPI-LocalMachine + SYSTEM/Administrators ACL'
            FailBehavior = if ($FailOpenOnServerError) { 'FailOpenAudit' } else { 'FailClosed' }
        }
    }
}

function Test-DomainGateConnection {
    [CmdletBinding()]
    param(
        [string]$ServerUrl
    )

    if (-not $ServerUrl) {
        if (Test-Path $script:PolicyRegPath) {
            $ServerUrl = Get-RegValue (Get-ItemProperty -Path $script:PolicyRegPath -ErrorAction SilentlyContinue) 'ServerUrl'
        }
        if (-not $ServerUrl -and (Test-Path $script:LocalRegPath)) {
            $ServerUrl = Get-RegValue (Get-ItemProperty -Path $script:LocalRegPath -ErrorAction SilentlyContinue) 'ServerUrl'
        }
    }

    if (-not $ServerUrl) {
        throw 'No ServerUrl specified or configured in registry.'
    }

    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls13
    $uri = ($ServerUrl.TrimEnd('/')) + '/api/v1/health'
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        return (Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 8 -NoProxy)
    }
    $prevProxy = [System.Net.WebRequest]::DefaultWebProxy
    try {
        [System.Net.WebRequest]::DefaultWebProxy = $null
        return (Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 8)
    } finally {
        [System.Net.WebRequest]::DefaultWebProxy = $prevProxy
    }
}

function Get-DomainGateStatus {
    [CmdletBinding()]
    param()

    $cpReg = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$($script:ProviderGuid)"
    $flReg = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\$($script:FilterGuid)"

    $policy = if (Test-Path $script:PolicyRegPath) { Get-ItemProperty $script:PolicyRegPath } else { $null }
    $local  = if (Test-Path $script:LocalRegPath)  { Get-ItemProperty $script:LocalRegPath }  else { $null }

    $polUrl   = Get-RegValue $policy 'ServerUrl'
    $locUrl   = Get-RegValue $local  'ServerUrl'
    $polFail  = Get-RegValue $policy 'FailOpenOnServerError'
    $locFail  = Get-RegValue $local  'FailOpenOnServerError'
    $failOpen = if ($null -ne $polFail) { [bool]$polFail } else { [bool]$locFail }

    [PSCustomObject]@{
        ComputerName         = $env:COMPUTERNAME
        ProviderRegistered   = (Test-Path $cpReg)
        FilterRegistered     = (Test-Path $flReg)
        EffectiveServerUrl   = if ($polUrl) { $polUrl } elseif ($locUrl) { $locUrl } else { '(not configured)' }
        ConfigSource         = if ($polUrl) { 'Group Policy (HKLM\SOFTWARE\Policies\DomainGate)' } elseif ($locUrl) { 'Local Machine (HKLM\SOFTWARE\DomainGate)' } else { 'None' }
        HasDpapiMachineKey   = [bool](Get-RegValue $local 'MachineApiKeyDpapi')
        HasDpapiHmacKey      = [bool](Get-RegValue $local 'MachineHmacKeyDpapi')
        FailClosed           = (-not $failOpen)
    }
}

function Request-DomainGateAutoEnroll {
    <#
    .SYNOPSIS
      Submits an automatic workstation registration request using this computer's AD account
      and optionally polls until a SuperAdmin approves it in the Admin Console, then stores
      the delivered API + HMAC credentials DPAPI-protected in HKLM\SOFTWARE\DomainGate.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ServerUrl,
        [string]$SecondaryServerUrls = '',
        [string]$Domain = $env:USERDOMAIN,
        [string]$MachineName = $env:COMPUTERNAME,
        [int]$WaitSeconds = 300,
        [int]$PollIntervalSeconds = 5
    )

    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Request-DomainGateAutoEnroll must be executed as Administrator or SYSTEM.'
    }

    $base = $ServerUrl.TrimEnd('/')
    $body = @{ domain = $Domain; machineName = $MachineName } | ConvertTo-Json -Compress
    # -UseDefaultCredentials sends the machine's Kerberos/Negotiate computer account ticket (DOMAIN\MACHINE$) when run as SYSTEM
    $req = Invoke-RestMethod -Uri "$base/api/v1/machines/auto-enroll" -Method Post -ContentType 'application/json' -Body $body -UseDefaultCredentials
    $regId = $req.registrationId
    $pickupSecret = $req.pickupSecret

    Write-Host "Auto-enrollment submitted for $Domain\$MachineName (ID: $regId). Approve this machine in DomainGate Admin Console -> Endpoints."

    $deadline = (Get-Date).AddSeconds([Math]::Max(5, $WaitSeconds))
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds ([Math]::Max(2, $PollIntervalSeconds))
        $pBody = @{ pickupSecret = $pickupSecret } | ConvertTo-Json -Compress
        $pRes = Invoke-RestMethod -Uri "$base/api/v1/machines/auto-enroll/$regId/pickup" -Method Post -ContentType 'application/json' -Body $pBody
        if ($pRes.status -eq 'Approved' -and $pRes.apiKeyPlaintext -and $pRes.hmacSecretBase64) {
            return Register-DomainGateMachine `
                -ServerUrl $ServerUrl `
                -SecondaryServerUrls $SecondaryServerUrls `
                -MachineApiKey $pRes.apiKeyPlaintext `
                -MachineHmacKey $pRes.hmacSecretBase64 `
                -DefaultDomain $Domain
        }
        if ($pRes.status -eq 'Rejected' -or $pRes.status -eq 'Expired') {
            throw "Workstation auto-enrollment $($pRes.status): $($pRes.message)"
        }
    }
    throw "Timed out waiting for admin approval for registration $regId. Re-run after approving or register manually."
}

Export-ModuleMember -Function Register-DomainGateMachine, Request-DomainGateAutoEnroll, Test-DomainGateConnection, Get-DomainGateStatus
