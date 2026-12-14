#requires -Version 5.1
Set-StrictMode -Version Latest

Add-Type -AssemblyName System.Security

$script:LocalRegPath  = 'HKLM:\SOFTWARE\DomainGate'
$script:PolicyRegPath = 'HKLM:\SOFTWARE\Policies\DomainGate'
$script:ProviderGuid  = '{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}'
$script:FilterGuid    = '{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}'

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

    if ($PSCmdlet.ShouldProcess($script:LocalRegPath, 'Write DPAPI-protected DomainGate endpoint configuration')) {
        if (-not (Test-Path $script:LocalRegPath)) {
            New-Item -Path $script:LocalRegPath -Force | Out-Null
        }

        Set-ItemProperty -Path $script:LocalRegPath -Name 'ServerUrl' -Value $ServerUrl -Type String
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
        Set-ItemProperty -Path $script:LocalRegPath -Name 'TimeoutMs' -Value ([Math]::Clamp($TimeoutMs, 2000, 30000)) -Type DWord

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
            $ServerUrl = (Get-ItemProperty -Path $script:PolicyRegPath -ErrorAction SilentlyContinue).ServerUrl
        }
        if (-not $ServerUrl -and (Test-Path $script:LocalRegPath)) {
            $ServerUrl = (Get-ItemProperty -Path $script:LocalRegPath -ErrorAction SilentlyContinue).ServerUrl
        }
    }

    if (-not $ServerUrl) {
        throw 'No ServerUrl specified or configured in registry.'
    }

    $uri = ($ServerUrl.TrimEnd('/')) + '/api/v1/health'
    $resp = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 8
    return $resp
}

function Get-DomainGateStatus {
    [CmdletBinding()]
    param()

    $cpReg = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$($script:ProviderGuid)"
    $flReg = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\$($script:FilterGuid)"

    $policy = if (Test-Path $script:PolicyRegPath) { Get-ItemProperty $script:PolicyRegPath } else { $null }
    $local  = if (Test-Path $script:LocalRegPath)  { Get-ItemProperty $script:LocalRegPath }  else { $null }

    [PSCustomObject]@{
        ComputerName         = $env:COMPUTERNAME
        ProviderRegistered   = (Test-Path $cpReg)
        FilterRegistered     = (Test-Path $flReg)
        EffectiveServerUrl   = if ($policy.ServerUrl) { $policy.ServerUrl } elseif ($local.ServerUrl) { $local.ServerUrl } else { '(not configured)' }
        ConfigSource         = if ($policy.ServerUrl) { 'Group Policy (HKLM\SOFTWARE\Policies\DomainGate)' } elseif ($local.ServerUrl) { 'Local Machine (HKLM\SOFTWARE\DomainGate)' } else { 'None' }
        HasDpapiMachineKey   = [bool]($local -and $local.PSObject.Properties['MachineApiKeyDpapi'])
        FailClosed           = -not [bool](if ($null -ne $policy.FailOpenOnServerError) { $policy.FailOpenOnServerError } else { $local.FailOpenOnServerError })
    }
}

Export-ModuleMember -Function Register-DomainGateMachine, Test-DomainGateConnection, Get-DomainGateStatus
