<#
.SYNOPSIS
  Safe rollback script to unregister DomainGate Credential Provider & Filter from a Windows test VM.
  Can be executed locally in Safe Mode or remotely via Enter-PSSession / Invoke-Command (WinRM).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'SilentlyContinue'
$paths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}',
    'Registry::HKEY_CLASSES_ROOT\CLSID\{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}',
    'Registry::HKEY_CLASSES_ROOT\CLSID\{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}'
)

foreach ($p in $paths) {
    if (Test-Path $p) {
        Remove-Item -Path $p -Recurse -Force
        Write-Host "Removed $p"
    }
}
Write-Host "DomainGate Credential Provider & Filter unregistered. Built-in Windows password provider restored."
