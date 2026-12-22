$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Resolve-Path (Join-Path $scriptDir "..\..")
$nativeDir = Join-Path $repoRoot "out\native\Release"
$psDir     = Join-Path $repoRoot "src\DomainGate.Management"
$distDir   = Join-Path $repoRoot "dist"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null

if (-not (Test-Path (Join-Path $nativeDir "DomainGateCP.dll"))) {
    throw "DomainGateCP.dll not found at $nativeDir. Run build-native.ps1 first."
}

[xml]$propsXml = Get-Content (Join-Path $repoRoot "Directory.Build.props")
$version = $propsXml.Project.PropertyGroup.Version.Trim()
$numericVer = ($version -split '-')[0]
$productVersion = if ($numericVer.Split('.').Count -eq 3) { "$numericVer.0" } else { $numericVer }

$msiOut = Join-Path $distDir "DomainGateEndpoint-$version-x64.msi"
wix build (Join-Path $scriptDir "DomainGateEndpoint.wxs") `
    -arch x64 `
    -d "NativeOutDir=$nativeDir" `
    -d "PsDir=$psDir" `
    -d "ProductVersion=$productVersion" `
    -o $msiOut

if ($LASTEXITCODE -ne 0) { throw "WiX MSI build failed with exit code $LASTEXITCODE" }
Write-Host "Built MSI: $msiOut"
