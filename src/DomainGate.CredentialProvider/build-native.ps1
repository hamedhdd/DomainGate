param(
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Resolve-Path (Join-Path $scriptDir "..\..")
$outDir    = Join-Path $repoRoot "out\native\$Configuration"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$vcvars = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) {
    $found = Get-ChildItem "C:\Program Files\Microsoft Visual Studio","C:\Program Files (x86)\Microsoft Visual Studio" -Filter "vcvars64.bat" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) { throw "Could not locate Visual Studio vcvars64.bat" }
    $vcvars = $found.FullName
}

$cpDir = Join-Path $repoRoot "src\DomainGate.CredentialProvider"
$harnessDir = Join-Path $repoRoot "tests\DomainGate.CpTestHarness"

$cpSources = @(
    "Config.cpp",
    "AuthHttpClient.cpp",
    "DomainGateFilter.cpp",
    "DomainGateCredential.cpp",
    "DomainGateProvider.cpp",
    "DllMain.cpp"
) | ForEach-Object { "`"$(Join-Path $cpDir $_)`"" }

$defFile = Join-Path $cpDir "DomainGateCP.def"
$dllOut  = Join-Path $outDir "DomainGateCP.dll"
$exeOut  = Join-Path $outDir "DomainGate.CpTestHarness.exe"
$harnessSrc = Join-Path $harnessDir "main.cpp"

$optFlag = if ($Configuration -eq "Debug") { "/Od /Zi /MDd" } else { "/O2 /MD" }

$cmd = @"
call "$vcvars" >nul
cl.exe /nologo /std:c++20 /W4 /WX /EHsc /GS /guard:cf /sdl /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN $optFlag /Fo"$outDir\\" $($cpSources -join ' ') /LD /Fe"$dllOut" /link /DEF:"$defFile" /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF ole32.lib shlwapi.lib secur32.lib winhttp.lib crypt32.lib advapi32.lib user32.lib propsys.lib
if errorlevel 1 exit /b 1
cl.exe /nologo /std:c++20 /W4 /WX /EHsc /GS /guard:cf /sdl /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN $optFlag /Fo"$outDir\\" "$harnessSrc" /Fe"$exeOut" /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF ole32.lib advapi32.lib
if errorlevel 1 exit /b 1
"@

$batPath = Join-Path $outDir "build_tmp.cmd"
Set-Content -Path $batPath -Value $cmd -Encoding Ascii
try {
    & cmd.exe /c $batPath
    if ($LASTEXITCODE -ne 0) { throw "Native C++ build failed with exit code $LASTEXITCODE" }
} finally {
    Remove-Item $batPath -ErrorAction SilentlyContinue
}

Write-Host "Built: $dllOut"
Write-Host "Built: $exeOut"
