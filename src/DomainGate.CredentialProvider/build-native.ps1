param(
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Resolve-Path (Join-Path $scriptDir "..\..")
$outDir    = Join-Path $repoRoot "out\native\$Configuration"
$testDir   = Join-Path $repoRoot "out\native\TestBuild"
New-Item -ItemType Directory -Force -Path $outDir, $testDir | Out-Null

$vcvars = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) {
    $found = Get-ChildItem "C:\Program Files\Microsoft Visual Studio","C:\Program Files (x86)\Microsoft Visual Studio" -Filter "vcvars64.bat" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) { throw "Could not locate Visual Studio vcvars64.bat" }
    $vcvars = $found.FullName
}

$cpDir = Join-Path $repoRoot "src\DomainGate.CredentialProvider"
$harnessDir = Join-Path $repoRoot "tests\DomainGate.CpTestHarness"

# Read single-source version from Directory.Build.props:
# - Full SemVer string ($rawVer, e.g. 2.4.0-beta.1) is passed to /DDG_AGENT_VER_STR for X-DomainGate-Agent-Version.
# - Numeric prefix ($verStr, e.g. 2.4.0) is used for Win32 VERSIONINFO rc.exe resource fields.
[xml]$propsXml = Get-Content (Join-Path $repoRoot "Directory.Build.props")
$rawVer   = $propsXml.Project.PropertyGroup.Version.Trim()
$verStr   = ($rawVer -split '-')[0]
$verParts = $verStr.Split('.')
$verMajor = if ($verParts.Length -ge 1) { [int]$verParts[0] } else { 2 }
$verMinor = if ($verParts.Length -ge 2) { [int]$verParts[1] } else { 0 }
$verPatch = if ($verParts.Length -ge 3) { [int]$verParts[2] } else { 0 }
$verFull  = "$verMajor.$verMinor.$verPatch.0"

$cpSources = @(
    "Config.cpp",
    "AuthHttpClient.cpp",
    "QrModalWindow.cpp",
    "DomainGateFilter.cpp",
    "DomainGateCredential.cpp",
    "DomainGateProvider.cpp",
    "DllMain.cpp"
) | ForEach-Object { "`"$(Join-Path $cpDir $_)`"" }

$defFile    = Join-Path $cpDir "DomainGateCP.def"
$rcFile     = Join-Path $cpDir "DomainGateCP.rc"
$resOut     = Join-Path $outDir "DomainGateCP.res"
$dllOut     = Join-Path $outDir "DomainGateCP.dll"
$testDllOut = Join-Path $testDir "DomainGateCP.Test.dll"
$exeOut     = Join-Path $testDir "DomainGate.CpTestHarness.exe"
$harnessSrc = Join-Path $harnessDir "main.cpp"

$optFlag = if ($Configuration -eq "Debug") { "/Od /Zi /MDd" } else { "/O2 /MD" }
$libs = "ole32.lib shlwapi.lib secur32.lib winhttp.lib crypt32.lib bcrypt.lib advapi32.lib user32.lib gdi32.lib propsys.lib credui.lib"

$cmd = @"
call "$vcvars" >nul
echo [0/3] Compiling VERSIONINFO resource ($verFull)...
rc.exe /nologo /D DG_VER_MAJOR=$verMajor /D DG_VER_MINOR=$verMinor /D DG_VER_PATCH=$verPatch /D DG_VER_STR=\"$verFull\" /fo "$resOut" "$rcFile"
if errorlevel 1 exit /b 1

echo [1/3] Building PRODUCTION DomainGateCP.dll (zero test hooks)...
cl.exe /nologo /std:c++20 /W4 /WX /EHsc /GS /guard:cf /sdl /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DDG_AGENT_VER_STR=\"$rawVer\" $optFlag /Fo"$outDir\\" $($cpSources -join ' ') "$resOut" /LD /Fe"$dllOut" /link /DEF:"$defFile" /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF $libs
if errorlevel 1 exit /b 1

echo [2/3] Building TEST-ONLY DomainGateCP.Test.dll (with DOMAINGATE_ENABLE_TEST_HOOKS)...
cl.exe /nologo /std:c++20 /W4 /WX /EHsc /GS /guard:cf /sdl /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DDOMAINGATE_ENABLE_TEST_HOOKS /DDG_AGENT_VER_STR=\"$rawVer\" $optFlag /Fo"$testDir\\" $($cpSources -join ' ') "$resOut" /LD /Fe"$testDllOut" /link /DEF:"$defFile" /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF $libs
if errorlevel 1 exit /b 1

echo [3/3] Building DomainGate.CpTestHarness.exe...
cl.exe /nologo /std:c++20 /W4 /WX /EHsc /GS /guard:cf /sdl /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN $optFlag /Fo"$testDir\\" "$harnessSrc" /Fe"$exeOut" /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF ole32.lib advapi32.lib credui.lib shlwapi.lib propsys.lib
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

Write-Host "Built Production DLL: $dllOut"
Write-Host "Built Test DLL:       $testDllOut"
Write-Host "Built COM Harness:    $exeOut"
