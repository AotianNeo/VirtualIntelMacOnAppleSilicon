param(
  [int]$Minor = 58200,
  [string]$Date = (Get-Date).ToUniversalTime().ToString('MM/dd/yyyy'),
  [string]$WorkDir = '',
  [string]$OutDir = '',
  [string]$PfxPath = '',
  [string]$PfxPassword = $env:VAG_PFX_PASSWORD,
  [string]$CertThumbprint = '',
  [switch]$SkipFetch,
  [switch]$BuildProbe
)

$ErrorActionPreference = 'Stop'

$SourceDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$RepoRoot = (Resolve-Path (Join-Path $SourceDir '..')).Path
if (-not $WorkDir) { $WorkDir = Join-Path $SourceDir 'Build\CI-Win7-Work' }
if (-not $OutDir) { $OutDir = Join-Path $SourceDir 'Build\Win7-Drivers' }

$ManifestPath = Join-Path $SourceDir 'vendor\upstream-sources.json'
if (-not (Test-Path $ManifestPath)) {
  throw "Manifest not found: $ManifestPath"
}
$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json

function Invoke-Checked {
  param(
    [Parameter(Mandatory=$true)][string]$Exe,
    [string[]]$CmdArgs = @(),
    [string]$WorkingDirectory = ''
  )
  $displayArgs = @()
  for ($i = 0; $i -lt $CmdArgs.Count; $i++) {
    if ($i -gt 0 -and $CmdArgs[$i - 1] -eq '/p') {
      $displayArgs += '***'
    } else {
      $displayArgs += $CmdArgs[$i]
    }
  }
  Write-Host ("+ {0} {1}" -f $Exe, ($displayArgs -join ' '))
  if ($WorkingDirectory) { Push-Location $WorkingDirectory }
  try {
    & $Exe @CmdArgs | Out-Host
    if ($LASTEXITCODE -ne 0) {
      throw ("Command failed with exit code {0}: {1}" -f $LASTEXITCODE, $Exe)
    }
  } finally {
    if ($WorkingDirectory) { Pop-Location }
  }
}

function Find-VisualStudio {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found at $vswhere"
  }
  $vsInstall = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
  if (-not $vsInstall) {
    $vsInstall = & $vswhere -latest -products * -property installationPath | Select-Object -First 1
  }
  if (-not $vsInstall) {
    throw 'Visual Studio installation not found.'
  }
  $msbuild = & $vswhere -path $vsInstall -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
  if (-not $msbuild -or -not (Test-Path $msbuild)) {
    throw "MSBuild.exe not found under $vsInstall"
  }
  $vcvars = Join-Path $vsInstall 'VC\Auxiliary\Build\vcvarsall.bat'
  if (-not (Test-Path $vcvars)) {
    throw "vcvarsall.bat not found at $vcvars"
  }
  return @{
    InstallPath = $vsInstall
    MSBuild = $msbuild
    VcVarsAll = $vcvars
  }
}

function Find-Wdk {
  $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
  $binRoot = Join-Path $kitsRoot 'bin'
  $incRoot = Join-Path $kitsRoot 'Include'
  $libRoot = Join-Path $kitsRoot 'Lib'

  $binVerDir = Get-ChildItem -Path $binRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object {
      $_.Name -match '^10\.0\.' -and
      (Test-Path (Join-Path $_.FullName 'x86\Inf2Cat.exe')) -and
      (Test-Path (Join-Path $_.FullName 'x64\signtool.exe'))
    } |
    Sort-Object { [version]$_.Name } -Descending |
    Select-Object -First 1
  if (-not $binVerDir) {
    throw "Windows Kits 10 bin with x86\Inf2Cat.exe and x64\signtool.exe not found under $binRoot. Install WDK 10.0.26100+."
  }

  $incVerDir = Get-ChildItem -Path $incRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object {
      $_.Name -match '^10\.0\.' -and
      (Test-Path (Join-Path $_.FullName 'um\d3d10umddi.h')) -and
      (Test-Path (Join-Path $_.FullName 'shared\d3dkmthk.h'))
    } |
    Sort-Object { [version]$_.Name } -Descending |
    Select-Object -First 1
  if (-not $incVerDir) {
    throw "WDK headers (d3d10umddi.h / d3dkmthk.h) not found under $incRoot. Install Windows WDK."
  }

  return @{
    BinDir = $binVerDir.FullName
    Inf2Cat = Join-Path $binVerDir.FullName 'x86\Inf2Cat.exe'
    SignTool = Join-Path $binVerDir.FullName 'x64\signtool.exe'
    IncludeUm = Join-Path $incVerDir.FullName 'um'
    IncludeShared = Join-Path $incVerDir.FullName 'shared'
    IncludeKm = Join-Path $incVerDir.FullName 'km'
    LibUmRoot = Join-Path $libRoot ($incVerDir.Name + '\um')
  }
}

function Ensure-PatchedRepo {
  param(
    [string]$Name,
    [object]$Spec,
    [string]$SrcRoot
  )
  $dest = Join-Path $SrcRoot $Name
  if (-not $SkipFetch) {
    if (-not (Test-Path (Join-Path $dest '.git'))) {
      New-Item -ItemType Directory -Force -Path $dest | Out-Null
      Invoke-Checked 'git' @('init') $dest
      Invoke-Checked 'git' @('remote', 'add', 'origin', $Spec.url) $dest
      & git -C $dest fetch --depth=1 --filter=tree:0 origin $Spec.commit | Out-Host
      if ($LASTEXITCODE -ne 0) {
        if ($Spec.branch) {
          Invoke-Checked 'git' @('fetch', '--depth=1', '--filter=tree:0', 'origin', $Spec.branch) $dest
        }
        Invoke-Checked 'git' @('fetch', 'origin', $Spec.commit) $dest
      }
      Invoke-Checked 'git' @('checkout', '--detach', $Spec.commit) $dest
    }
    if ($Spec.patch) {
      $patchPath = Join-Path $RepoRoot ($Spec.patch -replace '/', '\')
      if (-not (Test-Path $patchPath)) {
        throw "Patch not found: $patchPath"
      }
      & git -C $dest apply --reverse --check $patchPath *> $null
      if ($LASTEXITCODE -ne 0) {
        Invoke-Checked 'git' @('apply', $patchPath) $dest
      } else {
        Write-Host ("Patch already applied in {0}: {1}" -f $dest, $Spec.patch)
      }
    }
  }
  if (-not (Test-Path $dest)) {
    throw "Source directory missing: $dest"
  }
  return $dest
}

function Invoke-VcCmd {
  param(
    [string]$VcVarsAll,
    [string]$VcArch,
    [hashtable]$Wdk,
    [string]$Body,
    [string]$WrapperPath
  )
  $lines = @(
    '@echo off',
    'setlocal enabledelayedexpansion',
    ('call "{0}" {1} >nul' -f $VcVarsAll, $VcArch),
    'if errorlevel 1 exit /b 1',
    ('set "INCLUDE={0};{1};{2};%INCLUDE%"' -f $Wdk.IncludeUm, $Wdk.IncludeShared, $Wdk.IncludeKm),
    $Body,
    'exit /b %ERRORLEVEL%'
  )
  Set-Content -LiteralPath $WrapperPath -Value $lines -Encoding ascii
  Invoke-Checked 'cmd.exe' @('/c', $WrapperPath)
}

function Verify-UmdBinary {
  param(
    [string]$VcVarsAll,
    [string]$VcArch,
    [string]$DllPath,
    [string]$WrapperPath
  )
  $impFile = "$WrapperPath.imp"
  $expFile = "$WrapperPath.exp"
  $script = @"
dumpbin /imports "$DllPath" > "$impFile"
if errorlevel 1 exit /b 1
dumpbin /exports "$DllPath" > "$expFile"
if errorlevel 1 exit /b 1
"@
  Invoke-VcCmd -VcVarsAll $VcVarsAll -VcArch $VcArch -Wdk $Wdk -Body $script -WrapperPath $WrapperPath
  $impText = Get-Content -LiteralPath $impFile -Raw
  if ($impText -match '(?i)(VCRUNTIME|UCRTBASE|api-ms-win-crt|MSVCP)') {
    throw "Non-static CRT dependency detected in $DllPath`n$impText"
  }
  $expText = Get-Content -LiteralPath $expFile -Raw
  foreach ($sym in @('OpenAdapter', 'OpenAdapter10', 'OpenAdapter10_2')) {
    if ($expText -notmatch "\b$sym\b") {
      throw "Missing export '$sym' in $DllPath`n$expText"
    }
  }
}

$HostArch = $env:PROCESSOR_ARCHITECTURE
$regArch = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction SilentlyContinue).PROCESSOR_ARCHITECTURE
if ($regArch) { $HostArch = $regArch }
$IsArm64Host = ($HostArch -eq 'ARM64')

$VcX64 = if ($IsArm64Host) { 'arm64_amd64' } else { 'x64' }
$VcX86 = if ($IsArm64Host) { 'arm64_x86' } else { 'x86' }

$VS = Find-VisualStudio
$Wdk = Find-Wdk
Write-Host ("VS: {0}" -f $VS.InstallPath)
Write-Host ("WDK: {0} (Include: {1})" -f $Wdk.BinDir, $Wdk.IncludeUm)

$SrcRoot = Join-Path $WorkDir 'src'
$BuildRoot = Join-Path $WorkDir 'build'
New-Item -ItemType Directory -Force -Path $SrcRoot, $BuildRoot, $OutDir | Out-Null

$ViogpuDir = Ensure-PatchedRepo -Name 'viogpu-wddm' -Spec $Manifest.viogpu_wddm -SrcRoot $SrcRoot
$MesaDir = Ensure-PatchedRepo -Name 'mesa' -Spec $Manifest.mesa -SrcRoot $SrcRoot

# 1. Build KMD + services (viogpu3d.sys, viogpuap.exe, vgpusrv.exe)
$msbuildArgs = @(
  (Join-Path $ViogpuDir 'viogpu.sln'),
  '/t:viogpu3d',
  '/p:Configuration=Win10 Release',
  '/p:Platform=x64',
  "/p:_BUILD_MINOR_VERSION_=$Minor",
  '/p:SkipPackageVerification=true',
  '/p:ApiValidator_Enable=false',
  '/m',
  '/v:m',
  '/nologo'
)
Invoke-Checked $VS.MSBuild $msbuildArgs

$KmdSys = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_amd64\amd64\viogpu3d.sys'
$ViogpuAp = Join-Path $ViogpuDir 'viogpuap\objfre_win10_amd64\amd64\viogpuap.exe'
$VgpusRv = Join-Path $ViogpuDir 'viogpusc\objfre_win10_amd64\amd64\vgpusrv.exe'
foreach ($f in @($KmdSys, $ViogpuAp, $VgpusRv)) {
  if (-not (Test-Path $f)) { throw "Missing KMD build artifact: $f" }
}

# 2. Build Neptune/Triton UMD x64 & x86 (static /MT)
$UmdVer = "8.17.1.$Minor"
$CommonMesonArgs = @(
  '--buildtype=release',
  '-Db_vscrt=mt',
  '-Dc_args=/experimental:c11atomics',
  '-Dplatforms=windows',
  '-Dneptune=true',
  '-Dnpt_wine=false',
  '-Dnpt_umd=ddi',
  "-Dnpt_umd_version=$UmdVer",
  '-Dgallium-drivers=',
  '-Dvulkan-drivers=',
  '-Dopengl=false',
  '-Dgles1=disabled',
  '-Dgles2=disabled',
  '-Dglx=disabled',
  '-Degl=disabled',
  '-Dllvm=disabled',
  '-Dzlib=disabled',
  '-Dzstd=disabled',
  '-Dbuild-tests=false'
) -join ' '

$MesaX64Build = Join-Path $BuildRoot 'mesa-win7-x64'
if (Test-Path $MesaX64Build) { Remove-Item -Recurse -Force $MesaX64Build }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-umd-x64.cmd') -Body @"
meson setup "$MesaX64Build" "$MesaDir" $CommonMesonArgs
if errorlevel 1 exit /b 1
ninja -C "$MesaX64Build" src/virtio/neptune/triton/neptune_umd.dll
"@
$Umd64Dll = Join-Path $MesaX64Build 'src\virtio\neptune\triton\neptune_umd.dll'
if (-not (Test-Path $Umd64Dll)) { throw "Missing x64 UMD: $Umd64Dll" }
Verify-UmdBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -DllPath $Umd64Dll -WrapperPath (Join-Path $BuildRoot 'verify-umd-x64.cmd')

$MesaX86Build = Join-Path $BuildRoot 'mesa-win7-x86'
if (Test-Path $MesaX86Build) { Remove-Item -Recurse -Force $MesaX86Build }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-umd-x86.cmd') -Body @"
meson setup "$MesaX86Build" "$MesaDir" $CommonMesonArgs
if errorlevel 1 exit /b 1
ninja -C "$MesaX86Build" src/virtio/neptune/triton/neptune_umd.dll
"@
$Umd86Dll = Join-Path $MesaX86Build 'src\virtio\neptune\triton\neptune_umd.dll'
if (-not (Test-Path $Umd86Dll)) { throw "Missing x86 UMD: $Umd86Dll" }
Verify-UmdBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -DllPath $Umd86Dll -WrapperPath (Join-Path $BuildRoot 'verify-umd-x86.cmd')

# 3. Build Guest Agent (vag-agent.exe)
$AgentDir = Join-Path $OutDir 'agent'
New-Item -ItemType Directory -Force -Path $AgentDir | Out-Null
$AgentSrc = Join-Path $SourceDir 'tools\WinGuestAgent\vag_agent.cpp'
$AgentExe = Join-Path $AgentDir 'vag-agent.exe'
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-agent.cmd') -Body @"
cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0601 "$AgentSrc" /Fo"$BuildRoot\vag_agent.obj" /Fe:"$AgentExe" /link /SUBSYSTEM:WINDOWS /OPT:REF /OPT:ICF user32.lib gdi32.lib gdiplus.lib shell32.lib advapi32.lib iphlpapi.lib ws2_32.lib winhttp.lib mpr.lib ole32.lib shlwapi.lib
"@
if (-not (Test-Path $AgentExe)) { throw "Missing vag-agent.exe: $AgentExe" }

# 4. Optional d3dprobe.exe
if ($BuildProbe) {
  $ProbeDir = Join-Path $OutDir 'probe'
  New-Item -ItemType Directory -Force -Path $ProbeDir | Out-Null
  $ProbeSrc = Join-Path $SourceDir 'probes\win7-d3d\d3dprobe.cpp'
  $ProbeExe = Join-Path $ProbeDir 'd3dprobe.exe'
  Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-probe.cmd') -Body @"
cl /nologo /utf-8 /MT /O2 /W3 /EHsc /D_WIN32_WINNT=0x0601 "$ProbeSrc" /Fo"$BuildRoot\d3dprobe.obj" /Fe:"$ProbeExe" /link /SUBSYSTEM:CONSOLE user32.lib advapi32.lib dxguid.lib
"@
}

# 5. Stage driver package pkg<Minor> + Inf2Cat + SignTool
$PkgDir = Join-Path $OutDir ("pkg$Minor")
New-Item -ItemType Directory -Force -Path $PkgDir | Out-Null

$InfSrc = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d.inf'
$InfDst = Join-Path $PkgDir 'viogpu3d.inf'
Copy-Item -Force $InfSrc $InfDst
(Get-Content -LiteralPath $InfDst) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$UmdVer" } else { $_ } } |
  Set-Content -LiteralPath $InfDst -Encoding ascii

Copy-Item -Force $KmdSys (Join-Path $PkgDir 'viogpu3d.sys')
Copy-Item -Force $Umd64Dll (Join-Path $PkgDir 'neptune_umd.dll')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDir 'neptune_umd_x86.dll')
Copy-Item -Force $VgpusRv (Join-Path $PkgDir 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp (Join-Path $PkgDir 'viogpuap.exe')

Invoke-Checked $Wdk.Inf2Cat @('/os:7_X64', "/driver:$PkgDir")

$CatPath = Join-Path $PkgDir 'viogpu3d.cat'
if (-not (Test-Path $CatPath)) { throw "Inf2Cat did not produce $CatPath" }

$signed = $false
if ($PfxPath) {
  if (-not (Test-Path $PfxPath)) { throw "PFX file not found: $PfxPath" }
  $signArgs = @('sign', '/f', $PfxPath)
  if ($PfxPassword) { $signArgs += @('/p', $PfxPassword) }
  $signArgs += @('/fd', 'sha1', $CatPath)
  Invoke-Checked $Wdk.SignTool $signArgs
  $signed = $true
} elseif ($CertThumbprint) {
  Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $CertThumbprint, '/fd', 'sha1', $CatPath)
  $signed = $true
} else {
  $wdkCert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -match 'WDKTestCert' } | Select-Object -First 1
  if ($wdkCert) {
    Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $wdkCert.Thumbprint, '/fd', 'sha1', $CatPath)
    $signed = $true
  } else {
    $selfCert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
      Where-Object { $_.Subject -eq 'CN=Virtual Aero Glass Test Signing' } | Select-Object -First 1
    if (-not $selfCert) {
      $selfCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Virtual Aero Glass Test Signing' -CertStoreLocation Cert:\CurrentUser\My
    }
    Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $selfCert.Thumbprint, '/fd', 'sha1', $CatPath)
    $signed = $true
  }
}

$sig = Get-AuthenticodeSignature -LiteralPath $CatPath
if (-not $signed -or -not $sig.SignerCertificate) {
  throw "Catalog signature verification failed for $CatPath"
}

Write-Host ("Driver package ready: {0} (DriverVer={1},{2}, signer={3})" -f $PkgDir, $Date, $UmdVer, $sig.SignerCertificate.Subject)
