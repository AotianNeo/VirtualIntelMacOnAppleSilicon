param(
  [int]$Minor = 58200,
  [string]$Date = (Get-Date).ToUniversalTime().ToString('MM/dd/yyyy'),
  [string]$WorkDir = '',
  [string]$OutDir = '',
  [string]$PfxPath = '',
  [string]$PfxPassword = $env:VAG_PFX_PASSWORD,
  [string]$CertThumbprint = '',
  [string]$Wdk22621KmX86 = $env:WDK22621_KM_X86,
  [string]$Wdk22621Kmdf19 = $env:WDK22621_KMDF19,
  [string]$WinFspCacheDir = $env:WINFSP_CACHE_DIR,
  [string]$YyThunksDir = $env:YY_THUNKS_DIR,
  [switch]$SkipFetch,
  [switch]$BuildProbe,
  [switch]$BuildDxTest,
  [switch]$ToolsOnly,
  [switch]$VioFsOnly
)

$ErrorActionPreference = 'Stop'

# Ensure TLS 1.2 is enabled on Windows PowerShell 5.1 (.NET Framework) for HTTPS fetches.
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$SourceDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$RepoRoot = (Resolve-Path (Join-Path $SourceDir '..')).Path
$SigningHelperPath = Join-Path $PSScriptRoot 'Win7DriverSigning.ps1'
if (-not (Test-Path -LiteralPath $SigningHelperPath)) {
  throw "Signing helper not found: $SigningHelperPath"
}
. $SigningHelperPath
$PeValidatorScript = Join-Path $PSScriptRoot 'win7_pe_validation.py'
if (-not (Test-Path -LiteralPath $PeValidatorScript)) {
  throw "Win7 PE validator not found: $PeValidatorScript"
}
if (-not $WorkDir) { $WorkDir = Join-Path $SourceDir 'Build\CI-Win7-Work' }
if (-not $OutDir) { $OutDir = Join-Path $SourceDir 'Build\Win7-Drivers' }

$ManifestPath = Join-Path $SourceDir 'vendor\upstream-sources.json'
if (-not (Test-Path -LiteralPath $ManifestPath)) {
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
  $prevEap = $ErrorActionPreference
  try {
    # Windows PowerShell 5.1 turns any native stderr output (e.g. git progress) into a
    # terminating NativeCommandError when ErrorActionPreference is 'Stop'. Temporarily
    # allow stderr and gate strictly on $LASTEXITCODE (matching pwsh 7 behavior).
    $ErrorActionPreference = 'Continue'
    & $Exe @CmdArgs 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) {
      throw ("Command failed with exit code {0}: {1}" -f $LASTEXITCODE, $Exe)
    }
  } finally {
    $ErrorActionPreference = $prevEap
    if ($WorkingDirectory) { Pop-Location }
  }
}

function Find-VisualStudio {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path -LiteralPath $vswhere)) {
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
  if (-not $msbuild -or -not (Test-Path -LiteralPath $msbuild)) {
    throw "MSBuild.exe not found under $vsInstall"
  }
  $vcvars = Join-Path $vsInstall 'VC\Auxiliary\Build\vcvarsall.bat'
  if (-not (Test-Path -LiteralPath $vcvars)) {
    throw "vcvarsall.bat not found at $vcvars"
  }
  $cmake = & $vswhere -path $vsInstall -find 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe' | Select-Object -First 1
  if (-not $cmake -or -not (Test-Path -LiteralPath $cmake)) {
    $cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($cmakeCmd) { $cmake = $cmakeCmd.Source }
  }
  return @{
    InstallPath = $vsInstall
    MSBuild = $msbuild
    VcVarsAll = $vcvars
    CMake = $cmake
  }
}

function Write-VirtioIcdJson {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][string]$LibraryPath,
    [string]$ApiVersion = '1.4.0'
  )
  $obj = [ordered]@{
    file_format_version = '1.0.0'
    ICD = [ordered]@{
      library_path = $LibraryPath
      api_version = $ApiVersion
    }
  }
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  $json = (($obj | ConvertTo-Json -Depth 4) -replace "`r`n", "`n").TrimEnd("`n") + "`n"
  [System.IO.File]::WriteAllText($Path, $json, $utf8NoBom)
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
    Version = $incVerDir.Name
    BinDir = $binVerDir.FullName
    Inf2Cat = Join-Path $binVerDir.FullName 'x86\Inf2Cat.exe'
    SignTool = Join-Path $binVerDir.FullName 'x64\signtool.exe'
    IncludeUm = Join-Path $incVerDir.FullName 'um'
    IncludeShared = Join-Path $incVerDir.FullName 'shared'
    IncludeKm = Join-Path $incVerDir.FullName 'km'
    LibUmRoot = Join-Path $libRoot ($incVerDir.Name + '\um')
    LibKmX64 = Join-Path $libRoot ($incVerDir.Name + '\km\x64')
  }
}

function Test-WdkKmX86Dir {
  param([string]$Path)
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
  foreach ($lib in @('displib.lib', 'BufferOverflowK.lib', 'ntoskrnl.lib')) {
    if (-not (Test-Path -LiteralPath (Join-Path $Path $lib))) { return $false }
  }
  return $true
}

function Resolve-WdkKmdf19Layout {
  param([string]$Root)
  if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return $null }
  # Layout A: staged cache (<root>\include\1.9, <root>\lib\x64\1.9, <root>\lib\x86\1.9)
  $incA = Join-Path $Root 'include'
  $lib64A = Join-Path $Root 'lib\x64'
  $lib86A = Join-Path $Root 'lib\x86'
  if ((Test-Path -LiteralPath (Join-Path $incA '1.9\wdf.h')) -and
      (Test-Path -LiteralPath (Join-Path $lib64A '1.9\wdfldr.lib')) -and
      (Test-Path -LiteralPath (Join-Path $lib64A '1.9\wdfdriverentry.lib')) -and
      (Test-Path -LiteralPath (Join-Path $lib86A '1.9\wdfldr.lib')) -and
      (Test-Path -LiteralPath (Join-Path $lib86A '1.9\wdfdriverentry.lib'))) {
    return @{
      Root = (Resolve-Path -LiteralPath $Root).Path
      IncParent = (Resolve-Path -LiteralPath $incA).Path
      LibX64Parent = (Resolve-Path -LiteralPath $lib64A).Path
      LibX86Parent = (Resolve-Path -LiteralPath $lib86A).Path
    }
  }
  # Layout B: installed Windows Kits 10 (<kitsRoot>\Include\wdf\kmdf\1.9 + <kitsRoot>\Lib\wdf\kmdf\{x64,x86}\1.9)
  $incB = Join-Path $Root 'Include\wdf\kmdf'
  $lib64B = Join-Path $Root 'Lib\wdf\kmdf\x64'
  $lib86B = Join-Path $Root 'Lib\wdf\kmdf\x86'
  if ((Test-Path -LiteralPath (Join-Path $incB '1.9\wdf.h')) -and
      (Test-Path -LiteralPath (Join-Path $lib64B '1.9\wdfldr.lib')) -and
      (Test-Path -LiteralPath (Join-Path $lib64B '1.9\wdfdriverentry.lib')) -and
      (Test-Path -LiteralPath (Join-Path $lib86B '1.9\wdfldr.lib')) -and
      (Test-Path -LiteralPath (Join-Path $lib86B '1.9\wdfdriverentry.lib'))) {
    return @{
      Root = (Resolve-Path -LiteralPath $Root).Path
      IncParent = (Resolve-Path -LiteralPath $incB).Path
      LibX64Parent = (Resolve-Path -LiteralPath $lib64B).Path
      LibX86Parent = (Resolve-Path -LiteralPath $lib86B).Path
    }
  }
  return $null
}

function Resolve-Wdk22621Assets {
  param(
    [string]$ExplicitKmX86,
    [string]$ExplicitKmdf19,
    [string]$WorkDir,
    [switch]$SkipFetch
  )
  $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
  $cacheRoot = Join-Path $WorkDir 'wdk-22621'
  # If ExplicitKmX86 looks like <dir>\km\x86, keep KMDF 1.9 in sibling <dir>\wdf\kmdf so CI cache captures both.
  if ($ExplicitKmX86 -and ($ExplicitKmX86.TrimEnd('\') -match '(?i)^(.+)[\\/]km[\\/]x86$')) {
    $cacheRoot = $Matches[1]
  }
  $cachedKmX86 = Join-Path $cacheRoot 'km\x86'
  $cachedKmdf19 = Join-Path $cacheRoot 'wdf\kmdf'

  $resolvedKmX86 = ''
  foreach ($cand in @($ExplicitKmX86, (Join-Path $kitsRoot 'Lib\10.0.22621.0\km\x86'), $cachedKmX86, (Join-Path $WorkDir 'wdk-22621\km\x86'))) {
    if ($cand -and (Test-WdkKmX86Dir $cand)) {
      $resolvedKmX86 = (Resolve-Path -LiteralPath $cand).Path
      break
    }
  }

  $resolvedKmdf19 = $null
  $kmdfCandidates = @()
  if ($ExplicitKmdf19) { $kmdfCandidates += $ExplicitKmdf19 }
  $kmdfCandidates += @(
    $cachedKmdf19,
    (Join-Path $WorkDir 'wdk-22621\wdf\kmdf'),
    $kitsRoot
  )
  foreach ($cand in $kmdfCandidates) {
    $lay = Resolve-WdkKmdf19Layout $cand
    if ($lay) {
      $resolvedKmdf19 = $lay
      break
    }
  }

  if ($resolvedKmX86 -and $resolvedKmdf19) {
    return @{
      KmX86 = $resolvedKmX86
      Kmdf19 = $resolvedKmdf19
    }
  }

  if ($SkipFetch) {
    $missing = @()
    if (-not $resolvedKmX86) { $missing += 'km\x86 (displib.lib/BufferOverflowK.lib/ntoskrnl.lib)' }
    if (-not $resolvedKmdf19) { $missing += 'wdf\kmdf\1.9 (wdf.h/wdfldr.lib/wdfdriverentry.lib)' }
    throw ("WDK 10.0.22621.0 assets missing ({0}) and -SkipFetch was set. Pass -Wdk22621KmX86 / -Wdk22621Kmdf19." -f ($missing -join ', '))
  }

  Write-Host 'Provisioning WDK 10.0.22621.0 side-by-side assets (km\x86 + KMDF 1.9 headers/libs)...'
  $tmpRoot = Join-Path $WorkDir 'wdk-22621-tmp'
  $layoutDir = Join-Path $tmpRoot 'layout'
  $extractDir = Join-Path $tmpRoot 'extract'
  $setupExe = Join-Path $tmpRoot 'wdksetup-22621.exe'
  if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -Recurse -Force -LiteralPath $tmpRoot }
  New-Item -ItemType Directory -Force -Path $layoutDir, $extractDir, $cachedKmX86, $cachedKmdf19 | Out-Null

  try {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://go.microsoft.com/fwlink/?linkid=2330411' -OutFile $setupExe
    $layoutProc = Start-Process -FilePath $setupExe -ArgumentList "/layout `"$layoutDir`" /quiet /norestart" -Wait -PassThru
    if ($layoutProc.ExitCode -ne 0 -and $layoutProc.ExitCode -ne 3010) {
      throw "WDK 22621 /layout failed with exit code $($layoutProc.ExitCode)"
    }

    $installersDir = Join-Path $layoutDir 'Installers'
    $allMsis = Get-ChildItem -Path $installersDir -Filter '*.msi' -ErrorAction SilentlyContinue
    if (-not $allMsis) {
      $allMsis = Get-ChildItem -Path $layoutDir -Filter '*.msi' -Recurse -ErrorAction SilentlyContinue
    }
    if (-not $allMsis) {
      throw "No MSI files found in WDK 22621 layout under $layoutDir"
    }

    $seenMsis = @{}
    $orderedMsis = New-Object System.Collections.Generic.List[object]
    foreach ($pattern in @('(?i)driver.*framework.*headers.*libs', '(?i)driver.*kit.*headers.*libs', '(?i)(headers|libraries).*x86', '(?i)(headers|libraries)', '.*')) {
      foreach ($msi in ($allMsis | Where-Object { $_.Name -match $pattern })) {
        if ($msi -and -not $seenMsis.ContainsKey($msi.FullName)) {
          $seenMsis[$msi.FullName] = $true
          $orderedMsis.Add($msi)
        }
      }
    }

    foreach ($msi in $orderedMsis) {
      if ($resolvedKmX86 -and $resolvedKmdf19) { break }
      Write-Host ("Extracting WDK 22621 MSI: {0}" -f $msi.Name)
      $msiProc = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/a `"$($msi.FullName)`" /qn TARGETDIR=`"$extractDir`"" -Wait -PassThru
      if ($msiProc.ExitCode -ne 0 -and $msiProc.ExitCode -ne 3010) {
        Write-Host ("  Skipping {0} (msiexec exit {1})" -f $msi.Name, $msiProc.ExitCode)
        continue
      }

      if (-not $resolvedKmX86) {
        $displib = Get-ChildItem -Path $extractDir -Filter 'displib.lib' -Recurse -ErrorAction SilentlyContinue |
          Where-Object { $_.DirectoryName -match '(?i)[\\/]km[\\/]x86$' } |
          Select-Object -First 1
        if ($displib -and (Test-WdkKmX86Dir $displib.DirectoryName)) {
          Copy-Item -Force -Recurse -Path (Join-Path $displib.DirectoryName '*') -Destination $cachedKmX86
          if (Test-WdkKmX86Dir $cachedKmX86) {
            $resolvedKmX86 = (Resolve-Path -LiteralPath $cachedKmX86).Path
          }
        }
      }

      if (-not $resolvedKmdf19) {
        $extKitsRoot = Join-Path $extractDir 'Windows Kits\10'
        $extLay = Resolve-WdkKmdf19Layout $extKitsRoot
        if ($extLay) {
          $dstInc = Join-Path $cachedKmdf19 'include\1.9'
          $dstLib64 = Join-Path $cachedKmdf19 'lib\x64\1.9'
          $dstLib86 = Join-Path $cachedKmdf19 'lib\x86\1.9'
          New-Item -ItemType Directory -Force -Path $dstInc, $dstLib64, $dstLib86 | Out-Null
          Copy-Item -Force -Path (Join-Path $extLay.IncParent '1.9\*') -Destination $dstInc
          Copy-Item -Force -Path (Join-Path $extLay.LibX64Parent '1.9\*') -Destination $dstLib64
          Copy-Item -Force -Path (Join-Path $extLay.LibX86Parent '1.9\*') -Destination $dstLib86
          $resolvedKmdf19 = Resolve-WdkKmdf19Layout $cachedKmdf19
        }
      }
    }

    if (-not $resolvedKmX86) {
      throw "Failed to extract WDK 10.0.22621.0 km\x86 libraries from $layoutDir"
    }
    if (-not $resolvedKmdf19) {
      throw "Failed to extract WDK 10.0.22621.0 KMDF 1.9 headers/libs from $layoutDir"
    }

    return @{
      KmX86 = $resolvedKmX86
      Kmdf19 = $resolvedKmdf19
    }
  } finally {
    if (Test-Path -LiteralPath $tmpRoot) {
      Remove-Item -Recurse -Force -LiteralPath $tmpRoot -ErrorAction SilentlyContinue
    }
  }
}

function Find-WinFspSdkRoot {
  param([string]$SearchRoot)
  if (-not $SearchRoot -or -not (Test-Path -LiteralPath $SearchRoot)) { return '' }
  $hdr = Get-ChildItem -Path $SearchRoot -Filter 'winfsp.h' -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.DirectoryName -match '(?i)[\\/]inc[\\/]winfsp$' } |
    Select-Object -First 1
  if (-not $hdr) { return '' }
  $incDir = Split-Path -Path $hdr.DirectoryName -Parent
  $sdkRoot = Split-Path -Path $incDir -Parent
  if ((Test-Path -LiteralPath (Join-Path $sdkRoot 'lib\winfsp-x64.lib')) -and
      (Test-Path -LiteralPath (Join-Path $sdkRoot 'lib\winfsp-x86.lib'))) {
    return (Resolve-Path -LiteralPath $sdkRoot).Path
  }
  return ''
}

function Resolve-WinFspSdk {
  param(
    [object]$Spec,
    [string]$ExplicitCacheDir,
    [string]$WorkDir,
    [string]$SourceDir,
    [switch]$SkipFetch
  )
  if (-not $Spec) {
    throw 'Missing winfsp_msi entry in Source/vendor/upstream-sources.json'
  }
  $version = [string]$Spec.version
  $filename = [string]$Spec.filename
  $expectedSha = ([string]$Spec.sha256).Trim().ToLowerInvariant()
  $url = [string]$Spec.url

  $cacheDir = if ($ExplicitCacheDir) { $ExplicitCacheDir } else { Join-Path $WorkDir 'winfsp-v2.2' }
  $repoCacheDir = Join-Path $SourceDir 'Build\CI-Win7-Work\winfsp-v2.2'

  $msiPath = ''
  foreach ($cand in @(
    (Join-Path $cacheDir $filename),
    (Join-Path $WorkDir ("winfsp-v2.2\$filename")),
    (Join-Path $repoCacheDir $filename)
  )) {
    if (Test-Path -LiteralPath $cand -PathType Leaf) {
      $actual = (Get-FileHash -LiteralPath $cand -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($actual -ne $expectedSha) {
        throw "Cached WinFsp MSI SHA-256 mismatch at ${cand}: expected $expectedSha, got $actual"
      }
      $msiPath = (Resolve-Path -LiteralPath $cand).Path
      break
    }
  }

  if (-not $msiPath) {
    if ($SkipFetch) {
      throw "Official WinFsp MSI ($filename) not found locally and -SkipFetch was set."
    }
    New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
    $targetMsi = Join-Path $cacheDir $filename
    $partMsi = "$targetMsi.part"
    Write-Host ("Downloading official WinFsp {0} MSI ({1})..." -f $version, $filename)
    try {
      Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $partMsi
      $actual = (Get-FileHash -LiteralPath $partMsi -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($actual -ne $expectedSha) {
        throw "Downloaded WinFsp MSI SHA-256 mismatch: expected $expectedSha, got $actual"
      }
      Move-Item -Force -LiteralPath $partMsi -Destination $targetMsi
      $msiPath = (Resolve-Path -LiteralPath $targetMsi).Path
    } finally {
      if (Test-Path -LiteralPath $partMsi) { Remove-Item -Force -LiteralPath $partMsi -ErrorAction SilentlyContinue }
    }
  }

  # Extract SDK headers & import libs via admin install (msiexec /a) into WorkDir cache
  $sdkExtractDir = Join-Path $WorkDir ("winfsp-sdk-$version")
  $stampPath = Join-Path $sdkExtractDir '.sha256'
  $sdkRoot = ''
  if ((Test-Path -LiteralPath $stampPath) -and ((Get-Content -LiteralPath $stampPath -Raw).Trim().ToLowerInvariant() -eq $expectedSha)) {
    $sdkRoot = Find-WinFspSdkRoot $sdkExtractDir
  }
  if (-not $sdkRoot) {
    if (Test-Path -LiteralPath $sdkExtractDir) { Remove-Item -Recurse -Force -LiteralPath $sdkExtractDir }
    New-Item -ItemType Directory -Force -Path $sdkExtractDir | Out-Null
    Write-Host ("Extracting WinFsp {0} SDK via msiexec /a into {1}..." -f $version, $sdkExtractDir)
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/a `"$msiPath`" /qn TARGETDIR=`"$sdkExtractDir`"" -Wait -PassThru
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
      throw "msiexec /a failed for $msiPath with exit code $($proc.ExitCode)"
    }
    $sdkRoot = Find-WinFspSdkRoot $sdkExtractDir
    if (-not $sdkRoot) {
      throw "Extracted WinFsp MSI under $sdkExtractDir missing inc\winfsp\winfsp.h or lib\winfsp-{x64,x86}.lib"
    }
    Set-Content -LiteralPath $stampPath -Value $expectedSha -Encoding ascii
  }

  return @{
    Version = $version
    Filename = $filename
    Sha256 = $expectedSha
    MsiPath = $msiPath
    SdkRoot = $sdkRoot
  }
}

function Test-YyThunksDir {
  param([string]$Path)
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
  foreach ($rel in @(
    'objs\x86\YY_Thunks_for_WinXP.obj',
    'objs\x64\YY_Thunks_for_WinXP.obj',
    'objs\x86\YY_Thunks_for_Vista.obj',
    'objs\x64\YY_Thunks_for_Vista.obj'
  )) {
    if (-not (Test-Path -LiteralPath (Join-Path $Path $rel))) { return $false }
  }
  return $true
}

function Resolve-YyThunks {
  param(
    [string]$ExplicitPath,
    [string]$WorkDir,
    [string]$SourceDir,
    [switch]$SkipFetch
  )
  $version = 'v1.2.3'
  $expectedSha256 = '4DC68EC8784E0AFED7284E4393AEC672873608161C3A5AE52FAF618875D95B81'
  $downloadUrl = "https://github.com/Chuyu-Team/YY-Thunks/releases/download/$version/YY-Thunks-Objs.zip"
  $cachedDir = Join-Path $WorkDir "yy-thunks-$version"
  $repoCacheDir = Join-Path $SourceDir "Build\CI-Win7-Work\yy-thunks-$version"

  if ($ExplicitPath -and (Test-YyThunksDir $ExplicitPath)) {
    $root = (Resolve-Path -LiteralPath $ExplicitPath).Path
    return @{
      Version = $version
      Root = $root
      XpX86 = (Join-Path $root 'objs\x86\YY_Thunks_for_WinXP.obj')
      XpX64 = (Join-Path $root 'objs\x64\YY_Thunks_for_WinXP.obj')
      VistaX86 = (Join-Path $root 'objs\x86\YY_Thunks_for_Vista.obj')
      VistaX64 = (Join-Path $root 'objs\x64\YY_Thunks_for_Vista.obj')
    }
  }

  if (-not $ExplicitPath) {
    foreach ($cand in @($cachedDir, $repoCacheDir)) {
      if (Test-YyThunksDir $cand) {
        $root = (Resolve-Path -LiteralPath $cand).Path
        return @{
          Version = $version
          Root = $root
          XpX86 = (Join-Path $root 'objs\x86\YY_Thunks_for_WinXP.obj')
          XpX64 = (Join-Path $root 'objs\x64\YY_Thunks_for_WinXP.obj')
          VistaX86 = (Join-Path $root 'objs\x86\YY_Thunks_for_Vista.obj')
          VistaX64 = (Join-Path $root 'objs\x64\YY_Thunks_for_Vista.obj')
        }
      }
    }
  }

  if ($SkipFetch) {
    throw "YY-Thunks $version objects not found and -SkipFetch was set. Pass -YyThunksDir or set YY_THUNKS_DIR."
  }

  # Populate directly into $ExplicitPath when supplied (e.g. CI actions/cache target on cache miss).
  $targetDir = if ($ExplicitPath) { $ExplicitPath } else { $cachedDir }
  Write-Host ("YY-Thunks {0} not found locally; downloading MIT YY-Thunks-Objs.zip into {1}..." -f $version, $targetDir)
  $tmpZip = Join-Path $WorkDir "YY-Thunks-Objs-$version.zip"
  $tmpExtract = Join-Path $WorkDir "yy-thunks-$version-tmp"
  if (Test-Path -LiteralPath $tmpExtract) { Remove-Item -Recurse -Force -LiteralPath $tmpExtract }
  New-Item -ItemType Directory -Force -Path $WorkDir, $tmpExtract | Out-Null

  try {
    Invoke-WebRequest -UseBasicParsing -Uri $downloadUrl -OutFile $tmpZip
    $actualSha256 = (Get-FileHash -LiteralPath $tmpZip -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actualSha256 -ne $expectedSha256) {
      throw "YY-Thunks-Objs.zip SHA-256 mismatch: expected $expectedSha256, got $actualSha256"
    }
    Expand-Archive -LiteralPath $tmpZip -DestinationPath $tmpExtract -Force
    if (-not (Test-YyThunksDir $tmpExtract)) {
      throw "Extracted YY-Thunks archive missing expected objs\x86|x64\YY_Thunks_for_WinXP|Vista.obj"
    }
    if (Test-Path -LiteralPath $targetDir) { Remove-Item -Recurse -Force -LiteralPath $targetDir }
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    Copy-Item -Force -Recurse -Path (Join-Path $tmpExtract '*') -Destination $targetDir
    if (-not (Test-YyThunksDir $targetDir)) {
      throw "Populated YY-Thunks directory failed verification: $targetDir"
    }
    $root = (Resolve-Path -LiteralPath $targetDir).Path
    return @{
      Version = $version
      Root = $root
      XpX86 = (Join-Path $root 'objs\x86\YY_Thunks_for_WinXP.obj')
      XpX64 = (Join-Path $root 'objs\x64\YY_Thunks_for_WinXP.obj')
      VistaX86 = (Join-Path $root 'objs\x86\YY_Thunks_for_Vista.obj')
      VistaX64 = (Join-Path $root 'objs\x64\YY_Thunks_for_Vista.obj')
    }
  } finally {
    if (Test-Path -LiteralPath $tmpZip) { Remove-Item -Force -LiteralPath $tmpZip -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $tmpExtract) { Remove-Item -Recurse -Force -LiteralPath $tmpExtract -ErrorAction SilentlyContinue }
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
      $hasSparse = ($Spec.PSObject.Properties.Name -contains 'sparse_paths') -and $Spec.sparse_paths -and ($Spec.sparse_paths.Count -gt 0)
      if ($hasSparse) {
        Invoke-Checked 'git' @('sparse-checkout', 'init', '--cone') $dest
        Invoke-Checked 'git' (@('sparse-checkout', 'set') + @($Spec.sparse_paths)) $dest
      }
      $prevEapFetch = $ErrorActionPreference
      $fetchRc = 1
      try {
        $ErrorActionPreference = 'Continue'
        & git -C $dest fetch --depth=1 --filter=tree:0 origin $Spec.commit 2>&1 | Out-Host
        $fetchRc = $LASTEXITCODE
      } finally {
        $ErrorActionPreference = $prevEapFetch
      }
      if ($fetchRc -ne 0) {
        if ($Spec.branch) {
          Invoke-Checked 'git' @('fetch', '--depth=1', '--filter=tree:0', 'origin', $Spec.branch) $dest
        }
        Invoke-Checked 'git' @('fetch', 'origin', $Spec.commit) $dest
      }
      Invoke-Checked 'git' @('-c', 'core.autocrlf=input', 'checkout', '--detach', $Spec.commit) $dest
    }
  }
  if (-not (Test-Path -LiteralPath $dest)) {
    throw "Source directory missing: $dest"
  }
  # Reconcile canonical patch even when -SkipFetch is passed so updated patches are never skipped.
  if ($Spec.patch -and (Test-Path (Join-Path $dest '.git'))) {
    $patchPath = Join-Path $RepoRoot ($Spec.patch -replace '/', '\')
    if (-not (Test-Path -LiteralPath $patchPath)) {
      throw "Patch not found: $patchPath"
    }
    # Normalize CRLF -> LF into a temporary patch file if the repo was checked
    # out without .gitattributes LF enforcement, and apply with
    # core.autocrlf=input so both LF-enforced subtrees (mesa/neptune-protocol)
    # and mixed CRLF upstream blobs (viogpu-wddm) match cleanly.
    $applyPatchPath = $patchPath
    $tempPatchPath = ''
    $patchBytes = [IO.File]::ReadAllBytes($patchPath)
    if ([Array]::IndexOf($patchBytes, [byte]0x0D) -ge 0) {
      $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
      $tempPatchPath = Join-Path ([IO.Path]::GetTempPath()) ("vag-patch-{0}-{1}.patch" -f $Name, [Guid]::NewGuid().ToString('N'))
      $normalized = $utf8NoBom.GetString($patchBytes).Replace("`r`n", "`n")
      [IO.File]::WriteAllBytes($tempPatchPath, $utf8NoBom.GetBytes($normalized))
      $applyPatchPath = $tempPatchPath
    }
    try {
      $prevEapPatch = $ErrorActionPreference
      $reverseRc = 1
      try {
        $ErrorActionPreference = 'Continue'
        & git -C $dest -c core.autocrlf=input apply --reverse --check $applyPatchPath 2>&1 | Out-Null
        $reverseRc = $LASTEXITCODE
      } finally {
        $ErrorActionPreference = $prevEapPatch
      }
      if ($reverseRc -ne 0) {
        $prevEapStatus = $ErrorActionPreference
        try {
          $ErrorActionPreference = 'Continue'
          $dirty = & git -C $dest status --porcelain --untracked-files=no 2>&1
        } finally {
          $ErrorActionPreference = $prevEapStatus
        }
        if ($dirty) {
          Write-Host ("Resetting tracked files in {0} before applying updated patch {1}" -f $dest, $Spec.patch)
          Invoke-Checked 'git' @('reset', '-q', 'HEAD') $dest
          Invoke-Checked 'git' @('-c', 'core.autocrlf=input', 'checkout', '--', '.') $dest
        }
        # Remove previously-created untracked files introduced by "new file mode"
        # hunks in the patch so git apply can recreate updated versions cleanly
        # without wiping unrelated build artifacts inside $dest.
        $inNewFile = $false
        foreach ($line in [IO.File]::ReadLines($applyPatchPath)) {
          if ($line.StartsWith('diff --git ')) {
            $inNewFile = $false
          } elseif ($line.StartsWith('new file mode ')) {
            $inNewFile = $true
          } elseif ($inNewFile -and $line.StartsWith('+++ b/')) {
            $rel = $line.Substring(6).Trim()
            if ($rel -and -not $rel.StartsWith('/') -and -not $rel.Contains('..')) {
              $targetPath = Join-Path $dest ($rel -replace '/', '\')
              if (Test-Path -LiteralPath $targetPath -PathType Leaf) {
                Remove-Item -Force -LiteralPath $targetPath
              }
            }
            $inNewFile = $false
          }
        }
        Invoke-Checked 'git' @('-c', 'core.autocrlf=input', 'apply', $applyPatchPath) $dest
      } else {
        Write-Host ("Patch already applied in {0}: {1}" -f $dest, $Spec.patch)
      }
    } finally {
      if ($tempPatchPath -and (Test-Path -LiteralPath $tempPatchPath)) {
        Remove-Item -Force -LiteralPath $tempPatchPath
      }
    }
  }
  return $dest
}

function Invoke-VcCmd {
  param(
    [string]$VcVarsAll,
    [string]$VcArch,
    [hashtable]$Wdk = $null,
    [string]$Body,
    [string]$WrapperPath
  )
  $lines = @(
    '@echo off',
    'setlocal enabledelayedexpansion',
    ('call "{0}" {1} >nul' -f $VcVarsAll, $VcArch),
    'if errorlevel 1 exit /b 1'
  )
  if ($Wdk -and $Wdk.IncludeUm) {
    $lines += ('set "INCLUDE={0};{1};{2};%INCLUDE%"' -f $Wdk.IncludeUm, $Wdk.IncludeShared, $Wdk.IncludeKm)
  }
  $lines += @(
    $Body,
    'exit /b %ERRORLEVEL%'
  )
  Set-Content -LiteralPath $WrapperPath -Value $lines -Encoding ascii
  Invoke-Checked 'cmd.exe' @('/c', $WrapperPath)
}

function Find-Python3 {
  $candidates = New-Object System.Collections.Generic.List[hashtable]
  foreach ($entry in @(
    @{ Exe = 'python'; Prefix = @() },
    @{ Exe = 'python3'; Prefix = @() },
    @{ Exe = 'py'; Prefix = @('-3') }
  )) {
    $candidates.Add($entry)
  }
  $mesonCmd = Get-Command meson -ErrorAction SilentlyContinue
  if ($mesonCmd -and $mesonCmd.Source) {
    $scriptsDir = Split-Path -Parent $mesonCmd.Source
    $venvRoot = Split-Path -Parent $scriptsDir
    foreach ($candPy in @((Join-Path $scriptsDir 'python.exe'), (Join-Path $venvRoot 'python.exe'))) {
      if (Test-Path -LiteralPath $candPy) {
        $candidates.Add(@{ Exe = $candPy; Prefix = @() })
      }
    }
  }
  foreach ($cand in $candidates) {
    $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
    if (-not $cmd) { continue }
    try {
      $probeArgs = @()
      if ($cand.Prefix) { $probeArgs += $cand.Prefix }
      $probeArgs += @('-c', 'import sys; print(sys.version_info[0])')
      $prevEap = $ErrorActionPreference
      $ErrorActionPreference = 'Continue'
      try {
        $ver = & $cmd.Source @probeArgs 2>$null
        $rc = $LASTEXITCODE
      } finally {
        $ErrorActionPreference = $prevEap
      }
      if ($rc -eq 0 -and (($ver -join '').Trim() -eq '3')) {
        return @{
          Exe = $cmd.Source
          Prefix = $cand.Prefix
        }
      }
    } catch {
      continue
    }
  }
  return $null
}

function Verify-Win7PeBinary {
  param(
    [Parameter(Mandatory=$true)][string]$BinaryPath,
    [Parameter(Mandatory=$true)][string]$Role,
    [Parameter(Mandatory=$true)][ValidateSet('x64','x86')][string]$Arch,
    [hashtable]$Python3,
    [string]$PeValidatorScript,
    [string]$VcVarsAll,
    [string]$VcArch,
    [hashtable]$Wdk = $null,
    [string]$WrapperPath,
    [switch]$StrictOsVersion
  )
  if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Missing PE binary for validation: $BinaryPath"
  }
  if ($Python3 -and $PeValidatorScript -and (Test-Path -LiteralPath $PeValidatorScript)) {
    $pyArgs = @()
    if ($Python3.Prefix) { $pyArgs += $Python3.Prefix }
    $pyArgs += @($PeValidatorScript, '--file', $BinaryPath, '--role', $Role, '--arch', $Arch)
    if ($StrictOsVersion) { $pyArgs += '--strict-os-version' }
    Invoke-Checked $Python3.Exe $pyArgs
    return
  }

  # Fail-closed fallback if Python 3 is unexpectedly absent from PATH.
  Write-Warning ("Python 3 not found for {0}; falling back to hardened dumpbin check for {1}" -f $PeValidatorScript, $BinaryPath)
  $impFile = "$WrapperPath.imp"
  $expFile = "$WrapperPath.exp"
  $isUmd = ($Role -eq 'neptune_umd' -or $Role -eq 'neptune_umd_x86')
  if ($Role -eq 'vagvbe_xp_sys') {
    $summaryIdx = $impScanText.IndexOf('Summary', [StringComparison]::OrdinalIgnoreCase)
    $impSection = if ($summaryIdx -ge 0) { $impScanText.Substring(0, $summaryIdx) } else { $impScanText }
    $impModules = @([regex]::Matches($impSection, '(?im)^\s*([A-Za-z0-9._-]+\.(?:dll|sys|exe))\s*$') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    if ($impModules.Count -ne 1 -or $impModules[0] -ine 'VIDEOPRT.SYS') {
      throw "XP miniport import gate FAILED for ${BinaryPath}: expected ONLY VIDEOPRT.SYS, got [$($impModules -join ', ')]`n$impText"
    }
    if ($impSection -match '(?m)^\s+[0-9A-Fa-f]+\s+[^\r\n]*@') {
      throw "XP miniport import gate FAILED for ${BinaryPath}: decorated @stdcall import detected`n$impText"
    }
  }
  if ($isUmd) {
    $script = @"
dumpbin /nologo /imports "$BinaryPath" > "$impFile"
if errorlevel 1 exit /b 1
dumpbin /nologo /exports "$BinaryPath" > "$expFile"
if errorlevel 1 exit /b 1
"@
  } else {
    $script = @"
dumpbin /nologo /imports "$BinaryPath" > "$impFile"
if errorlevel 1 exit /b 1
"@
  }
  Invoke-VcCmd -VcVarsAll $VcVarsAll -VcArch $VcArch -Wdk $Wdk -Body $script -WrapperPath $WrapperPath
  $impText = Get-Content -LiteralPath $impFile -Raw
  $impScanText = ($impText -replace '(?m)^[ \t]*Dump of file\b[^\r\n]*[\r\n]*', '')
  if ($Role -eq 'viogpu3d_modern_sys') {
    $forbiddenPattern = '(?i)(api-ms-win-|ext-ms-win-|VCRUNTIME|UCRTBASE|MSVCP|MSVCR|ExAllocatePool2|ExAllocatePool3|ExAllocatePoolZero|ExAllocatePoolUninitialized|ExFreePool2)'
  } elseif ($Role -eq 'viogpu3d_win8_sys') {
    $forbiddenPattern = '(?i)(api-ms-win-|ext-ms-win-|VCRUNTIME|UCRTBASE|MSVCP|MSVCR|ExAllocatePool2|ExAllocatePool3|ExAllocatePoolZero|ExAllocatePoolUninitialized|ExFreePool2|ExAllocateTimer|ExSetTimer|ExCancelTimer|ExDeleteTimer|MmMapIoSpaceEx|KeQueryUnbiasedInterruptTimePrecise)'
  } else {
    $forbiddenPattern = '(?i)(api-ms-win-|ext-ms-win-|VCRUNTIME|UCRTBASE|MSVCP|MSVCR|CONCRT|VCCORLIB|OneCore|mincore|WindowsApp|WakeByAddress|WaitOnAddress|GetSystemTimePreciseAsFileTime|GetCurrentThreadStackLimits|DiscardVirtualMemory|OfferVirtualMemory|ReclaimVirtualMemory|VirtualAlloc2|VirtualAllocFromApp|CreateFile2|SetThreadDescription|GetThreadDescription|AddDllDirectory|RemoveDllDirectory|SetDefaultDllDirectories|LoadPackagedLibrary|PrefetchVirtualMemory|SetProcessMitigationPolicy|GetProcessMitigationPolicy|GetDpiForWindow|GetDpiForSystem|SetProcessDpiAwareness|ExAllocatePool2|ExAllocatePool3|ExAllocatePoolZero|ExAllocatePoolUninitialized|ExFreePool2|ExAllocateTimer|ExSetTimer|ExCancelTimer|ExDeleteTimer|MmMapIoSpaceEx|KeQueryUnbiasedInterruptTimePrecise)'
  }
  if ($impScanText -match $forbiddenPattern) {
    throw "Forbidden import detected in $BinaryPath (role=$Role, arch=$Arch): matched '$($Matches[0])'`n$impText"
  }
  if ($Role -eq 'vagvbe_xp_sys') {
    $summaryIdx = $impScanText.IndexOf('Summary', [StringComparison]::OrdinalIgnoreCase)
    $impSection = if ($summaryIdx -ge 0) { $impScanText.Substring(0, $summaryIdx) } else { $impScanText }
    $impModules = @([regex]::Matches($impSection, '(?im)^\s*([A-Za-z0-9._-]+\.(?:dll|sys|exe))\s*$') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    if ($impModules.Count -ne 1 -or $impModules[0] -ine 'VIDEOPRT.SYS') {
      throw "XP miniport import gate FAILED for ${BinaryPath}: expected ONLY VIDEOPRT.SYS, got [$($impModules -join ', ')]`n$impText"
    }
    if ($impSection -match '(?m)^\s+[0-9A-Fa-f]+\s+[^\r\n]*@') {
      throw "XP miniport import gate FAILED for ${BinaryPath}: decorated @stdcall import detected`n$impText"
    }
  }
  if ($isUmd) {
    $expText = Get-Content -LiteralPath $expFile -Raw
    foreach ($sym in @('OpenAdapter', 'OpenAdapter10', 'OpenAdapter10_2', 'OpenAdapter12')) {
      if ($expText -notmatch "\b$sym\b") {
        throw "Missing export '$sym' in $BinaryPath`n$expText"
      }
    }
  }
}

function Verify-LegacyPeBinary {
  param(
    [string]$VcVarsAll,
    [string]$VcArch,
    [hashtable]$Wdk = $null,
    [string]$BinaryPath,
    [string]$WrapperPath,
    [ValidateSet('XP', 'Vista', 'Win7')][string]$TargetOS = 'XP',
    [ValidateSet('x86', 'x64')][string]$Arch = 'x64',
    [string]$YyThunksRoot = '',
    [switch]$AllowDelayGdiPlus
  )
  $hdrFile = "$WrapperPath.hdr"
  $impFile = "$WrapperPath.imp"
  $script = @"
dumpbin /nologo /headers "$BinaryPath" > "$hdrFile"
if errorlevel 1 exit /b 1
dumpbin /nologo /imports "$BinaryPath" > "$impFile"
if errorlevel 1 exit /b 1
"@
  Invoke-VcCmd -VcVarsAll $VcVarsAll -VcArch $VcArch -Wdk $Wdk -Body $script -WrapperPath $WrapperPath
  $hdrText = Get-Content -LiteralPath $hdrFile -Raw
  $impText = Get-Content -LiteralPath $impFile -Raw

  # 1. Verify exact PE OS/Subsystem versions for XP/Vista/Win7 loader compatibility
  $expectedVer = switch ($TargetOS) {
    'XP'    { if ($Arch -eq 'x86') { '5.01' } else { '5.02' } }
    'Vista' { '6.00' }
    'Win7'  { '6.01' }
  }
  $osVerMatch = [regex]::Match($hdrText, '([0-9]+\.[0-9]+)\s+operating system version')
  $subVerMatch = [regex]::Match($hdrText, '([0-9]+\.[0-9]+)\s+subsystem version')
  $osVer = if ($osVerMatch.Success) { $osVerMatch.Groups[1].Value } else { '<missing>' }
  $subVer = if ($subVerMatch.Success) { $subVerMatch.Groups[1].Value } else { '<missing>' }
  if ($osVer -ne $expectedVer -or $subVer -ne $expectedVer) {
    throw "PE version gate FAILED for ${BinaryPath}: expected OS/Subsystem=$expectedVer ($TargetOS/$Arch), got OS=$osVer SubSys=$subVer"
  }

  # 2. Split regular static imports vs delay-load imports
  $impScanText = ($impText -replace '(?m)^[ \t]*Dump of file\b[^\r\n]*[\r\n]*', '')
  $delayIdx = $impScanText.IndexOf('delay load imports', [StringComparison]::OrdinalIgnoreCase)
  $summaryIdx = $impScanText.IndexOf('Summary', [StringComparison]::OrdinalIgnoreCase)
  $staticSection = if ($delayIdx -ge 0) { $impScanText.Substring(0, $delayIdx) } elseif ($summaryIdx -ge 0) { $impScanText.Substring(0, $summaryIdx) } else { $impScanText }
  $delaySection = if ($delayIdx -ge 0) {
    if ($summaryIdx -gt $delayIdx) { $impScanText.Substring($delayIdx, $summaryIdx - $delayIdx) } else { $impScanText.Substring($delayIdx) }
  } else { '' }

  # 3. Forbid dynamic CRT / API-sets everywhere (static or delay-load)
  if ($impScanText -match '(?i)(api-ms-win-|ext-ms-win-|VCRUNTIME|UCRTBASE|MSVCP|MSVCR)') {
    throw "Forbidden dynamic CRT or API-set dependency detected in $BinaryPath`n$impText"
  }

  $staticDlls = @([regex]::Matches($staticSection, '(?im)^\s*([A-Za-z0-9._-]+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
  $delayDlls = @([regex]::Matches($delaySection, '(?im)^\s*([A-Za-z0-9._-]+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)

  # 4. Target-OS forbidden static import symbol gate
  $forbiddenSymbols = @()
  if ($TargetOS -eq 'XP') {
    $forbiddenSymbols = @(
      'TryAcquireSRWLockExclusive', 'TryAcquireSRWLockShared',
      'AcquireSRWLockExclusive', 'AcquireSRWLockShared', 'InitializeSRWLock',
      'SleepConditionVariableSRW', 'WakeConditionVariable', 'WakeAllConditionVariable',
      'InitializeCriticalSectionEx', 'InitOnceExecuteOnce',
      'GetTickCount64', 'LCMapStringEx', 'CompareStringEx', 'LocaleNameToLCID',
      'GetLocaleInfoEx', 'GetSystemTimePreciseAsFileTime',
      'InetNtopW', 'InetPtonW', 'AddClipboardFormatListener', 'RemoveClipboardFormatListener',
      'CancelIoEx', 'CreateSymbolicLinkW', 'QueryFullProcessImageNameW'
    )
    if ($Arch -eq 'x86') {
      # XP x86 (5.01) lacks Fls* and GetSystemFirmwareTable; XP x64 / Server 2003 (5.02) exports them natively.
      $forbiddenSymbols += @('FlsAlloc', 'FlsGetValue', 'FlsSetValue', 'FlsFree', 'GetSystemFirmwareTable')
    }
    if ($staticDlls | Where-Object { $_ -ieq 'gdiplus.dll' }) {
      throw "PE import gate FAILED for ${BinaryPath}: static gdiplus.dll import fails on XP SP3 without WinSxS delay-load; use /DELAYLOAD:gdiplus.dll"
    }
    if ((-not $AllowDelayGdiPlus) -and ($delayDlls | Where-Object { $_ -ieq 'gdiplus.dll' })) {
      throw "PE import gate FAILED for ${BinaryPath}: unexpected delay-load gdiplus.dll"
    }
  } elseif ($TargetOS -eq 'Vista') {
    $forbiddenSymbols = @(
      'SetDisplayConfig', 'QueryDisplayConfig', 'GetDisplayConfigBufferSizes', 'DisplayConfigGetDeviceInfo',
      'TryAcquireSRWLockExclusive', 'TryAcquireSRWLockShared',
      'GetSystemTimePreciseAsFileTime', 'K32EnumProcesses', 'SetThreadGroupAffinity'
    )
  } elseif ($TargetOS -eq 'Win7') {
    $forbiddenSymbols = @(
      'CM_Register_Notification', 'CM_Unregister_Notification',
      'WaitOnAddress', 'WakeByAddressSingle', 'WakeByAddressAll',
      'GetSystemTimePreciseAsFileTime', 'CreateFile2', 'CopyFile2'
    )
  }

  $badHits = @()
  foreach ($sym in $forbiddenSymbols) {
    if ($staticSection -match "(?m)\b$([regex]::Escape($sym))\b") {
      $badHits += $sym
    }
  }
  if ($badHits.Count -gt 0) {
    throw "PE symbol gate FAILED for ${BinaryPath} (TargetOS=$TargetOS/$Arch): forbidden static imports detected: $($badHits -join ', ')"
  }

  # 5. Full OS export-table allowlist audit using YY-Thunks Config\<arch>\<ver>.txt when present
  $checkedCount = 0
  if ($YyThunksRoot) {
    $cfgName = switch ($TargetOS) {
      'XP'    { if ($Arch -eq 'x86') { '5.1.2600.txt' } else { '5.2.3790.txt' } }
      'Vista' { '6.0.6000.txt' }
      'Win7'  { '6.1.7600.txt' }
    }
    $cfgPath = Join-Path $YyThunksRoot "Config\$Arch\$cfgName"
    if (Test-Path -LiteralPath $cfgPath) {
      $exportsByDll = @{}
      $curSection = ''
      foreach ($line in [IO.File]::ReadLines($cfgPath)) {
        $t = $line.Trim()
        if ($t.StartsWith('[') -and $t.EndsWith(']')) {
          $curSection = $t.Substring(1, $t.Length - 2).ToLowerInvariant()
          if (-not $exportsByDll.ContainsKey($curSection)) {
            $exportsByDll[$curSection] = New-Object 'System.Collections.Generic.HashSet[string]'
          }
        } elseif ($curSection -and $t.Contains('=')) {
          $parts = $t.Split('=', 2)
          [void]$exportsByDll[$curSection].Add($parts[1].Trim())
          [void]$exportsByDll[$curSection].Add(('Ordinal ' + $parts[0].Trim()))
        }
      }
      $curDll = ''
      $missingExports = New-Object 'System.Collections.Generic.List[string]'
      foreach ($line in ($staticSection -split "`r?`n")) {
        if ($line -match '^\s+([A-Za-z0-9._-]+\.dll)\s*$') {
          $curDll = $Matches[1].ToLowerInvariant()
          continue
        }
        if (-not $curDll) { continue }
        $symKey = ''
        if ($line -match '^\s+Ordinal\s+(\d+)\s*$') {
          $symKey = 'Ordinal ' + $Matches[1]
        } elseif ($line -match '^\s+[0-9A-Fa-f]+\s+([A-Za-z0-9_@?$]+)\s*$') {
          $symKey = $Matches[1]
        }
        if ($symKey) {
          $checkedCount++
          if (-not $exportsByDll.ContainsKey($curDll) -or -not $exportsByDll[$curDll].Contains($symKey)) {
            $missingExports.Add("${curDll}!${symKey}")
          }
        }
      }
      if ($missingExports.Count -gt 0) {
        throw "PE OS-export audit FAILED for ${BinaryPath} against ${cfgName}: missing $($missingExports -join ', ')"
      }
    }
  }

  $binName = Split-Path -Leaf $BinaryPath
  $delayDesc = if ($delayDlls.Count -gt 0) { $delayDlls -join ', ' } else { 'none' }
  Write-Host ("[PE-GATE PASS] {0} | arch={1} target={2} | OS={3} SubSys={4} | imports_verified={5} | static=[{6}] | delay=[{7}]" -f $binName, $Arch, $TargetOS, $osVer, $subVer, $checkedCount, ($staticDlls -join ', '), $delayDesc)
}

function Verify-KmdExactVersion {
  param(
    [string]$VcVarsAll,
    [string]$VcArch,
    [hashtable]$Wdk,
    [string]$SysPath,
    [string]$WrapperPath,
    [ValidateSet('Vista', 'Win7', 'Win8', 'Modern')][string]$Track = 'Win7',
    [ValidateSet('x86', 'x64')][string]$Arch = 'x64'
  )
  $hdrFile = "$WrapperPath.hdr"
  $script = @"
dumpbin /nologo /headers "$SysPath" > "$hdrFile"
if errorlevel 1 exit /b 1
"@
  Invoke-VcCmd -VcVarsAll $VcVarsAll -VcArch $VcArch -Wdk $Wdk -Body $script -WrapperPath $WrapperPath
  $hdrText = Get-Content -LiteralPath $hdrFile -Raw

  $expectedVer = switch ($Track) {
    'Vista'  { '6.00' }
    'Win7'   { '6.01' }
    'Win8'   { '6.02' }
    'Modern' { '10.00' }
  }
  $osVerMatch = [regex]::Match($hdrText, '([0-9]+\.[0-9]+)\s+operating system version')
  $subVerMatch = [regex]::Match($hdrText, '([0-9]+\.[0-9]+)\s+subsystem version')
  $osVer = if ($osVerMatch.Success) { $osVerMatch.Groups[1].Value } else { '<missing>' }
  $subVer = if ($subVerMatch.Success) { $subVerMatch.Groups[1].Value } else { '<missing>' }
  if ($osVer -ne $expectedVer -or $subVer -ne $expectedVer) {
    throw "KMD PE version gate FAILED for ${SysPath} ($Track/$Arch): expected exact OS/Subsystem=$expectedVer, got OS=$osVer SubSys=$subVer"
  }
  Write-Host ("[KMD-GATE PASS] {0} | track={1} arch={2} | OS={3} SubSys={4}" -f (Split-Path -Leaf $SysPath), $Track, $Arch, $osVer, $subVer)
}

function Resolve-SigningContext {
  param(
    [string]$PfxPath,
    [string]$PfxPassword,
    [string]$CertThumbprint
  )
  if ($PfxPath) {
    $pfxInfo = Assert-Win7DriverPfxFile -PfxPath $PfxPath -PfxPassword $PfxPassword
    Write-Host ("Validated signing PFX: {0} (mode={1}, sha1={2})" -f $pfxInfo.Subject, $pfxInfo.Mode, $pfxInfo.Thumbprint)
    return @{
      Mode = 'pfx'
      PfxPath = $PfxPath
      PfxPassword = $PfxPassword
      Thumbprint = $pfxInfo.Thumbprint
      Subject = $pfxInfo.Subject
      CertMode = $pfxInfo.Mode
      ChainCertBase64 = $pfxInfo.ChainCertBase64
    }
  }
  if ($CertThumbprint) {
    $normThumb = ($CertThumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
      Where-Object { $_.Thumbprint -eq $normThumb } | Select-Object -First 1
    if (-not $cert) {
      throw "Certificate with thumbprint $normThumb not found in Cert:\CurrentUser\My"
    }
    $storePool = Get-Win7StoreChainPool
    $info = Assert-Win7DriverSigningCertificate -Certificate $cert -AdditionalCertificates $storePool -RequirePrivateKey -Context "Cert:\CurrentUser\My\$normThumb"
    Write-Host ("Validated signing cert: {0} (mode={1}, sha1={2})" -f $cert.Subject, $info.Mode, $cert.Thumbprint)
    return @{
      Mode = 'sha1'
      Thumbprint = $cert.Thumbprint
      Subject = $cert.Subject
      CertMode = $info.Mode
      ChainCertBase64 = $info.ChainCertBase64
    }
  }

  $storePool = Get-Win7StoreChainPool
  $wdkCandidates = @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -match 'WDKTestCert' })
  foreach ($cand in $wdkCandidates) {
    $check = Test-Win7DriverSigningCertificate -Certificate $cand -AdditionalCertificates $storePool -RequirePrivateKey
    if ($check.Valid) {
      foreach ($w in $check.Warnings) { Write-Warning $w }
      Write-Host ("Using validated WDK test cert: {0} (sha1={1})" -f $cand.Subject, $cand.Thumbprint)
      return @{
        Mode = 'sha1'
        Thumbprint = $cand.Thumbprint
        Subject = $cand.Subject
        CertMode = $check.Mode
        ChainCertBase64 = $check.ChainCertBase64
      }
    }
    Write-Warning ("Skipping invalid/expired WDK test cert {0} ({1}): {2}" -f $cand.Subject, $cand.Thumbprint, ($check.Errors -join '; '))
  }

  $selfCandidates = @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq 'CN=Virtual Aero Glass Test Signing' })
  foreach ($cand in $selfCandidates) {
    $check = Test-Win7DriverSigningCertificate -Certificate $cand -AdditionalCertificates $storePool -RequirePrivateKey
    if ($check.Valid) {
      foreach ($w in $check.Warnings) { Write-Warning $w }
      Write-Host ("Reusing validated self-signed test cert: {0} (sha1={1})" -f $cand.Subject, $cand.Thumbprint)
      return @{
        Mode = 'sha1'
        Thumbprint = $cand.Thumbprint
        Subject = $cand.Subject
        CertMode = $check.Mode
        ChainCertBase64 = $check.ChainCertBase64
      }
    }
    Write-Warning ("Skipping invalid/expired self-signed cert {0} ({1}): {2}" -f $cand.Subject, $cand.Thumbprint, ($check.Errors -join '; '))
  }

  $selfCert = New-Win7TestSigningCertificate -Subject 'CN=Virtual Aero Glass Test Signing'
  Write-Host ("Created and validated Win7 test signing cert: {0} (sha1={1})" -f $selfCert.Subject, $selfCert.Thumbprint)
  return @{
    Mode = 'sha1'
    Thumbprint = $selfCert.Thumbprint
    Subject = $selfCert.Subject
    CertMode = 'self-signed'
    ChainCertBase64 = @()
  }
}

function Sign-PeBinarySha1 {
  param(
    [hashtable]$Wdk,
    [hashtable]$SignContext,
    [string]$PePath
  )
  if (-not (Test-Path -LiteralPath $PePath)) {
    throw "PE binary not found for SHA-1 signing: $PePath"
  }
  if ($SignContext.Mode -eq 'pfx') {
    $baseArgs = @('sign', '/f', $SignContext.PfxPath)
    if ($SignContext.PfxPassword) { $baseArgs += @('/p', $SignContext.PfxPassword) }
    Invoke-Checked $Wdk.SignTool ($baseArgs + @('/fd', 'sha1', $PePath))
  } else {
    Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $SignContext.Thumbprint, '/fd', 'sha1', $PePath)
  }
  $sig = Get-AuthenticodeSignature -LiteralPath $PePath
  if (-not $sig -or -not $sig.SignerCertificate) {
    throw "PE SHA-1 signature verification failed for $PePath"
  }
  if ($sig.Status -eq 'HashMismatch' -or $sig.Status -eq 'NotSigned') {
    throw "PE SHA-1 signature verification failed for ${PePath}: Status=$($sig.Status) ($($sig.StatusMessage))"
  }
  return $sig
}

function Sign-PeBinaryDual {
  param(
    [hashtable]$Wdk,
    [hashtable]$SignContext,
    [string]$PePath
  )
  if (-not (Test-Path -LiteralPath $PePath)) {
    throw "PE binary not found for dual signing: $PePath"
  }
  if ($SignContext.Mode -eq 'pfx') {
    $baseArgs = @('sign', '/f', $SignContext.PfxPath)
    if ($SignContext.PfxPassword) { $baseArgs += @('/p', $SignContext.PfxPassword) }
    Invoke-Checked $Wdk.SignTool ($baseArgs + @('/fd', 'sha1', $PePath))
    Invoke-Checked $Wdk.SignTool ($baseArgs + @('/as', '/fd', 'sha256', $PePath))
  } else {
    Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $SignContext.Thumbprint, '/fd', 'sha1', $PePath)
    Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $SignContext.Thumbprint, '/as', '/fd', 'sha256', $PePath)
  }
  $sig = Get-AuthenticodeSignature -LiteralPath $PePath
  if (-not $sig -or -not $sig.SignerCertificate) {
    throw "PE dual-signature verification failed for $PePath"
  }
  if ($sig.Status -eq 'HashMismatch' -or $sig.Status -eq 'NotSigned') {
    throw "PE dual-signature verification failed for ${PePath}: Status=$($sig.Status) ($($sig.StatusMessage))"
  }
  return $sig
}

function Sign-CatalogFile {
  param(
    [hashtable]$Wdk,
    [hashtable]$SignContext,
    [string]$CatPath,
    [ValidateSet('sha1', 'sha256')][string]$DigestAlg = 'sha1'
  )
  if (-not (Test-Path -LiteralPath $CatPath)) {
    throw "Catalog file not found: $CatPath"
  }
  try {
    if ($SignContext.Mode -eq 'pfx') {
      $signArgs = @('sign', '/f', $SignContext.PfxPath)
      if ($SignContext.PfxPassword) { $signArgs += @('/p', $SignContext.PfxPassword) }
      $signArgs += @('/fd', $DigestAlg, $CatPath)
      Invoke-Checked $Wdk.SignTool $signArgs
    } else {
      Invoke-Checked $Wdk.SignTool @('sign', '/sha1', $SignContext.Thumbprint, '/fd', $DigestAlg, $CatPath)
    }

    if ($SignContext.ContainsKey('ChainCertBase64') -and $SignContext.ChainCertBase64 -and $SignContext.ChainCertBase64.Count -gt 0) {
      # signtool omits untrusted self-signed Root CAs (SIGNER_CERT_POLICY_CHAIN_NO_ROOT);
      # append missing chain CA certs directly into the CMS SignedData certificate bag.
      $addedCount = Add-Win7CatalogChainCertificates -CatPath $CatPath -ChainCertBase64 $SignContext.ChainCertBase64
      if ($addedCount -gt 0) {
        Write-Host ("Embedded {0} CA certificate(s) into {1}" -f $addedCount, $CatPath)
      }
    }

    $verified = Assert-Win7CatalogSignature -CatPath $CatPath -ExpectedDigestAlg $DigestAlg
    Write-Host ("Verified catalog signature: {0} (digest={1}, mode={2}, sha1={3})" -f $CatPath, $DigestAlg, $verified.Mode, $verified.Thumbprint)
    return $verified
  } catch {
    if (Test-Path -LiteralPath $CatPath) {
      Remove-Item -LiteralPath $CatPath -Force -ErrorAction SilentlyContinue
    }
    throw
  }
}

$HostArch = $env:PROCESSOR_ARCHITECTURE
$regArch = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction SilentlyContinue).PROCESSOR_ARCHITECTURE
if ($regArch) { $HostArch = $regArch }
$IsArm64Host = ($HostArch -eq 'ARM64')

# Fail fast on invalid explicit signing PFX/thumbprint before spending minutes compiling.
$PrevalidatedSignContext = $null
if (-not $ToolsOnly -and ($PfxPath -or $CertThumbprint)) {
  $PrevalidatedSignContext = Resolve-SigningContext -PfxPath $PfxPath -PfxPassword $PfxPassword -CertThumbprint $CertThumbprint
}

$VcX64 = if ($IsArm64Host) { 'arm64_amd64' } else { 'x64' }
$VcX86 = if ($IsArm64Host) { 'arm64_x86' } else { 'x86' }

$VS = Find-VisualStudio
$Wdk = $null
if ($ToolsOnly) {
  try { $Wdk = Find-Wdk } catch { Write-Host "WDK optional in -ToolsOnly mode: $($_.Exception.Message)" }
} else {
  $Wdk = Find-Wdk
}
$Python3 = Find-Python3
Write-Host ("VS: {0}" -f $VS.InstallPath)
if ($Wdk) {
  Write-Host ("WDK: {0} (Version: {1}, Include: {2})" -f $Wdk.BinDir, $Wdk.Version, $Wdk.IncludeUm)
}
Write-Host ("Python3: {0}" -f $(if ($Python3) { $Python3.Exe } else { '<not found; dumpbin fallback>' }))

$SrcRoot = Join-Path $WorkDir 'src'
$BuildRoot = Join-Path $WorkDir 'build'
New-Item -ItemType Directory -Force -Path $SrcRoot, $BuildRoot, $OutDir | Out-Null

$YyThunks = Resolve-YyThunks -ExplicitPath $YyThunksDir -WorkDir $WorkDir -SourceDir $SourceDir -SkipFetch:$SkipFetch
Write-Host ("YY-Thunks {0}: {1}" -f $YyThunks.Version, $YyThunks.Root)

if (-not $ToolsOnly) {
$Wdk22621Assets = Resolve-Wdk22621Assets -ExplicitKmX86 $Wdk22621KmX86 -ExplicitKmdf19 $Wdk22621Kmdf19 -WorkDir $WorkDir -SkipFetch:$SkipFetch
$ResolvedWdkKmX86 = $Wdk22621Assets.KmX86
$ResolvedKmdf19 = $Wdk22621Assets.Kmdf19
Write-Host ("WDK 22621 km\x86: {0}" -f $ResolvedWdkKmX86)
Write-Host ("WDK 22621 KMDF 1.9: inc={0}\1.9 lib64={1}\1.9 lib86={2}\1.9" -f $ResolvedKmdf19.IncParent, $ResolvedKmdf19.LibX64Parent, $ResolvedKmdf19.LibX86Parent)

$WinFsp = Resolve-WinFspSdk -Spec $Manifest.winfsp_msi -ExplicitCacheDir $WinFspCacheDir -WorkDir $WorkDir -SourceDir $SourceDir -SkipFetch:$SkipFetch
Write-Host ("WinFsp {0}: msi={1} sdk={2}" -f $WinFsp.Version, $WinFsp.MsiPath, $WinFsp.SdkRoot)

# 1f. Build VirtIO-FS KMDF 1.9 kernel driver (viofs.sys x64/x86) & resident service (virtiofs.exe x64/x86)
$KvmDriversDir = Ensure-PatchedRepo -Name 'kvm-guest-drivers-windows' -Spec $Manifest.kvm_guest_drivers -SrcRoot $SrcRoot
$WdkKmX86Clean = $ResolvedWdkKmX86.TrimEnd('\')
$KmdfIncClean = $ResolvedKmdf19.IncParent.TrimEnd('\')
$KmdfLib64Clean = $ResolvedKmdf19.LibX64Parent.TrimEnd('\')
$KmdfLib86Clean = $ResolvedKmdf19.LibX86Parent.TrimEnd('\')
$BufOverflow64 = Join-Path $Wdk.LibKmX64 'BufferOverflowK.lib'
if (-not (Test-Path -LiteralPath $BufOverflow64)) {
  $BufOverflow64 = Join-Path $Wdk.LibKmX64 'BufferOverflowFastFailK.lib'
}

$VioFsX64Wrapper = Join-Path $BuildRoot 'build-viofs-x64.cmd'
$VioFsX64Lines = @(
  '@echo off',
  'setlocal',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=x64 /p:TargetPlatformVersion_CO={2} /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'VirtIO\VirtioLib.vcxproj'), $Wdk.Version),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=x64 /p:TargetPlatformVersion_CO={2} /p:UnknownKmdfVersion=false /p:KMDF_VERSION_MAJOR=1 /p:KMDF_VERSION_MINOR=9 /p:KMDF_VERSION_MAJOR_STRING=01 /p:KMDF_VERSION_MINOR_STRING=009 /p:KMDF_VER_PATH=1.9 /p:KMDF_INC_PATH="{3}\\" /p:KMDF_LIB_PATH="{4}\\" /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'VirtIO\WDF\VirtioLib-WDF.vcxproj'), $Wdk.Version, $KmdfIncClean, $KmdfLib64Clean),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=x64 /p:_BUILD_MINOR_VERSION_={6} /p:TargetPlatformVersion_CO={2} /p:SkipPackageVerification=true /p:ApiValidator_Enable=false /p:UnknownKmdfVersion=false /p:KMDF_VERSION_MAJOR=1 /p:KMDF_VERSION_MINOR=9 /p:KMDF_VERSION_MAJOR_STRING=01 /p:KMDF_VERSION_MINOR_STRING=009 /p:KMDF_VER_PATH=1.9 /p:KMDF_INC_PATH="{3}\\" /p:KMDF_LIB_PATH="{4}\\" /p:KernelBufferOverflowLib="{5}" /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'viofs\pci\viofs.vcxproj'), $Wdk.Version, $KmdfIncClean, $KmdfLib64Clean, $BufOverflow64, $Minor),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=x64 /p:WinFspDir="{2}" /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'viofs\svc\virtiofs.vcxproj'), $WinFsp.SdkRoot),
  'exit /b %ERRORLEVEL%'
)
Set-Content -LiteralPath $VioFsX64Wrapper -Value $VioFsX64Lines -Encoding ascii
Invoke-Checked 'cmd.exe' @('/c', $VioFsX64Wrapper)

$VioFsSys64 = Join-Path $KvmDriversDir 'viofs\pci\x64\Win10Release\viofs.sys'
$VirtioFsBuilt64 = Join-Path $KvmDriversDir 'viofs\svc\x64\Win10Release\virtiofs.exe'
foreach ($f in @($VioFsSys64, $VirtioFsBuilt64)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing x64 VirtIO-FS build artifact: $f" }
}
Verify-Win7PeBinary -BinaryPath $VioFsSys64 -Role 'viofs_sys' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-viofs-sys-x64.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $VioFsSys64 -WrapperPath (Join-Path $BuildRoot 'verify-viofs-ver-x64.cmd') -Track 'Win7' -Arch 'x64'
Verify-Win7PeBinary -BinaryPath $VirtioFsBuilt64 -Role 'virtiofs_svc_x64' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-virtiofs-svc-x64.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $VirtioFsBuilt64 -WrapperPath (Join-Path $BuildRoot 'verify-virtiofs-legacy-x64.cmd') -TargetOS 'Win7' -Arch 'x64' -YyThunksRoot $YyThunks.Root

$VioFsX86Wrapper = Join-Path $BuildRoot 'build-viofs-x86.cmd'
$VioFsX86Lines = @(
  '@echo off',
  'setlocal',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:TargetPlatformVersion_CO={2} /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'VirtIO\VirtioLib.vcxproj'), $Wdk.Version),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:TargetPlatformVersion_CO={2} /p:UnknownKmdfVersion=false /p:KMDF_VERSION_MAJOR=1 /p:KMDF_VERSION_MINOR=9 /p:KMDF_VERSION_MAJOR_STRING=01 /p:KMDF_VERSION_MINOR_STRING=009 /p:KMDF_VER_PATH=1.9 /p:KMDF_INC_PATH="{3}\\" /p:KMDF_LIB_PATH="{4}\\" /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'VirtIO\WDF\VirtioLib-WDF.vcxproj'), $Wdk.Version, $KmdfIncClean, $KmdfLib86Clean),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:_BUILD_MINOR_VERSION_={6} /p:TargetPlatformVersion_CO={2} /p:SkipPackageVerification=true /p:ApiValidator_Enable=false /p:UnknownKmdfVersion=false /p:KMDF_VERSION_MAJOR=1 /p:KMDF_VERSION_MINOR=9 /p:KMDF_VERSION_MAJOR_STRING=01 /p:KMDF_VERSION_MINOR_STRING=009 /p:KMDF_VER_PATH=1.9 /p:KMDF_INC_PATH="{3}\\" /p:KMDF_LIB_PATH="{4}\\" /p:DDK_LIB_PATH="{5}\\" /p:KM_LIB_PATH="{5}" /p:KernelBufferOverflowLib="{5}\BufferOverflowK.lib" /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'viofs\pci\viofs.vcxproj'), $Wdk.Version, $KmdfIncClean, $KmdfLib86Clean, $WdkKmX86Clean, $Minor),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:WinFspDir="{2}" /v:m /nologo' -f $VS.MSBuild, (Join-Path $KvmDriversDir 'viofs\svc\virtiofs.vcxproj'), $WinFsp.SdkRoot),
  'exit /b %ERRORLEVEL%'
)
Set-Content -LiteralPath $VioFsX86Wrapper -Value $VioFsX86Lines -Encoding ascii
Invoke-Checked 'cmd.exe' @('/c', $VioFsX86Wrapper)

$VioFsSys86 = Join-Path $KvmDriversDir 'viofs\pci\Win32\Win10Release\viofs.sys'
$VirtioFsBuilt86 = Join-Path $KvmDriversDir 'viofs\svc\Win32\Win10Release\virtiofs.exe'
foreach ($f in @($VioFsSys86, $VirtioFsBuilt86)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing x86 VirtIO-FS build artifact: $f" }
}
Verify-Win7PeBinary -BinaryPath $VioFsSys86 -Role 'viofs_sys' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-viofs-sys-x86.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $VioFsSys86 -WrapperPath (Join-Path $BuildRoot 'verify-viofs-ver-x86.cmd') -Track 'Win7' -Arch 'x86'
Verify-Win7PeBinary -BinaryPath $VirtioFsBuilt86 -Role 'virtiofs_svc_x86' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-virtiofs-svc-x86.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $VirtioFsBuilt86 -WrapperPath (Join-Path $BuildRoot 'verify-virtiofs-legacy-x86.cmd') -TargetOS 'Win7' -Arch 'x86' -YyThunksRoot $YyThunks.Root

$VirtioFsOutDir = Join-Path $OutDir 'virtiofs'
$RedistOutDir = Join-Path $OutDir 'redist'
New-Item -ItemType Directory -Force -Path $VirtioFsOutDir, $RedistOutDir | Out-Null
$VirtioFsExe64 = Join-Path $VirtioFsOutDir 'virtiofs.exe'
$VirtioFsExe86 = Join-Path $VirtioFsOutDir 'virtiofs-x86.exe'
Copy-Item -Force $VirtioFsBuilt64 $VirtioFsExe64
Copy-Item -Force $VirtioFsBuilt86 $VirtioFsExe86

$StagedWinFspMsi = Join-Path $RedistOutDir $WinFsp.Filename
Copy-Item -Force $WinFsp.MsiPath $StagedWinFspMsi
$stagedSha = (Get-FileHash -LiteralPath $StagedWinFspMsi -Algorithm SHA256).Hash.ToLowerInvariant()
if ($stagedSha -ne $WinFsp.Sha256) {
  throw "Staged WinFsp MSI SHA-256 mismatch: expected $($WinFsp.Sha256), got $stagedSha"
}

if ($VioFsOnly) {
  $SignContextVioFs = if ($PrevalidatedSignContext) {
    $PrevalidatedSignContext
  } else {
    Resolve-SigningContext -PfxPath $PfxPath -PfxPassword $PfxPassword -CertThumbprint $CertThumbprint
  }
  $VioFsVi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($VioFsSys64)
  $VioFsVer = "{0}.{1}.{2}.{3}" -f $VioFsVi.FileMajorPart, $VioFsVi.FileMinorPart, $VioFsVi.FileBuildPart, $VioFsVi.FilePrivatePart
  if ($VioFsVer -eq '0.0.0.0') { $VioFsVer = "100.90.104.$Minor" }
  foreach ($trk in @(
    @{ Name = 'viofs-win7-x64';   Inf = 'viofs.inf';            Sys = $VioFsSys64; Os = '7_X64';                 Alg = 'sha1'   },
    @{ Name = 'viofs-win7-x86';   Inf = 'viofs_x86.inf';        Sys = $VioFsSys86; Os = '7_X86';                 Alg = 'sha1'   },
    @{ Name = 'viofs-modern-x64'; Inf = 'viofs_modern.inf';     Sys = $VioFsSys64; Os = '8_X64,6_3_X64,10_X64';  Alg = 'sha256' },
    @{ Name = 'viofs-modern-x86'; Inf = 'viofs_modern_x86.inf'; Sys = $VioFsSys86; Os = '8_X86,6_3_X86,10_X86';  Alg = 'sha256' }
  )) {
    $pkg = Join-Path $OutDir $trk.Name
    if (Test-Path -LiteralPath $pkg) { Remove-Item -Recurse -Force -LiteralPath $pkg }
    New-Item -ItemType Directory -Force -Path $pkg | Out-Null
    $infSrc = Join-Path $SourceDir ("vendor\win7-drivers\$($trk.Inf)")
    $infDst = Join-Path $pkg 'viofs.inf'
    Copy-Item -Force $infSrc $infDst
    (Get-Content -LiteralPath $infDst) |
      ForEach-Object { if ($_ -match '^DriverVer\s*=') { "DriverVer       = $Date,$VioFsVer" } else { $_ } } |
      Set-Content -LiteralPath $infDst -Encoding ascii
    $sysDst = Join-Path $pkg 'viofs.sys'
    Copy-Item -Force $trk.Sys $sysDst
    [void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContextVioFs -PePath $sysDst)
    Invoke-Checked $Wdk.Inf2Cat @("/os:$($trk.Os)", "/driver:$pkg")
    [void](Sign-CatalogFile -Wdk $Wdk -SignContext $SignContextVioFs -CatPath (Join-Path $pkg 'viofs.cat') -DigestAlg $trk.Alg)
  }
  Write-Host ("VioFsOnly build complete: viofs tracks + virtiofs64={0}, virtiofs86={1}, winfsp={2}" -f $VirtioFsExe64, $VirtioFsExe86, $StagedWinFspMsi)
  return
}

$ViogpuDir = Ensure-PatchedRepo -Name 'viogpu-wddm' -Spec $Manifest.viogpu_wddm -SrcRoot $SrcRoot
$MesaDir = Ensure-PatchedRepo -Name 'mesa' -Spec $Manifest.mesa -SrcRoot $SrcRoot

# 1a. Build Win7 x64 KMD + services (viogpu3d.sys, viogpuap.exe, vgpusrv.exe)
$msbuildX64Args = @(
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
Invoke-Checked $VS.MSBuild $msbuildX64Args

$KmdSys64 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_amd64\amd64\viogpu3d.sys'
$KmdMap64 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_amd64\amd64\viogpu3d.map'
$ViogpuAp64 = Join-Path $ViogpuDir 'viogpuap\objfre_win10_amd64\amd64\viogpuap.exe'
$VgpusRv64 = Join-Path $ViogpuDir 'viogpusc\objfre_win10_amd64\amd64\vgpusrv.exe'
foreach ($f in @($KmdSys64, $KmdMap64, $ViogpuAp64, $VgpusRv64)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing x64 KMD build artifact: $f" }
}
Verify-Win7PeBinary -BinaryPath $KmdSys64 -Role 'viogpu3d_sys' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-x64.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdSys64 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-win7-ver-x64.cmd') -Track 'Win7' -Arch 'x64'
Verify-Win7PeBinary -BinaryPath $ViogpuAp64 -Role 'viogpuap' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-viogpuap-x64.cmd')
Verify-Win7PeBinary -BinaryPath $ViogpuAp64 -Role 'viogpuap_vista' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-viogpuap-vista-x64.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $ViogpuAp64 -WrapperPath (Join-Path $BuildRoot 'verify-viogpuap-legacy-vista-x64.cmd') -TargetOS 'Vista' -Arch 'x64' -YyThunksRoot $YyThunks.Root
Verify-Win7PeBinary -BinaryPath $VgpusRv64 -Role 'vgpusrv' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vgpusrv-x64.cmd')
Verify-Win7PeBinary -BinaryPath $VgpusRv64 -Role 'vgpusrv_vista' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vgpusrv-vista-x64.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $VgpusRv64 -WrapperPath (Join-Path $BuildRoot 'verify-vgpusrv-legacy-vista-x64.cmd') -TargetOS 'Vista' -Arch 'x64' -YyThunksRoot $YyThunks.Root

# 1b. Build Win7 x86 (Win32) KMD + services using WDK 22621 km\x86 libs side-by-side
# Use a .cmd wrapper matching Source/probes/win7-d3d/tools/build-kmd.cmd so the
# trailing backslash in DDK_LIB_PATH is preserved safely even if the path has spaces.
$WdkKmX86Clean = $ResolvedWdkKmX86.TrimEnd('\')
$KmdX86Wrapper = Join-Path $BuildRoot 'build-kmd-x86.cmd'
$KmdX86Lines = @(
  '@echo off',
  'setlocal',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:_BUILD_MINOR_VERSION_={2} /p:TargetPlatformVersion_CO={3} /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'VirtIO\VirtioLib.vcxproj'), $Minor, $Wdk.Version),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:_BUILD_MINOR_VERSION_={2} /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'viogpuap\viogpuap.vcxproj'), $Minor),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:_BUILD_MINOR_VERSION_={2} /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'viogpusc\viogpusc.vcxproj'), $Minor),
  'if errorlevel 1 exit /b 1',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:_BUILD_MINOR_VERSION_={2} /p:SkipPackageVerification=true /p:ApiValidator_Enable=false /p:TargetPlatformVersion_CO={3} /p:DDK_LIB_PATH="{4}\\" /p:KM_LIB_PATH="{4}" /p:KernelBufferOverflowLib="{4}\BufferOverflowK.lib" /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'), $Minor, $Wdk.Version, $WdkKmX86Clean),
  'exit /b %ERRORLEVEL%'
)
Set-Content -LiteralPath $KmdX86Wrapper -Value $KmdX86Lines -Encoding ascii
Invoke-Checked 'cmd.exe' @('/c', $KmdX86Wrapper)

$KmdSys86 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_x86\i386\viogpu3d.sys'
$KmdMap86 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_x86\i386\viogpu3d.map'
$ViogpuAp86 = Join-Path $ViogpuDir 'viogpuap\objfre_win10_x86\i386\viogpuap.exe'
$VgpusRv86 = Join-Path $ViogpuDir 'viogpusc\objfre_win10_x86\i386\vgpusrv.exe'
foreach ($f in @($KmdSys86, $KmdMap86, $ViogpuAp86, $VgpusRv86)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing x86 KMD build artifact: $f" }
}
Verify-Win7PeBinary -BinaryPath $KmdSys86 -Role 'viogpu3d_sys' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-x86.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdSys86 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-win7-ver-x86.cmd') -Track 'Win7' -Arch 'x86'
Verify-Win7PeBinary -BinaryPath $ViogpuAp86 -Role 'viogpuap' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-viogpuap-x86.cmd')
Verify-Win7PeBinary -BinaryPath $ViogpuAp86 -Role 'viogpuap_vista' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-viogpuap-vista-x86.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $ViogpuAp86 -WrapperPath (Join-Path $BuildRoot 'verify-viogpuap-legacy-vista-x86.cmd') -TargetOS 'Vista' -Arch 'x86' -YyThunksRoot $YyThunks.Root
Verify-Win7PeBinary -BinaryPath $VgpusRv86 -Role 'vgpusrv' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vgpusrv-x86.cmd')
Verify-Win7PeBinary -BinaryPath $VgpusRv86 -Role 'vgpusrv_vista' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vgpusrv-vista-x86.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $VgpusRv86 -WrapperPath (Join-Path $BuildRoot 'verify-vgpusrv-legacy-vista-x86.cmd') -TargetOS 'Vista' -Arch 'x86' -YyThunksRoot $YyThunks.Root

# 1b-vistaa. Build Vista / Server 2008 WDDM 1.0 x64 KMD (isolated OutDir; Win7/Win8/Modern untouched)
$msbuildVistaX64Args = @(
  (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'),
  '/p:Configuration=Win10 Release',
  '/p:Platform=x64',
  '/p:VioGpuWddmVista=true',
  "/p:_BUILD_MINOR_VERSION_=$Minor",
  '/p:SkipPackageVerification=true',
  '/p:ApiValidator_Enable=false',
  '/m',
  '/v:m',
  '/nologo'
)
Invoke-Checked $VS.MSBuild $msbuildVistaX64Args
$KmdVistaSys64 = Join-Path $ViogpuDir 'viogpu3d\objfre_vista_amd64\amd64\viogpu3d.sys'
$KmdVistaMap64 = Join-Path $ViogpuDir 'viogpu3d\objfre_vista_amd64\amd64\viogpu3d.map'
if (-not (Test-Path -LiteralPath $KmdVistaSys64)) { throw "Missing Vista x64 WDDM 1.0 KMD artifact: $KmdVistaSys64" }
if (-not (Test-Path -LiteralPath $KmdVistaMap64)) { throw "Missing Vista x64 WDDM 1.0 KMD map artifact: $KmdVistaMap64" }
Verify-Win7PeBinary -BinaryPath $KmdVistaSys64 -Role 'viogpu3d_vista_sys' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-vista-x64.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdVistaSys64 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-vista-ver-x64.cmd') -Track 'Vista' -Arch 'x64'

# 1b-vistab. Build Vista / Server 2008 WDDM 1.0 x86 KMD (isolated OutDir, WDK 22621 km\x86 libs)
$KmdVistaX86Wrapper = Join-Path $BuildRoot 'build-kmd-vista-x86.cmd'
$KmdVistaX86Lines = @(
  '@echo off',
  'setlocal',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:VioGpuWddmVista=true /p:_BUILD_MINOR_VERSION_={2} /p:SkipPackageVerification=true /p:ApiValidator_Enable=false /p:TargetPlatformVersion_CO={3} /p:DDK_LIB_PATH="{4}\\" /p:KM_LIB_PATH="{4}" /p:KernelBufferOverflowLib="{4}\BufferOverflowK.lib" /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'), $Minor, $Wdk.Version, $WdkKmX86Clean),
  'exit /b %ERRORLEVEL%'
)
Set-Content -LiteralPath $KmdVistaX86Wrapper -Value $KmdVistaX86Lines -Encoding ascii
Invoke-Checked 'cmd.exe' @('/c', $KmdVistaX86Wrapper)
$KmdVistaSys86 = Join-Path $ViogpuDir 'viogpu3d\objfre_vista_x86\i386\viogpu3d.sys'
$KmdVistaMap86 = Join-Path $ViogpuDir 'viogpu3d\objfre_vista_x86\i386\viogpu3d.map'
if (-not (Test-Path -LiteralPath $KmdVistaSys86)) { throw "Missing Vista x86 WDDM 1.0 KMD artifact: $KmdVistaSys86" }
if (-not (Test-Path -LiteralPath $KmdVistaMap86)) { throw "Missing Vista x86 WDDM 1.0 KMD map artifact: $KmdVistaMap86" }
Verify-Win7PeBinary -BinaryPath $KmdVistaSys86 -Role 'viogpu3d_vista_sys' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-vista-x86.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdVistaSys86 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-vista-ver-x86.cmd') -Track 'Vista' -Arch 'x86'

# 1c. Build Modern Win10+ WDDM 2.0/2.2 x64 KMD (isolated OutDir; Win7 track untouched)
$msbuildModernX64Args = @(
  (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'),
  '/p:Configuration=Win10 Release',
  '/p:Platform=x64',
  '/p:VioGpuWddm2=true',
  "/p:_BUILD_MINOR_VERSION_=$Minor",
  '/p:SkipPackageVerification=true',
  '/p:ApiValidator_Enable=false',
  '/m',
  '/v:m',
  '/nologo'
)
Invoke-Checked $VS.MSBuild $msbuildModernX64Args
$KmdModernSys64 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_wddm2_amd64\amd64\viogpu3d.sys'
$KmdModernMap64 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_wddm2_amd64\amd64\viogpu3d.map'
if (-not (Test-Path -LiteralPath $KmdModernSys64)) { throw "Missing modern x64 WDDM 2.x KMD artifact: $KmdModernSys64" }
if (-not (Test-Path -LiteralPath $KmdModernMap64)) { throw "Missing modern x64 WDDM 2.x KMD map artifact: $KmdModernMap64" }
Verify-Win7PeBinary -BinaryPath $KmdModernSys64 -Role 'viogpu3d_modern_sys' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-modern-x64.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdModernSys64 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-modern-ver-x64.cmd') -Track 'Modern' -Arch 'x64'

# 1d. Build Modern Win10+ WDDM 2.0/2.2 x86 KMD (isolated OutDir, WDK 22621 km\x86 libs)
$KmdModernX86Wrapper = Join-Path $BuildRoot 'build-kmd-modern-x86.cmd'
$KmdModernX86Lines = @(
  '@echo off',
  'setlocal',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:VioGpuWddm2=true /p:_BUILD_MINOR_VERSION_={2} /p:SkipPackageVerification=true /p:ApiValidator_Enable=false /p:TargetPlatformVersion_CO={3} /p:DDK_LIB_PATH="{4}\\" /p:KM_LIB_PATH="{4}" /p:KernelBufferOverflowLib="{4}\BufferOverflowK.lib" /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'), $Minor, $Wdk.Version, $WdkKmX86Clean),
  'exit /b %ERRORLEVEL%'
)
Set-Content -LiteralPath $KmdModernX86Wrapper -Value $KmdModernX86Lines -Encoding ascii
Invoke-Checked 'cmd.exe' @('/c', $KmdModernX86Wrapper)
$KmdModernSys86 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_wddm2_x86\i386\viogpu3d.sys'
$KmdModernMap86 = Join-Path $ViogpuDir 'viogpu3d\objfre_win10_wddm2_x86\i386\viogpu3d.map'
if (-not (Test-Path -LiteralPath $KmdModernSys86)) { throw "Missing modern x86 WDDM 2.x KMD artifact: $KmdModernSys86" }
if (-not (Test-Path -LiteralPath $KmdModernMap86)) { throw "Missing modern x86 WDDM 2.x KMD map artifact: $KmdModernMap86" }
Verify-Win7PeBinary -BinaryPath $KmdModernSys86 -Role 'viogpu3d_modern_sys' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-modern-x86.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdModernSys86 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-modern-ver-x86.cmd') -Track 'Modern' -Arch 'x86'

# 1d-win8a. Build Win8.0/8.1 WDDM 1.2/1.3 x64 KMD (isolated OutDir; Win7 & Modern tracks untouched)
$msbuildWin8X64Args = @(
  (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'),
  '/p:Configuration=Win10 Release',
  '/p:Platform=x64',
  '/p:VioGpuWddmWin8=true',
  "/p:_BUILD_MINOR_VERSION_=$Minor",
  '/p:SkipPackageVerification=true',
  '/p:ApiValidator_Enable=false',
  '/m',
  '/v:m',
  '/nologo'
)
Invoke-Checked $VS.MSBuild $msbuildWin8X64Args
$KmdWin8Sys64 = Join-Path $ViogpuDir 'viogpu3d\objfre_win8_amd64\amd64\viogpu3d.sys'
$KmdWin8Map64 = Join-Path $ViogpuDir 'viogpu3d\objfre_win8_amd64\amd64\viogpu3d.map'
if (-not (Test-Path -LiteralPath $KmdWin8Sys64)) { throw "Missing Win8 x64 WDDM 1.2/1.3 KMD artifact: $KmdWin8Sys64" }
if (-not (Test-Path -LiteralPath $KmdWin8Map64)) { throw "Missing Win8 x64 WDDM 1.2/1.3 KMD map artifact: $KmdWin8Map64" }
Verify-Win7PeBinary -BinaryPath $KmdWin8Sys64 -Role 'viogpu3d_win8_sys' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-win8-x64.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdWin8Sys64 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-win8-ver-x64.cmd') -Track 'Win8' -Arch 'x64'

# 1d-win8b. Build Win8.0/8.1 WDDM 1.2/1.3 x86 KMD (isolated OutDir, WDK 22621 km\x86 libs)
$KmdWin8X86Wrapper = Join-Path $BuildRoot 'build-kmd-win8-x86.cmd'
$KmdWin8X86Lines = @(
  '@echo off',
  'setlocal',
  ('"{0}" "{1}" /p:Configuration="Win10 Release" /p:Platform=Win32 /p:VioGpuWddmWin8=true /p:_BUILD_MINOR_VERSION_={2} /p:SkipPackageVerification=true /p:ApiValidator_Enable=false /p:TargetPlatformVersion_CO={3} /p:DDK_LIB_PATH="{4}\\" /p:KM_LIB_PATH="{4}" /p:KernelBufferOverflowLib="{4}\BufferOverflowK.lib" /v:m /nologo' -f $VS.MSBuild, (Join-Path $ViogpuDir 'viogpu3d\viogpu3d.vcxproj'), $Minor, $Wdk.Version, $WdkKmX86Clean),
  'exit /b %ERRORLEVEL%'
)
Set-Content -LiteralPath $KmdWin8X86Wrapper -Value $KmdWin8X86Lines -Encoding ascii
Invoke-Checked 'cmd.exe' @('/c', $KmdWin8X86Wrapper)
$KmdWin8Sys86 = Join-Path $ViogpuDir 'viogpu3d\objfre_win8_x86\i386\viogpu3d.sys'
$KmdWin8Map86 = Join-Path $ViogpuDir 'viogpu3d\objfre_win8_x86\i386\viogpu3d.map'
if (-not (Test-Path -LiteralPath $KmdWin8Sys86)) { throw "Missing Win8 x86 WDDM 1.2/1.3 KMD artifact: $KmdWin8Sys86" }
if (-not (Test-Path -LiteralPath $KmdWin8Map86)) { throw "Missing Win8 x86 WDDM 1.2/1.3 KMD map artifact: $KmdWin8Map86" }
Verify-Win7PeBinary -BinaryPath $KmdWin8Sys86 -Role 'viogpu3d_win8_sys' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-kmd-win8-x86.cmd')
Verify-KmdExactVersion -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -SysPath $KmdWin8Sys86 -WrapperPath (Join-Path $BuildRoot 'verify-kmd-win8-ver-x86.cmd') -Track 'Win8' -Arch 'x86'

# 1e. Build Windows XP SP3 x86 2D XDDM Bochs VBE miniport (vagvbe.sys, 100% native MSVC)
$XpVbeSrcDir = Join-Path $SourceDir 'drivers\xp-vbe'
$XpVbeBuildDir = Join-Path $BuildRoot 'xp-vbe-x86'
$XpVbeSys = Join-Path $XpVbeBuildDir 'vagvbe.sys'
$XpVbeMap = Join-Path $XpVbeBuildDir 'vagvbe.map'
if (-not (Test-Path -LiteralPath (Join-Path $XpVbeSrcDir 'vagvbe.c'))) {
  throw "Missing XP Bochs VBE miniport source: $XpVbeSrcDir\vagvbe.c"
}
New-Item -ItemType Directory -Force -Path $XpVbeBuildDir | Out-Null
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-xp-vbe-x86.cmd') -Body @"
cl /nologo /utf-8 /c /O2 /Os /W4 /WX /GS- /Zl /TC "$XpVbeSrcDir\videoprt_stub.c" /Fo:"$XpVbeBuildDir\videoprt_stub.obj"
if errorlevel 1 exit /b 1
link /NOLOGO /DLL /NOENTRY /NODEFAULTLIB /MACHINE:X86 /DEF:"$XpVbeSrcDir\videoprt.def" /OUT:"$XpVbeBuildDir\VIDEOPRT.SYS" /IMPLIB:"$XpVbeBuildDir\videoprt.lib" "$XpVbeBuildDir\videoprt_stub.obj"
if errorlevel 1 exit /b 1
cl /nologo /utf-8 /c /O2 /Os /W4 /WX /GS- /Zl /TC /I"$XpVbeSrcDir" "$XpVbeSrcDir\vagvbe.c" /Fo:"$XpVbeBuildDir\vagvbe.obj"
if errorlevel 1 exit /b 1
link /NOLOGO /DRIVER /SUBSYSTEM:NATIVE,5.01 /OSVERSION:5.01 /ENTRY:DriverEntry@8 /NODEFAULTLIB /INCREMENTAL:NO /RELEASE /OPT:REF /OPT:ICF /BASE:0x10000 /MACHINE:X86 /MAP:"$XpVbeMap" /OUT:"$XpVbeSys" "$XpVbeBuildDir\vagvbe.obj" "$XpVbeBuildDir\videoprt.lib"
"@
if (-not (Test-Path -LiteralPath $XpVbeSys)) { throw "Missing XP Bochs VBE miniport artifact: $XpVbeSys" }
if (-not (Test-Path -LiteralPath $XpVbeMap)) { throw "Missing XP Bochs VBE miniport map artifact: $XpVbeMap" }
Verify-Win7PeBinary -BinaryPath $XpVbeSys -Role 'vagvbe_xp_sys' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-xp-vbe-x86.cmd')

# 2. Build Neptune/Triton UMD + VirtIO Venus Vulkan ICD + Gallium WGL OpenGL ICD x64 & x86
# (static /MT, Windows 7 SP1 target).
# Mesa defaults min-windows-version to 8, which links synchronization.lib and emits
# static imports from api-ms-win-core-synch-l1-2-0.dll (WaitOnAddress / WakeByAddress*),
# breaking clean Windows 7 SP1 guests (Issue #24). Pinning 7 defines WINDOWS_NO_FUTEX.
# Tiered OpenGL backend priority in libgallium_wgl.dll: d3d12 (OpenGLOn12 on Win10/11 when
# D3D12 + dxil.dll are present) -> zink (over VirtIO Vulkan) -> softpipe fallback.
$UmdVer = "8.17.1.$Minor"
$CommonMesonArgs = @(
  '--buildtype=release',
  '-Db_vscrt=mt',
  '-Dmin-windows-version=7',
  '-Dc_args=/experimental:c11atomics',
  '-Dplatforms=windows',
  '-Dneptune=true',
  '-Dnpt_wine=false',
  '-Dnpt_umd=ddi',
  "-Dnpt_umd_version=$UmdVer",
  '-Dgallium-drivers=d3d12,zink,softpipe',
  '-Dgallium-d3d12-video=disabled',
  '-Dvulkan-drivers=virtio',
  '-Dopengl=true',
  '-Dgles1=disabled',
  '-Dgles2=disabled',
  '-Dglx=disabled',
  '-Degl=disabled',
  '-Dllvm=disabled',
  '-Dzlib=disabled',
  '-Dzstd=disabled',
  '-Dbuild-tests=false'
) -join ' '

# Always pass an explicit Meson cross-file so host_machine.cpu_family is deterministic
# even on Windows-on-ARM64 hosts or non-English Visual Studio installations where
# cl.exe's localized banner prevents automatic target-arch detection.
$MesonCrossX64 = Join-Path $BuildRoot 'meson-cross-x64.ini'
Set-Content -LiteralPath $MesonCrossX64 -Encoding ascii -Value @(
  '[binaries]',
  "c = 'cl'",
  "cpp = 'cl'",
  "ar = 'lib'",
  "c_ld = 'link'",
  "cpp_ld = 'link'",
  "windres = 'rc'",
  '',
  '[host_machine]',
  "system = 'windows'",
  "cpu_family = 'x86_64'",
  "cpu = 'x86_64'",
  "endian = 'little'"
)

$MesonCrossX86 = Join-Path $BuildRoot 'meson-cross-x86.ini'
Set-Content -LiteralPath $MesonCrossX86 -Encoding ascii -Value @(
  '[binaries]',
  "c = 'cl'",
  "cpp = 'cl'",
  "ar = 'lib'",
  "c_ld = 'link'",
  "cpp_ld = 'link'",
  "windres = 'rc'",
  '',
  '[host_machine]',
  "system = 'windows'",
  "cpu_family = 'x86'",
  "cpu = 'i686'",
  "endian = 'little'"
)

$MesaX64Build = Join-Path $BuildRoot 'mesa-win7-x64'
if (Test-Path -LiteralPath $MesaX64Build) { Remove-Item -Recurse -Force -LiteralPath $MesaX64Build }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-umd-x64.cmd') -Body @"
chcp 65001 >nul
set "PYTHONUTF8=1"
set "VSLANG=1033"
meson setup "$MesaX64Build" "$MesaDir" --cross-file "$MesonCrossX64" $CommonMesonArgs
if errorlevel 1 exit /b 1
ninja -C "$MesaX64Build" -j 1 src/compiler/glsl/glcpp/glcpp-lex.c src/compiler/glsl/glcpp/glcpp-parse.c src/compiler/glsl/glsl_lexer.cpp src/compiler/glsl/glsl_parser.cpp src/mesa/program/lex.yy.c src/mesa/program/program_parse.tab.c
if errorlevel 1 exit /b 1
ninja -C "$MesaX64Build" src/virtio/neptune/triton/neptune_umd.dll src/virtio/vulkan/vulkan_virtio.dll src/gallium/targets/wgl/libgallium_wgl.dll
"@
$Umd64Dll = Join-Path $MesaX64Build 'src\virtio\neptune\triton\neptune_umd.dll'
$VulkanVirtio64Dll = Join-Path $MesaX64Build 'src\virtio\vulkan\vulkan_virtio.dll'
$Wgl64Dll = Join-Path $MesaX64Build 'src\gallium\targets\wgl\libgallium_wgl.dll'
foreach ($f in @($Umd64Dll, $VulkanVirtio64Dll, $Wgl64Dll)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing x64 Mesa graphics binary: $f" }
}
Verify-Win7PeBinary -BinaryPath $Umd64Dll -Role 'neptune_umd' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-umd-x64.cmd')
Verify-Win7PeBinary -BinaryPath $Umd64Dll -Role 'neptune_umd_vista' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-umd-vista-x64.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $Umd64Dll -WrapperPath (Join-Path $BuildRoot 'verify-umd-legacy-vista-x64.cmd') -TargetOS 'Vista' -Arch 'x64' -YyThunksRoot $YyThunks.Root
Verify-Win7PeBinary -BinaryPath $VulkanVirtio64Dll -Role 'vulkan_virtio' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vk-icd-x64.cmd')
Verify-Win7PeBinary -BinaryPath $Wgl64Dll -Role 'libgallium_wgl' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-wgl-icd-x64.cmd')

$MesaX86Build = Join-Path $BuildRoot 'mesa-win7-x86'
if (Test-Path -LiteralPath $MesaX86Build) { Remove-Item -Recurse -Force -LiteralPath $MesaX86Build }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-umd-x86.cmd') -Body @"
chcp 65001 >nul
set "PYTHONUTF8=1"
set "VSLANG=1033"
meson setup "$MesaX86Build" "$MesaDir" --cross-file "$MesonCrossX86" $CommonMesonArgs
if errorlevel 1 exit /b 1
ninja -C "$MesaX86Build" -j 1 src/compiler/glsl/glcpp/glcpp-lex.c src/compiler/glsl/glcpp/glcpp-parse.c src/compiler/glsl/glsl_lexer.cpp src/compiler/glsl/glsl_parser.cpp src/mesa/program/lex.yy.c src/mesa/program/program_parse.tab.c
if errorlevel 1 exit /b 1
ninja -C "$MesaX86Build" src/virtio/neptune/triton/neptune_umd.dll src/virtio/vulkan/vulkan_virtio.dll src/gallium/targets/wgl/libgallium_wgl.dll
"@
$Umd86Dll = Join-Path $MesaX86Build 'src\virtio\neptune\triton\neptune_umd.dll'
$VulkanVirtio86Dll = Join-Path $MesaX86Build 'src\virtio\vulkan\vulkan_virtio.dll'
$Wgl86Dll = Join-Path $MesaX86Build 'src\gallium\targets\wgl\libgallium_wgl.dll'
foreach ($f in @($Umd86Dll, $VulkanVirtio86Dll, $Wgl86Dll)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing x86 Mesa graphics binary: $f" }
}
Verify-Win7PeBinary -BinaryPath $Umd86Dll -Role 'neptune_umd_x86' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-umd-x86.cmd')
Verify-Win7PeBinary -BinaryPath $Umd86Dll -Role 'neptune_umd_vista_x86' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-umd-vista-x86.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $Umd86Dll -WrapperPath (Join-Path $BuildRoot 'verify-umd-legacy-vista-x86.cmd') -TargetOS 'Vista' -Arch 'x86' -YyThunksRoot $YyThunks.Root
Verify-Win7PeBinary -BinaryPath $VulkanVirtio86Dll -Role 'vulkan_virtio_x86' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vk-icd-x86.cmd')
Verify-Win7PeBinary -BinaryPath $Wgl86Dll -Role 'libgallium_wgl_x86' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-wgl-icd-x86.cmd')

# 2b. Build official Khronos Vulkan-Loader (vulkan-1.dll x64 & x86, Apache-2.0, Win7 SP1 PE-valid)
if (-not $VS.CMake -or -not (Test-Path -LiteralPath $VS.CMake)) {
  throw 'cmake.exe not found (required to build Khronos Vulkan-Loader). Install Visual Studio CMake tools or cmake on PATH.'
}
$VulkanHeadersDir = Ensure-PatchedRepo -Name 'vulkan-headers' -Spec $Manifest.vulkan_headers -SrcRoot $SrcRoot
$VulkanLoaderDir = Ensure-PatchedRepo -Name 'vulkan-loader' -Spec $Manifest.vulkan_loader -SrcRoot $SrcRoot

$VulkanHeadersBuild = Join-Path $BuildRoot 'vulkan-headers-build'
$VulkanHeadersInstall = Join-Path $BuildRoot 'vulkan-headers-install'
if (Test-Path -LiteralPath $VulkanHeadersBuild) { Remove-Item -Recurse -Force -LiteralPath $VulkanHeadersBuild }
if (Test-Path -LiteralPath $VulkanHeadersInstall) { Remove-Item -Recurse -Force -LiteralPath $VulkanHeadersInstall }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-vulkan-headers.cmd') -Body @"
"$($VS.CMake)" -G Ninja -S "$VulkanHeadersDir" -B "$VulkanHeadersBuild" -DCMAKE_INSTALL_PREFIX="$VulkanHeadersInstall"
if errorlevel 1 exit /b 1
"$($VS.CMake)" --install "$VulkanHeadersBuild"
"@

$VulkanLoaderX64Build = Join-Path $BuildRoot 'vulkan-loader-x64'
if (Test-Path -LiteralPath $VulkanLoaderX64Build) { Remove-Item -Recurse -Force -LiteralPath $VulkanLoaderX64Build }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-vulkan-loader-x64.cmd') -Body @"
"$($VS.CMake)" -G Ninja -S "$VulkanLoaderDir" -B "$VulkanLoaderX64Build" -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=AMD64 -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=cl -DCMAKE_CXX_COMPILER=cl -DCMAKE_ASM_MASM_COMPILER=ml64 -DVULKAN_HEADERS_INSTALL_DIR="$VulkanHeadersInstall" -DDYNAMIC_LINK_MSVC_RUNTIME_LIBRARY=OFF -DBUILD_TESTS=OFF -DENABLE_WERROR=OFF -DCMAKE_C_FLAGS="/D_WIN32_WINNT=0x0601" -DCMAKE_SHARED_LINKER_FLAGS="/SUBSYSTEM:WINDOWS,6.01 /OSVERSION:6.01"
if errorlevel 1 exit /b 1
ninja -C "$VulkanLoaderX64Build" vulkan
"@
$VulkanLoaderBuilt64 = Join-Path $VulkanLoaderX64Build 'loader\vulkan-1.dll'
if (-not (Test-Path -LiteralPath $VulkanLoaderBuilt64)) { throw "Missing x64 Vulkan-Loader: $VulkanLoaderBuilt64" }
Verify-Win7PeBinary -BinaryPath $VulkanLoaderBuilt64 -Role 'vulkan_loader' -Arch 'x64' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vk-loader-x64.cmd')

$VulkanLoaderX86Build = Join-Path $BuildRoot 'vulkan-loader-x86'
if (Test-Path -LiteralPath $VulkanLoaderX86Build) { Remove-Item -Recurse -Force -LiteralPath $VulkanLoaderX86Build }
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-vulkan-loader-x86.cmd') -Body @"
"$($VS.CMake)" -G Ninja -S "$VulkanLoaderDir" -B "$VulkanLoaderX86Build" -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=x86 -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=cl -DCMAKE_CXX_COMPILER=cl -DCMAKE_ASM_MASM_COMPILER=ml -DVULKAN_HEADERS_INSTALL_DIR="$VulkanHeadersInstall" -DDYNAMIC_LINK_MSVC_RUNTIME_LIBRARY=OFF -DBUILD_TESTS=OFF -DENABLE_WERROR=OFF -DCMAKE_C_FLAGS="/D_WIN32_WINNT=0x0601" -DCMAKE_SHARED_LINKER_FLAGS="/SUBSYSTEM:WINDOWS,6.01 /OSVERSION:6.01"
if errorlevel 1 exit /b 1
ninja -C "$VulkanLoaderX86Build" vulkan
"@
$VulkanLoaderBuilt86 = Join-Path $VulkanLoaderX86Build 'loader\vulkan-1.dll'
if (-not (Test-Path -LiteralPath $VulkanLoaderBuilt86)) { throw "Missing x86 Vulkan-Loader: $VulkanLoaderBuilt86" }
Verify-Win7PeBinary -BinaryPath $VulkanLoaderBuilt86 -Role 'vulkan_loader_x86' -Arch 'x86' -StrictOsVersion -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-vk-loader-x86.cmd')

$VulkanLoaderOut64Dir = Join-Path $OutDir 'vulkan-loader\x64'
$VulkanLoaderOut86Dir = Join-Path $OutDir 'vulkan-loader\x86'
New-Item -ItemType Directory -Force -Path $VulkanLoaderOut64Dir, $VulkanLoaderOut86Dir | Out-Null
$VulkanLoaderOut64 = Join-Path $VulkanLoaderOut64Dir 'vulkan-1.dll'
$VulkanLoaderOut86 = Join-Path $VulkanLoaderOut86Dir 'vulkan-1.dll'
Copy-Item -Force $VulkanLoaderBuilt64 $VulkanLoaderOut64
Copy-Item -Force $VulkanLoaderBuilt86 $VulkanLoaderOut86

# 2c. Locate and validate Microsoft-signed Windows SDK dxil.dll (x64 & x86, Win10/11 OpenGLOn12)
$Dxil64Dll = Join-Path $Wdk.BinDir 'x64\dxil.dll'
$Dxil86Dll = Join-Path $Wdk.BinDir 'x86\dxil.dll'
foreach ($f in @($Dxil64Dll, $Dxil86Dll)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing Windows SDK dxil.dll: $f" }
}
Verify-Win7PeBinary -BinaryPath $Dxil64Dll -Role 'dxil_win10' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-dxil-x64.cmd')
Verify-Win7PeBinary -BinaryPath $Dxil86Dll -Role 'dxil_win10_x86' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-dxil-x86.cmd')
} # end if (-not $ToolsOnly)

# 3. Build Guest Agent x64 (vag-agent.exe) & x86 (vag-agent-x86.exe) with YY-Thunks (XP SP3 -> Win10 22H2)
$AgentDir = Join-Path $OutDir 'agent'
New-Item -ItemType Directory -Force -Path $AgentDir | Out-Null
$AgentSrc = Join-Path $SourceDir 'tools\WinGuestAgent\vag_agent.cpp'
$AgentManifest = Join-Path $SourceDir 'tools\WinGuestAgent\vag_agent.manifest'
$AgentLibs = 'delayimp.lib user32.lib gdi32.lib gdiplus.lib shell32.lib advapi32.lib iphlpapi.lib ws2_32.lib winhttp.lib mpr.lib ole32.lib shlwapi.lib crypt32.lib version.lib'

$AgentExe64 = Join-Path $AgentDir 'vag-agent.exe'
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-agent-x64.cmd') -Body @"
cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0601 "$AgentSrc" /Fo"$BuildRoot\vag_agent_x64.obj" /Fe:"$AgentExe64" /link "$($YyThunks.XpX64)" /SUBSYSTEM:WINDOWS,5.02 /OSVERSION:5.02 /MANIFEST:EMBED /MANIFESTINPUT:"$AgentManifest" /DELAYLOAD:gdiplus.dll /OPT:REF /OPT:ICF $AgentLibs
"@
if (-not (Test-Path -LiteralPath $AgentExe64)) { throw "Missing x64 vag-agent.exe: $AgentExe64" }
Verify-Win7PeBinary -BinaryPath $AgentExe64 -Role 'vag_agent' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-agent-win7-x64.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $AgentExe64 -WrapperPath (Join-Path $BuildRoot 'verify-agent-x64.cmd') -TargetOS 'XP' -Arch 'x64' -YyThunksRoot $YyThunks.Root -AllowDelayGdiPlus

$AgentExe86 = Join-Path $AgentDir 'vag-agent-x86.exe'
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-agent-x86.cmd') -Body @"
cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0601 "$AgentSrc" /Fo"$BuildRoot\vag_agent_x86.obj" /Fe:"$AgentExe86" /link "$($YyThunks.XpX86)" /SUBSYSTEM:WINDOWS,5.01 /OSVERSION:5.01 /MANIFEST:EMBED /MANIFESTINPUT:"$AgentManifest" /DELAYLOAD:gdiplus.dll /OPT:REF /OPT:ICF $AgentLibs
"@
if (-not (Test-Path -LiteralPath $AgentExe86)) { throw "Missing x86 vag-agent-x86.exe: $AgentExe86" }
Verify-Win7PeBinary -BinaryPath $AgentExe86 -Role 'vag_agent' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-agent-win7-x86.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $AgentExe86 -WrapperPath (Join-Path $BuildRoot 'verify-agent-x86.cmd') -TargetOS 'XP' -Arch 'x86' -YyThunksRoot $YyThunks.Root -AllowDelayGdiPlus

# 3b. Build Guest Tools GUI Installer (Setup.exe, universal x86, XP SP3 -> Win10 22H2)
$SetupDir = Join-Path $SourceDir 'tools\WinGuestTools\Setup'
$SetupSrc = Join-Path $SetupDir 'setup.cpp'
$SetupRc = Join-Path $SetupDir 'setup.rc'
$SetupRes = Join-Path $BuildRoot 'vag_setup_x86.res'
$SetupObj = Join-Path $BuildRoot 'vag_setup_x86.obj'
$SetupExe = Join-Path $AgentDir 'Setup.exe'
$SetupLibs = 'user32.lib gdi32.lib comctl32.lib shell32.lib advapi32.lib ole32.lib oleaut32.lib taskschd.lib uuid.lib crypt32.lib version.lib shlwapi.lib setupapi.lib cfgmgr32.lib'
Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-setup-x86.cmd') -Body @"
rc /nologo /fo "$SetupRes" "$SetupRc"
if errorlevel 1 exit /b 1
cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0600 "$SetupSrc" "$SetupRes" /Fo"$SetupObj" /Fe:"$SetupExe" /link "$($YyThunks.XpX86)" /SUBSYSTEM:WINDOWS,5.01 /OSVERSION:5.01 /MANIFEST:NO /OPT:REF /OPT:ICF $SetupLibs
"@
if (-not (Test-Path -LiteralPath $SetupExe)) { throw "Missing Setup.exe: $SetupExe" }
Verify-Win7PeBinary -BinaryPath $SetupExe -Role 'setup' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-setup-win7-x86.cmd')
Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $SetupExe -WrapperPath (Join-Path $BuildRoot 'verify-setup-x86.cmd') -TargetOS 'XP' -Arch 'x86' -YyThunksRoot $YyThunks.Root

# 4. Build d3dprobe (x64 & x86, XP SP3 -> Win10 22H2)
$ProbeExe64 = ''
$ProbeExe86 = ''
if ($BuildProbe -or $ToolsOnly) {
  $ProbeDir = Join-Path $OutDir 'probe'
  New-Item -ItemType Directory -Force -Path $ProbeDir | Out-Null
  $ProbeSrc = Join-Path $SourceDir 'probes\win7-d3d\d3dprobe.cpp'
  $ProbeInc = Join-Path $SourceDir 'probes\win7-d3d'
  $ProbeLibs = 'user32.lib gdi32.lib advapi32.lib dxguid.lib'

  $ProbeExe64 = Join-Path $ProbeDir 'd3dprobe.exe'
  Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-probe-x64.cmd') -Body @"
cl /nologo /utf-8 /MT /O2 /W3 /EHsc /D_WIN32_WINNT=0x0601 /I"$ProbeInc" "$ProbeSrc" /Fo"$BuildRoot\d3dprobe_x64.obj" /Fe:"$ProbeExe64" /link "$($YyThunks.XpX64)" /SUBSYSTEM:CONSOLE,5.02 /OSVERSION:5.02 /OPT:REF /OPT:ICF $ProbeLibs
"@
  if (-not (Test-Path -LiteralPath $ProbeExe64)) { throw "Missing x64 d3dprobe.exe: $ProbeExe64" }
  Verify-Win7PeBinary -BinaryPath $ProbeExe64 -Role 'd3dprobe' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-probe-win7-x64.cmd')
  Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $ProbeExe64 -WrapperPath (Join-Path $BuildRoot 'verify-probe-x64.cmd') -TargetOS 'XP' -Arch 'x64' -YyThunksRoot $YyThunks.Root

  $ProbeExe86 = Join-Path $ProbeDir 'd3dprobe_x86.exe'
  Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-probe-x86.cmd') -Body @"
cl /nologo /utf-8 /MT /O2 /W3 /EHsc /D_WIN32_WINNT=0x0601 /I"$ProbeInc" "$ProbeSrc" /Fo"$BuildRoot\d3dprobe_x86.obj" /Fe:"$ProbeExe86" /link "$($YyThunks.XpX86)" /SUBSYSTEM:CONSOLE,5.01 /OSVERSION:5.01 /OPT:REF /OPT:ICF $ProbeLibs
"@
  if (-not (Test-Path -LiteralPath $ProbeExe86)) { throw "Missing x86 d3dprobe_x86.exe: $ProbeExe86" }
  Verify-Win7PeBinary -BinaryPath $ProbeExe86 -Role 'd3dprobe' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-probe-win7-x86.cmd')
  Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $ProbeExe86 -WrapperPath (Join-Path $BuildRoot 'verify-probe-x86.cmd') -TargetOS 'XP' -Arch 'x86' -YyThunksRoot $YyThunks.Root
}

# 4b. Build vag-dxtest (x64 & x86, native MSVC with MIT d3d8_min.h + YY-Thunks)
$DxTestExe64 = ''
$DxTestExe86 = ''
if ($BuildDxTest -or $BuildProbe -or $ToolsOnly) {
  $DxTestSrcDir = Join-Path $SourceDir 'probes\win7-d3d\dxtest'
  $DxTestOutDir = Join-Path $OutDir 'dxtest'
  $DxObj64 = Join-Path $BuildRoot 'dxtest-x64'
  $DxObj86 = Join-Path $BuildRoot 'dxtest-x86'
  New-Item -ItemType Directory -Force -Path $DxTestOutDir, $DxObj64, $DxObj86 | Out-Null
  $DxSources = @(
    (Join-Path $DxTestSrcDir 'main.cpp'),
    (Join-Path $DxTestSrcDir 'suite_dx8.cpp'),
    (Join-Path $DxTestSrcDir 'suite_dx9_align.cpp'),
    (Join-Path $DxTestSrcDir 'suite_dx9ex.cpp'),
    (Join-Path $DxTestSrcDir 'suite_dx10_11.cpp')
  )
  $DxSrcArgs = ($DxSources | ForEach-Object { "`"$_`"" }) -join ' '

  $DxTestExe64 = Join-Path $DxTestOutDir 'vag_dxtest_x64.exe'
  Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-dxtest-x64.cmd') -Body @"
cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /GR- /EHs-c- /D_CRT_SECURE_NO_WARNINGS /D_WIN32_WINNT=0x0601 /I"$DxTestSrcDir" $DxSrcArgs /Fo"$DxObj64\\" /Fe:"$DxTestExe64" /link "$($YyThunks.XpX64)" /SUBSYSTEM:CONSOLE,5.02 /OSVERSION:5.02 /OPT:REF /OPT:ICF user32.lib gdi32.lib
"@
  if (-not (Test-Path -LiteralPath $DxTestExe64)) { throw "Missing x64 vag_dxtest_x64.exe: $DxTestExe64" }
  Verify-Win7PeBinary -BinaryPath $DxTestExe64 -Role 'vag_dxtest' -Arch 'x64' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-dxtest-win7-x64.cmd')
  Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $DxTestExe64 -WrapperPath (Join-Path $BuildRoot 'verify-dxtest-x64.cmd') -TargetOS 'XP' -Arch 'x64' -YyThunksRoot $YyThunks.Root

  $DxTestExe86 = Join-Path $DxTestOutDir 'vag_dxtest_x86.exe'
  Invoke-VcCmd -VcVarsAll $VS.VcVarsAll -VcArch $VcX86 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'build-dxtest-x86.cmd') -Body @"
cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /GR- /EHs-c- /D_CRT_SECURE_NO_WARNINGS /D_WIN32_WINNT=0x0601 /I"$DxTestSrcDir" $DxSrcArgs /Fo"$DxObj86\\" /Fe:"$DxTestExe86" /link "$($YyThunks.XpX86)" /SUBSYSTEM:CONSOLE,5.01 /OSVERSION:5.01 /OPT:REF /OPT:ICF user32.lib gdi32.lib
"@
  if (-not (Test-Path -LiteralPath $DxTestExe86)) { throw "Missing x86 vag_dxtest_x86.exe: $DxTestExe86" }
  Verify-Win7PeBinary -BinaryPath $DxTestExe86 -Role 'vag_dxtest' -Arch 'x86' -Python3 $Python3 -PeValidatorScript $PeValidatorScript -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -WrapperPath (Join-Path $BuildRoot 'verify-dxtest-win7-x86.cmd')
  Verify-LegacyPeBinary -VcVarsAll $VS.VcVarsAll -VcArch $VcX64 -Wdk $Wdk -BinaryPath $DxTestExe86 -WrapperPath (Join-Path $BuildRoot 'verify-dxtest-x86.cmd') -TargetOS 'XP' -Arch 'x86' -YyThunksRoot $YyThunks.Root
}

if ($ToolsOnly) {
  Write-Host ("ToolsOnly build complete: agent64={0}, agent86={1}, setup={2}, probe64={3}, probe86={4}, dxtest64={5}, dxtest86={6}" -f $AgentExe64, $AgentExe86, $SetupExe, $ProbeExe64, $ProbeExe86, $DxTestExe64, $DxTestExe86)
  return
}

# 5. Stage all 7 driver tracks + Inf2Cat + SignTool (fail-closed PR #23 cert chain enforcement)
$SignContext = if ($PrevalidatedSignContext) {
  $PrevalidatedSignContext
} else {
  Resolve-SigningContext -PfxPath $PfxPath -PfxPassword $PfxPassword -CertThumbprint $CertThumbprint
}

# Dual-sign bundled Khronos Vulkan Loader binaries (redist/vulkan/{x64,x86}/vulkan-1.dll).
[void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath $VulkanLoaderOut64)
[void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath $VulkanLoaderOut86)

# 5a. Win7 x64 package (pkg<Minor>)
$PkgDir64 = Join-Path $OutDir ("pkg$Minor")
if (Test-Path -LiteralPath $PkgDir64) { Remove-Item -Recurse -Force -LiteralPath $PkgDir64 }
New-Item -ItemType Directory -Force -Path $PkgDir64 | Out-Null

$InfSrc64 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d.inf'
$InfDst64 = Join-Path $PkgDir64 'viogpu3d.inf'
Copy-Item -Force $InfSrc64 $InfDst64
(Get-Content -LiteralPath $InfDst64) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$UmdVer" } else { $_ } } |
  Set-Content -LiteralPath $InfDst64 -Encoding ascii

Copy-Item -Force $KmdSys64 (Join-Path $PkgDir64 'viogpu3d.sys')
Copy-Item -Force $Umd64Dll (Join-Path $PkgDir64 'neptune_umd.dll')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDir64 'neptune_umd_x86.dll')
Copy-Item -Force $VulkanVirtio64Dll (Join-Path $PkgDir64 'vulkan_virtio.dll')
Copy-Item -Force $VulkanVirtio86Dll (Join-Path $PkgDir64 'vulkan_virtio_x86.dll')
Write-VirtioIcdJson -Path (Join-Path $PkgDir64 'virtio_icd.json') -LibraryPath '.\vulkan_virtio.dll'
Write-VirtioIcdJson -Path (Join-Path $PkgDir64 'virtio_icd_x86.json') -LibraryPath '.\vulkan_virtio_x86.dll'
Copy-Item -Force $Wgl64Dll (Join-Path $PkgDir64 'libgallium_wgl.dll')
Copy-Item -Force $Wgl86Dll (Join-Path $PkgDir64 'libgallium_wgl_x86.dll')
Copy-Item -Force $VgpusRv64 (Join-Path $PkgDir64 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp64 (Join-Path $PkgDir64 'viogpuap.exe')

Invoke-Checked $Wdk.Inf2Cat @('/os:7_X64', "/driver:$PkgDir64")
$CatPath64 = Join-Path $PkgDir64 'viogpu3d.cat'
$sig64 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPath64 -DigestAlg 'sha1'
Copy-Item -Force $KmdMap64 (Join-Path $PkgDir64 'viogpu3d.map')

# 5b. Win7 x86 package (pkg<Minor>-x86, matching pack-driver.ps1 & build-win7-guest-tools-iso.py)
$PkgDir86 = Join-Path $OutDir ("pkg$Minor-x86")
if (Test-Path -LiteralPath $PkgDir86) { Remove-Item -Recurse -Force -LiteralPath $PkgDir86 }
New-Item -ItemType Directory -Force -Path $PkgDir86 | Out-Null

$InfSrc86 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_x86.inf'
if (-not (Test-Path -LiteralPath $InfSrc86)) { throw "Missing x86 INF template: $InfSrc86" }
$InfDst86 = Join-Path $PkgDir86 'viogpu3d.inf'
Copy-Item -Force $InfSrc86 $InfDst86
(Get-Content -LiteralPath $InfDst86) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$UmdVer" } else { $_ } } |
  Set-Content -LiteralPath $InfDst86 -Encoding ascii

Copy-Item -Force $KmdSys86 (Join-Path $PkgDir86 'viogpu3d.sys')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDir86 'neptune_umd.dll')
Copy-Item -Force $VulkanVirtio86Dll (Join-Path $PkgDir86 'vulkan_virtio.dll')
Write-VirtioIcdJson -Path (Join-Path $PkgDir86 'virtio_icd.json') -LibraryPath '.\vulkan_virtio.dll'
Copy-Item -Force $Wgl86Dll (Join-Path $PkgDir86 'libgallium_wgl.dll')
Copy-Item -Force $VgpusRv86 (Join-Path $PkgDir86 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp86 (Join-Path $PkgDir86 'viogpuap.exe')

Invoke-Checked $Wdk.Inf2Cat @('/os:7_X86', "/driver:$PkgDir86")
$CatPath86 = Join-Path $PkgDir86 'viogpu3d.cat'
$sig86 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPath86 -DigestAlg 'sha1'
Copy-Item -Force $KmdMap86 (Join-Path $PkgDir86 'viogpu3d.map')

if ($sig64.Thumbprint -ne $sig86.Thumbprint) {
  throw ("x64 and x86 Win7 catalogs were signed with different certificates: {0} vs {1}" -f $sig64.Thumbprint, $sig86.Thumbprint)
}

# 5b-vistaa. Vista / Server 2008 WDDM 1.0 x64 package (pkg<Minor>-vista)
# Pure SHA-1 ONLY (NO /as /fd sha256): Vista SP2 kernel CI rejects SHA-256 driver signatures by default.
$PkgDirVista64 = Join-Path $OutDir ("pkg$Minor-vista")
if (Test-Path -LiteralPath $PkgDirVista64) { Remove-Item -Recurse -Force -LiteralPath $PkgDirVista64 }
New-Item -ItemType Directory -Force -Path $PkgDirVista64 | Out-Null

$InfSrcVista64 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_vista.inf'
if (-not (Test-Path -LiteralPath $InfSrcVista64)) { throw "Missing Vista x64 INF template: $InfSrcVista64" }
$InfDstVista64 = Join-Path $PkgDirVista64 'viogpu3d.inf'
Copy-Item -Force $InfSrcVista64 $InfDstVista64
(Get-Content -LiteralPath $InfDstVista64) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$UmdVer" } else { $_ } } |
  Set-Content -LiteralPath $InfDstVista64 -Encoding ascii

Copy-Item -Force $KmdVistaSys64 (Join-Path $PkgDirVista64 'viogpu3d.sys')
Copy-Item -Force $Umd64Dll (Join-Path $PkgDirVista64 'neptune_umd.dll')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDirVista64 'neptune_umd_x86.dll')
Copy-Item -Force $VgpusRv64 (Join-Path $PkgDirVista64 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp64 (Join-Path $PkgDirVista64 'viogpuap.exe')
[void](Sign-PeBinarySha1 -Wdk $Wdk -SignContext $SignContext -PePath (Join-Path $PkgDirVista64 'viogpu3d.sys'))

Invoke-Checked $Wdk.Inf2Cat @('/os:Vista_X64', "/driver:$PkgDirVista64")
$CatPathVista64 = Join-Path $PkgDirVista64 'viogpu3d.cat'
$sigVista64 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPathVista64 -DigestAlg 'sha1'
Copy-Item -Force $KmdVistaMap64 (Join-Path $PkgDirVista64 'viogpu3d.map')

# 5b-vistab. Vista / Server 2008 WDDM 1.0 x86 package (pkg<Minor>-vista-x86)
$PkgDirVista86 = Join-Path $OutDir ("pkg$Minor-vista-x86")
if (Test-Path -LiteralPath $PkgDirVista86) { Remove-Item -Recurse -Force -LiteralPath $PkgDirVista86 }
New-Item -ItemType Directory -Force -Path $PkgDirVista86 | Out-Null

$InfSrcVista86 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_vista_x86.inf'
if (-not (Test-Path -LiteralPath $InfSrcVista86)) { throw "Missing Vista x86 INF template: $InfSrcVista86" }
$InfDstVista86 = Join-Path $PkgDirVista86 'viogpu3d.inf'
Copy-Item -Force $InfSrcVista86 $InfDstVista86
(Get-Content -LiteralPath $InfDstVista86) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$UmdVer" } else { $_ } } |
  Set-Content -LiteralPath $InfDstVista86 -Encoding ascii

Copy-Item -Force $KmdVistaSys86 (Join-Path $PkgDirVista86 'viogpu3d.sys')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDirVista86 'neptune_umd.dll')
Copy-Item -Force $VgpusRv86 (Join-Path $PkgDirVista86 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp86 (Join-Path $PkgDirVista86 'viogpuap.exe')
[void](Sign-PeBinarySha1 -Wdk $Wdk -SignContext $SignContext -PePath (Join-Path $PkgDirVista86 'viogpu3d.sys'))

Invoke-Checked $Wdk.Inf2Cat @('/os:Vista_X86', "/driver:$PkgDirVista86")
$CatPathVista86 = Join-Path $PkgDirVista86 'viogpu3d.cat'
$sigVista86 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPathVista86 -DigestAlg 'sha1'
Copy-Item -Force $KmdVistaMap86 (Join-Path $PkgDirVista86 'viogpu3d.map')

if ($sig64.Thumbprint -ne $sigVista64.Thumbprint -or
    $sig64.Thumbprint -ne $sigVista86.Thumbprint) {
  throw ("Vista and Win7 catalogs were signed with different certificates: win7={0}, vista64={1}, vista86={2}" -f $sig64.Thumbprint, $sigVista64.Thumbprint, $sigVista86.Thumbprint)
}

# 5c. Modern Win10+ WDDM 2.0/2.2 x64 package (pkg<Minor>-modern)
# Win10 dxgkrnl!DpiFdoValidateKmdAndPnpVersionMatch requires INF DriverVer to match
# viogpu3d.sys VS_FIXEDFILEINFO.FileVersion (otherwise DpiAddDevice fails with 0xC0000182).
# PE files are dual-signed (SHA-1 + SHA-256) BEFORE Inf2Cat so catalog hashes match signed binaries;
# .cat is pure SHA-256 (/os:10_X64) with zero /as append.
$PkgDirMod64 = Join-Path $OutDir ("pkg$Minor-modern")
if (Test-Path -LiteralPath $PkgDirMod64) { Remove-Item -Recurse -Force -LiteralPath $PkgDirMod64 }
New-Item -ItemType Directory -Force -Path $PkgDirMod64 | Out-Null

$KmdModVi64 = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($KmdModernSys64)
$KmdModVer64 = "{0}.{1}.{2}.{3}" -f $KmdModVi64.FileMajorPart, $KmdModVi64.FileMinorPart, $KmdModVi64.FileBuildPart, $KmdModVi64.FilePrivatePart
if ($KmdModVer64 -eq '0.0.0.0') { throw "Failed to read FileVersion from $KmdModernSys64" }

$InfSrcMod64 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_modern.inf'
if (-not (Test-Path -LiteralPath $InfSrcMod64)) { throw "Missing modern x64 INF template: $InfSrcMod64" }
$InfDstMod64 = Join-Path $PkgDirMod64 'viogpu3d.inf'
Copy-Item -Force $InfSrcMod64 $InfDstMod64
(Get-Content -LiteralPath $InfDstMod64) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$KmdModVer64" } else { $_ } } |
  Set-Content -LiteralPath $InfDstMod64 -Encoding ascii

Copy-Item -Force $KmdModernSys64 (Join-Path $PkgDirMod64 'viogpu3d.sys')
Copy-Item -Force $Umd64Dll (Join-Path $PkgDirMod64 'neptune_umd.dll')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDirMod64 'neptune_umd_x86.dll')
Copy-Item -Force $VulkanVirtio64Dll (Join-Path $PkgDirMod64 'vulkan_virtio.dll')
Copy-Item -Force $VulkanVirtio86Dll (Join-Path $PkgDirMod64 'vulkan_virtio_x86.dll')
Write-VirtioIcdJson -Path (Join-Path $PkgDirMod64 'virtio_icd.json') -LibraryPath '.\vulkan_virtio.dll'
Write-VirtioIcdJson -Path (Join-Path $PkgDirMod64 'virtio_icd_x86.json') -LibraryPath '.\vulkan_virtio_x86.dll'
Copy-Item -Force $Wgl64Dll (Join-Path $PkgDirMod64 'libgallium_wgl.dll')
Copy-Item -Force $Wgl86Dll (Join-Path $PkgDirMod64 'libgallium_wgl_x86.dll')
# Preserve Microsoft's Authenticode signature on SDK dxil.dll (never re-sign).
Copy-Item -Force $Dxil64Dll (Join-Path $PkgDirMod64 'dxil.dll')
Copy-Item -Force $Dxil86Dll (Join-Path $PkgDirMod64 'dxil_x86.dll')
Copy-Item -Force $VgpusRv64 (Join-Path $PkgDirMod64 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp64 (Join-Path $PkgDirMod64 'viogpuap.exe')

foreach ($peName in @('viogpu3d.sys', 'neptune_umd.dll', 'neptune_umd_x86.dll', 'vulkan_virtio.dll', 'vulkan_virtio_x86.dll', 'libgallium_wgl.dll', 'libgallium_wgl_x86.dll', 'vgpusrv.exe', 'viogpuap.exe')) {
  [void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath (Join-Path $PkgDirMod64 $peName))
}
Invoke-Checked $Wdk.Inf2Cat @('/os:10_X64', "/driver:$PkgDirMod64")
$CatPathMod64 = Join-Path $PkgDirMod64 'viogpu3d.cat'
$sigMod64 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPathMod64 -DigestAlg 'sha256'
Copy-Item -Force $KmdModernMap64 (Join-Path $PkgDirMod64 'viogpu3d.map')

# 5d. Modern Win10+ WDDM 2.0/2.2 x86 package (pkg<Minor>-modern-x86)
$PkgDirMod86 = Join-Path $OutDir ("pkg$Minor-modern-x86")
if (Test-Path -LiteralPath $PkgDirMod86) { Remove-Item -Recurse -Force -LiteralPath $PkgDirMod86 }
New-Item -ItemType Directory -Force -Path $PkgDirMod86 | Out-Null

$KmdModVi86 = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($KmdModernSys86)
$KmdModVer86 = "{0}.{1}.{2}.{3}" -f $KmdModVi86.FileMajorPart, $KmdModVi86.FileMinorPart, $KmdModVi86.FileBuildPart, $KmdModVi86.FilePrivatePart
if ($KmdModVer86 -eq '0.0.0.0') { throw "Failed to read FileVersion from $KmdModernSys86" }

$InfSrcMod86 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_modern_x86.inf'
if (-not (Test-Path -LiteralPath $InfSrcMod86)) { throw "Missing modern x86 INF template: $InfSrcMod86" }
$InfDstMod86 = Join-Path $PkgDirMod86 'viogpu3d.inf'
Copy-Item -Force $InfSrcMod86 $InfDstMod86
(Get-Content -LiteralPath $InfDstMod86) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$KmdModVer86" } else { $_ } } |
  Set-Content -LiteralPath $InfDstMod86 -Encoding ascii

Copy-Item -Force $KmdModernSys86 (Join-Path $PkgDirMod86 'viogpu3d.sys')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDirMod86 'neptune_umd.dll')
Copy-Item -Force $VulkanVirtio86Dll (Join-Path $PkgDirMod86 'vulkan_virtio.dll')
Write-VirtioIcdJson -Path (Join-Path $PkgDirMod86 'virtio_icd.json') -LibraryPath '.\vulkan_virtio.dll'
Copy-Item -Force $Wgl86Dll (Join-Path $PkgDirMod86 'libgallium_wgl.dll')
# Preserve Microsoft's Authenticode signature on SDK dxil.dll (never re-sign).
Copy-Item -Force $Dxil86Dll (Join-Path $PkgDirMod86 'dxil.dll')
Copy-Item -Force $VgpusRv86 (Join-Path $PkgDirMod86 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp86 (Join-Path $PkgDirMod86 'viogpuap.exe')

foreach ($peName in @('viogpu3d.sys', 'neptune_umd.dll', 'vulkan_virtio.dll', 'libgallium_wgl.dll', 'vgpusrv.exe', 'viogpuap.exe')) {
  [void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath (Join-Path $PkgDirMod86 $peName))
}
Invoke-Checked $Wdk.Inf2Cat @('/os:10_X86', "/driver:$PkgDirMod86")
$CatPathMod86 = Join-Path $PkgDirMod86 'viogpu3d.cat'
$sigMod86 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPathMod86 -DigestAlg 'sha256'
Copy-Item -Force $KmdModernMap86 (Join-Path $PkgDirMod86 'viogpu3d.map')

if ($sig64.Thumbprint -ne $sigMod64.Thumbprint -or
    $sig64.Thumbprint -ne $sigMod86.Thumbprint) {
  throw ("Modern and Win7 catalogs were signed with different certificates: win7={0}, mod64={1}, mod86={2}" -f $sig64.Thumbprint, $sigMod64.Thumbprint, $sigMod86.Thumbprint)
}

# 5d-win8a. Win8.0/8.1 WDDM 1.2/1.3 x64 package (pkg<Minor>-win8)
$PkgDirWin864 = Join-Path $OutDir ("pkg$Minor-win8")
if (Test-Path -LiteralPath $PkgDirWin864) { Remove-Item -Recurse -Force -LiteralPath $PkgDirWin864 }
New-Item -ItemType Directory -Force -Path $PkgDirWin864 | Out-Null

$KmdWin8Vi64 = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($KmdWin8Sys64)
$KmdWin8Ver64 = "{0}.{1}.{2}.{3}" -f $KmdWin8Vi64.FileMajorPart, $KmdWin8Vi64.FileMinorPart, $KmdWin8Vi64.FileBuildPart, $KmdWin8Vi64.FilePrivatePart
if ($KmdWin8Ver64 -eq '0.0.0.0') { throw "Failed to read FileVersion from $KmdWin8Sys64" }

$InfSrcWin864 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_win8.inf'
if (-not (Test-Path -LiteralPath $InfSrcWin864)) { throw "Missing Win8 x64 INF template: $InfSrcWin864" }
$InfDstWin864 = Join-Path $PkgDirWin864 'viogpu3d.inf'
Copy-Item -Force $InfSrcWin864 $InfDstWin864
(Get-Content -LiteralPath $InfDstWin864) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$KmdWin8Ver64" } else { $_ } } |
  Set-Content -LiteralPath $InfDstWin864 -Encoding ascii

Copy-Item -Force $KmdWin8Sys64 (Join-Path $PkgDirWin864 'viogpu3d.sys')
Copy-Item -Force $Umd64Dll (Join-Path $PkgDirWin864 'neptune_umd.dll')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDirWin864 'neptune_umd_x86.dll')
Copy-Item -Force $VulkanVirtio64Dll (Join-Path $PkgDirWin864 'vulkan_virtio.dll')
Copy-Item -Force $VulkanVirtio86Dll (Join-Path $PkgDirWin864 'vulkan_virtio_x86.dll')
Write-VirtioIcdJson -Path (Join-Path $PkgDirWin864 'virtio_icd.json') -LibraryPath '.\vulkan_virtio.dll'
Write-VirtioIcdJson -Path (Join-Path $PkgDirWin864 'virtio_icd_x86.json') -LibraryPath '.\vulkan_virtio_x86.dll'
Copy-Item -Force $Wgl64Dll (Join-Path $PkgDirWin864 'libgallium_wgl.dll')
Copy-Item -Force $Wgl86Dll (Join-Path $PkgDirWin864 'libgallium_wgl_x86.dll')
Copy-Item -Force $VgpusRv64 (Join-Path $PkgDirWin864 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp64 (Join-Path $PkgDirWin864 'viogpuap.exe')

foreach ($peName in @('viogpu3d.sys', 'neptune_umd.dll', 'neptune_umd_x86.dll', 'vulkan_virtio.dll', 'vulkan_virtio_x86.dll', 'libgallium_wgl.dll', 'libgallium_wgl_x86.dll', 'vgpusrv.exe', 'viogpuap.exe')) {
  [void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath (Join-Path $PkgDirWin864 $peName))
}
Invoke-Checked $Wdk.Inf2Cat @('/os:8_X64,6_3_X64', "/driver:$PkgDirWin864")
$CatPathWin864 = Join-Path $PkgDirWin864 'viogpu3d.cat'
$sigWin864 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPathWin864 -DigestAlg 'sha256'
Copy-Item -Force $KmdWin8Map64 (Join-Path $PkgDirWin864 'viogpu3d.map')

# 5d-win8b. Win8.0/8.1 WDDM 1.2/1.3 x86 package (pkg<Minor>-win8-x86)
$PkgDirWin886 = Join-Path $OutDir ("pkg$Minor-win8-x86")
if (Test-Path -LiteralPath $PkgDirWin886) { Remove-Item -Recurse -Force -LiteralPath $PkgDirWin886 }
New-Item -ItemType Directory -Force -Path $PkgDirWin886 | Out-Null

$KmdWin8Vi86 = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($KmdWin8Sys86)
$KmdWin8Ver86 = "{0}.{1}.{2}.{3}" -f $KmdWin8Vi86.FileMajorPart, $KmdWin8Vi86.FileMinorPart, $KmdWin8Vi86.FileBuildPart, $KmdWin8Vi86.FilePrivatePart
if ($KmdWin8Ver86 -eq '0.0.0.0') { throw "Failed to read FileVersion from $KmdWin8Sys86" }

$InfSrcWin886 = Join-Path $SourceDir 'vendor\win7-drivers\viogpu3d_win8_x86.inf'
if (-not (Test-Path -LiteralPath $InfSrcWin886)) { throw "Missing Win8 x86 INF template: $InfSrcWin886" }
$InfDstWin886 = Join-Path $PkgDirWin886 'viogpu3d.inf'
Copy-Item -Force $InfSrcWin886 $InfDstWin886
(Get-Content -LiteralPath $InfDstWin886) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$KmdWin8Ver86" } else { $_ } } |
  Set-Content -LiteralPath $InfDstWin886 -Encoding ascii

Copy-Item -Force $KmdWin8Sys86 (Join-Path $PkgDirWin886 'viogpu3d.sys')
Copy-Item -Force $Umd86Dll (Join-Path $PkgDirWin886 'neptune_umd.dll')
Copy-Item -Force $VulkanVirtio86Dll (Join-Path $PkgDirWin886 'vulkan_virtio.dll')
Write-VirtioIcdJson -Path (Join-Path $PkgDirWin886 'virtio_icd.json') -LibraryPath '.\vulkan_virtio.dll'
Copy-Item -Force $Wgl86Dll (Join-Path $PkgDirWin886 'libgallium_wgl.dll')
Copy-Item -Force $VgpusRv86 (Join-Path $PkgDirWin886 'vgpusrv.exe')
Copy-Item -Force $ViogpuAp86 (Join-Path $PkgDirWin886 'viogpuap.exe')

foreach ($peName in @('viogpu3d.sys', 'neptune_umd.dll', 'vulkan_virtio.dll', 'libgallium_wgl.dll', 'vgpusrv.exe', 'viogpuap.exe')) {
  [void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath (Join-Path $PkgDirWin886 $peName))
}
Invoke-Checked $Wdk.Inf2Cat @('/os:8_X86,6_3_X86', "/driver:$PkgDirWin886")
$CatPathWin886 = Join-Path $PkgDirWin886 'viogpu3d.cat'
$sigWin886 = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath $CatPathWin886 -DigestAlg 'sha256'
Copy-Item -Force $KmdWin8Map86 (Join-Path $PkgDirWin886 'viogpu3d.map')

if ($sig64.Thumbprint -ne $sigWin864.Thumbprint -or
    $sig64.Thumbprint -ne $sigWin886.Thumbprint) {
  throw ("Win8 and Win7 catalogs were signed with different certificates: win7={0}, win8_64={1}, win8_86={2}" -f $sig64.Thumbprint, $sigWin864.Thumbprint, $sigWin886.Thumbprint)
}

# 5e. Windows XP SP3 x86 2D XDDM package (xp-x86: vagvbe.sys + viogpu_xp.inf [+ viogpu_xp.cat])
$PkgDirXp86 = Join-Path $OutDir 'xp-x86'
if (Test-Path -LiteralPath $PkgDirXp86) { Remove-Item -Recurse -Force -LiteralPath $PkgDirXp86 }
New-Item -ItemType Directory -Force -Path $PkgDirXp86 | Out-Null

$XpInfSrc = Join-Path $SourceDir 'drivers\xp-vbe\viogpu_xp.inf'
$XpInfDst = Join-Path $PkgDirXp86 'viogpu_xp.inf'
$XpDrvVer = "1.0.0.$Minor"
Copy-Item -Force $XpInfSrc $XpInfDst
(Get-Content -LiteralPath $XpInfDst) |
  ForEach-Object { if ($_ -match '^DriverVer=') { "DriverVer=$Date,$XpDrvVer" } else { $_ } } |
  Set-Content -LiteralPath $XpInfDst -Encoding ascii

$XpSysDst = Join-Path $PkgDirXp86 'vagvbe.sys'
Copy-Item -Force $XpVbeSys $XpSysDst
[void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath $XpSysDst)

$XpCatStatus = 'none'
$xpCatExit = 1
$prevEap = $ErrorActionPreference
try {
  $ErrorActionPreference = 'Continue'
  & $Wdk.Inf2Cat '/os:XP_X86' "/driver:$PkgDirXp86" 2>&1 | Out-Host
  $xpCatExit = $LASTEXITCODE
} finally {
  $ErrorActionPreference = $prevEap
}
if ($xpCatExit -eq 0 -and (Test-Path -LiteralPath (Join-Path $PkgDirXp86 'viogpu_xp.cat'))) {
  $sigXp = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath (Join-Path $PkgDirXp86 'viogpu_xp.cat') -DigestAlg 'sha1'
  if ($sigXp.Thumbprint -ne $sig64.Thumbprint) {
    throw ("XP catalog signed with different certificate: win7={0}, xp={1}" -f $sig64.Thumbprint, $sigXp.Thumbprint)
  }
  $XpCatStatus = 'signed-sha1'
} else {
  Write-Host "Note: Inf2Cat /os:XP_X86 unsupported on this WDK; stripping CatalogFile from staged viogpu_xp.inf (vagvbe.sys remains Authenticode-signed)."
  (Get-Content -LiteralPath $XpInfDst) |
    Where-Object { $_ -notmatch '^CatalogFile=' } |
    Set-Content -LiteralPath $XpInfDst -Encoding ascii
}
Copy-Item -Force $XpVbeMap (Join-Path $PkgDirXp86 'vagvbe.map')

# 5f. VirtIO-FS KMDF 1.9 driver packages (Win7 SHA-1 & Modern Win8/8.1/10/11 SHA-256, x64 + x86)
$VioFsVi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($VioFsSys64)
$VioFsVer = "{0}.{1}.{2}.{3}" -f $VioFsVi.FileMajorPart, $VioFsVi.FileMinorPart, $VioFsVi.FileBuildPart, $VioFsVi.FilePrivatePart
if ($VioFsVer -eq '0.0.0.0') { $VioFsVer = "100.90.104.$Minor" }

foreach ($trk in @(
  @{ Name = 'viofs-win7-x64';   Inf = 'viofs.inf';            Sys = $VioFsSys64; Os = '7_X64';                 Alg = 'sha1'   },
  @{ Name = 'viofs-win7-x86';   Inf = 'viofs_x86.inf';        Sys = $VioFsSys86; Os = '7_X86';                 Alg = 'sha1'   },
  @{ Name = 'viofs-modern-x64'; Inf = 'viofs_modern.inf';     Sys = $VioFsSys64; Os = '8_X64,6_3_X64,10_X64';  Alg = 'sha256' },
  @{ Name = 'viofs-modern-x86'; Inf = 'viofs_modern_x86.inf'; Sys = $VioFsSys86; Os = '8_X86,6_3_X86,10_X86';  Alg = 'sha256' }
)) {
  $pkg = Join-Path $OutDir $trk.Name
  if (Test-Path -LiteralPath $pkg) { Remove-Item -Recurse -Force -LiteralPath $pkg }
  New-Item -ItemType Directory -Force -Path $pkg | Out-Null

  $infSrc = Join-Path $SourceDir ("vendor\win7-drivers\$($trk.Inf)")
  if (-not (Test-Path -LiteralPath $infSrc)) { throw "Missing VioFS INF template: $infSrc" }
  $infDst = Join-Path $pkg 'viofs.inf'
  Copy-Item -Force $infSrc $infDst
  (Get-Content -LiteralPath $infDst) |
    ForEach-Object { if ($_ -match '^DriverVer\s*=') { "DriverVer       = $Date,$VioFsVer" } else { $_ } } |
    Set-Content -LiteralPath $infDst -Encoding ascii

  $sysDst = Join-Path $pkg 'viofs.sys'
  Copy-Item -Force $trk.Sys $sysDst
  [void](Sign-PeBinaryDual -Wdk $Wdk -SignContext $SignContext -PePath $sysDst)
  Invoke-Checked $Wdk.Inf2Cat @("/os:$($trk.Os)", "/driver:$pkg")
  $sigVioFs = Sign-CatalogFile -Wdk $Wdk -SignContext $SignContext -CatPath (Join-Path $pkg 'viofs.cat') -DigestAlg $trk.Alg
  if ($sigVioFs.Thumbprint -ne $sig64.Thumbprint) {
    throw ("VioFS catalog ({0}) signed with different certificate: win7={1}, viofs={2}" -f $trk.Name, $sig64.Thumbprint, $sigVioFs.Thumbprint)
  }
}

# 6. Write deterministic build-manifest.json (UTF-8 without BOM, LF) for CI & local ISO staging parity.
$BuildManifestObj = [ordered]@{
  schema_version = 1
  minor = $Minor
  date = $Date
  umd_version = $UmdVer
  driver_cert_mode = $sig64.Mode
  driver_cert_thumbprint = $sig64.Thumbprint
  xp_cat_status = $XpCatStatus
  drivers = [ordered]@{
    vista_x64  = "pkg$Minor-vista"
    vista_x86  = "pkg$Minor-vista-x86"
    win7_x64   = "pkg$Minor"
    win7_x86   = "pkg$Minor-x86"
    win8_x64   = "pkg$Minor-win8"
    win8_x86   = "pkg$Minor-win8-x86"
    modern_x64 = "pkg$Minor-modern"
    modern_x86 = "pkg$Minor-modern-x86"
    xp_x86     = 'xp-x86'
  }
  agent = [ordered]@{
    x64   = 'agent/vag-agent.exe'
    x86   = 'agent/vag-agent-x86.exe'
    setup = 'agent/Setup.exe'
  }
  viofs = [ordered]@{
    win7_x64   = 'viofs-win7-x64'
    win7_x86   = 'viofs-win7-x86'
    modern_x64 = 'viofs-modern-x64'
    modern_x86 = 'viofs-modern-x86'
  }
  virtiofs = [ordered]@{
    x64 = 'virtiofs/virtiofs.exe'
    x86 = 'virtiofs/virtiofs-x86.exe'
  }
  winfsp = [ordered]@{
    msi     = ('redist/' + $WinFsp.Filename)
    version = $WinFsp.Version
    sha256  = $WinFsp.Sha256
  }
  vulkan_loader = [ordered]@{
    x64 = 'vulkan-loader/x64/vulkan-1.dll'
    x86 = 'vulkan-loader/x86/vulkan-1.dll'
  }
}
if ($ProbeExe64 -and $ProbeExe86) {
  $BuildManifestObj['probe'] = [ordered]@{
    x64 = 'probe/d3dprobe.exe'
    x86 = 'probe/d3dprobe_x86.exe'
  }
}
if ($DxTestExe64 -and $DxTestExe86) {
  $BuildManifestObj['dxtest'] = [ordered]@{
    x64 = 'dxtest/vag_dxtest_x64.exe'
    x86 = 'dxtest/vag_dxtest_x86.exe'
  }
}
$BuildManifestPath = Join-Path $OutDir 'build-manifest.json'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$BuildManifestJson = (($BuildManifestObj | ConvertTo-Json -Depth 6) -replace "`r`n", "`n").TrimEnd("`n") + "`n"
[System.IO.File]::WriteAllText($BuildManifestPath, $BuildManifestJson, $Utf8NoBom)

Write-Host ("Driver packages ready: vista_x64={0}, vista_x86={1}, win7_x64={2}, win7_x86={3}, win8_x64={4}, win8_x86={5}, modern_x64={6}, modern_x86={7}, xp_x86={8} (cat={9}, DriverVer={10},{11}, cert_mode={12}, signer={13})" -f $PkgDirVista64, $PkgDirVista86, $PkgDir64, $PkgDir86, $PkgDirWin864, $PkgDirWin886, $PkgDirMod64, $PkgDirMod86, $PkgDirXp86, $XpCatStatus, $Date, $UmdVer, $sig64.Mode, $sig64.Subject)
Write-Host ("Guest Agents ready: x64={0}, x86={1}, setup={2}" -f $AgentExe64, $AgentExe86, $SetupExe)
Write-Host ("Build manifest ready: {0}" -f $BuildManifestPath)
