param(
  [Parameter(Mandatory=$true)][string]$Minor,   # e.g. 58074
  [string]$Date = (Get-Date).ToUniversalTime().ToString('MM/dd/yyyy'),
  [string]$Repo = '',
  [string]$SrcDir = '',
  [string]$OutPkgDir = '',
  [string]$KmdPath = '',
  [string]$Umd64Path = '',
  [string]$Umd86Path = '',
  [string]$Pfx = '',
  [string]$PfxPassword = $env:VAG_PFX_PASSWORD
)
$ErrorActionPreference = 'Stop'
$ver = "8.17.1.$Minor"
if (-not $Repo) {
  if ($env:VAG_REPO) {
    $Repo = $env:VAG_REPO
  } else {
    $Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
  }
}
if (-not $SrcDir) { $SrcDir = Join-Path $Repo 'Source\Build\Win7-Drivers\viogpu3d' }
if (-not $OutPkgDir) { $OutPkgDir = Join-Path $Repo ("Source\Build\Win7-Drivers\pkg" + $Minor) }
if (-not $KmdPath) { $KmdPath = Join-Path $Repo 'Source\Build\GPU-src\viogpu-wddm\viogpu3d\objfre_win10_amd64\amd64\viogpu3d.sys' }
if (-not $Umd64Path) { $Umd64Path = 'C:\Dev\build\mesa-win7-x64\src\virtio\neptune\triton\neptune_umd.dll' }
if (-not $Umd86Path) { $Umd86Path = 'C:\Dev\build\mesa-win7-x86\src\virtio\neptune\triton\neptune_umd.dll' }

New-Item -ItemType Directory -Force -Path $OutPkgDir | Out-Null
$infSrc = Join-Path $SrcDir 'viogpu3d.inf'
if (-not (Test-Path $infSrc)) {
  $infSrc = Join-Path $Repo 'Source\vendor\win7-drivers\viogpu3d.inf'
}
Copy-Item -Force $infSrc (Join-Path $OutPkgDir 'viogpu3d.inf')
Copy-Item -Force $KmdPath (Join-Path $OutPkgDir 'viogpu3d.sys')

if ($Umd64Path -and (Test-Path $Umd64Path)) {
  $dst64 = Join-Path $SrcDir 'neptune_umd.dll'
  if ((Resolve-Path $Umd64Path).Path -ne $dst64) {
    Copy-Item -Force $Umd64Path $dst64
  }
}
if ($Umd86Path -and (Test-Path $Umd86Path)) {
  $dst86 = Join-Path $SrcDir 'neptune_umd_x86.dll'
  if ((Resolve-Path $Umd86Path).Path -ne $dst86) {
    Copy-Item -Force $Umd86Path $dst86
  }
}
foreach ($f in @('neptune_umd.dll','neptune_umd_x86.dll','vgpusrv.exe','viogpuap.exe')) {
  Copy-Item -Force (Join-Path $SrcDir $f) (Join-Path $OutPkgDir $f)
}
foreach ($f in @('viogpu3d.sys','neptune_umd.dll','neptune_umd_x86.dll')) {
  $p = Join-Path $OutPkgDir $f
  $h = (Get-FileHash -Algorithm SHA256 $p).Hash.Substring(0,12)
  $fi = Get-Item $p
  Write-Output ("  {0,-20} {1,9} bytes  sha256={2}  mtime={3}" -f $f, $fi.Length, $h, $fi.LastWriteTime.ToString('s'))
}
$inf = Join-Path $OutPkgDir 'viogpu3d.inf'
(Get-Content -LiteralPath $inf) | ForEach-Object { if ($_ -match '^DriverVer=') { 'DriverVer=' + $Date + ',' + $ver } else { $_ } } | Set-Content -LiteralPath $inf -Encoding ascii

$kitsBinRoot = 'C:\Program Files (x86)\Windows Kits\10\bin'
$kits = Get-ChildItem -Path $kitsBinRoot -Directory -ErrorAction SilentlyContinue |
  Where-Object {
    $_.Name -match '^10\.0\.' -and
    (Test-Path (Join-Path $_.FullName 'x86\Inf2Cat.exe')) -and
    (Test-Path (Join-Path $_.FullName 'x64\signtool.exe'))
  } |
  Sort-Object { [version]$_.Name } -Descending |
  Select-Object -First 1 -ExpandProperty FullName
if (-not $kits) {
  throw "Windows Kits 10 bin directory with x86\Inf2Cat.exe and x64\signtool.exe not found under $kitsBinRoot"
}

& (Join-Path $kits 'x86\Inf2Cat.exe') /os:7_X64 ('/driver:' + $OutPkgDir) | Select-Object -Last 2
if ($LASTEXITCODE -ne 0) { throw 'Inf2Cat failed' }

$cat = Join-Path $OutPkgDir 'viogpu3d.cat'
$signtool = Join-Path $kits 'x64\signtool.exe'
$signed = $false

if ($Pfx -and (Test-Path $Pfx)) {
  $signArgs = @('sign', '/f', $Pfx)
  if ($PfxPassword) { $signArgs += @('/p', $PfxPassword) }
  $signArgs += @('/fd', 'sha1', $cat)
  & $signtool @signArgs 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 0) { $signed = $true; Write-Output ('signed with PFX ' + $Pfx) }
}

if (-not $signed) {
  $wdk = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match 'WDKTestCert' } | Select-Object -First 1
  if ($wdk) {
    & $signtool sign /sha1 $wdk.Thumbprint /fd sha1 $cat 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $signed = $true; Write-Output ('signed with WDK test cert ' + $wdk.Thumbprint) }
  }
}

$repoCert = Join-Path $Repo 'Source\Build\GPU-src\viogpu-wddm\build\VirtIOTestCert.pfx'
if (-not $signed -and (Test-Path $repoCert)) {
  & certutil -user -f -importPFX -p '' $repoCert 2>&1 | Out-Null
  $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match 'Virt' } | Select-Object -First 1
  if ($cert) {
    & $signtool sign /sha1 $cert.Thumbprint /fd sha1 $cat 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $signed = $true; Write-Output ('signed with ' + $cert.Subject) }
  }
}

if (-not $signed) {
  $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
          Where-Object { $_.Subject -eq 'CN=VAG Test Signing' } | Select-Object -First 1
  if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=VAG Test Signing' -CertStoreLocation Cert:\CurrentUser\My
  }
  & $signtool sign /sha1 $cert.Thumbprint /fd sha1 $cat 2>&1 | Select-Object -Last 2
  if ($LASTEXITCODE -eq 0) { $signed = $true }
}
if (-not $signed) { throw 'Failed to sign viogpu3d.cat' }
Write-Output ("packed " + $OutPkgDir + " signed=" + $signed)
