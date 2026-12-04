param(
  [Parameter(Mandatory=$true)][string]$Minor,   # e.g. 58074
  [string]$Date = '11/22/2026',
  [string]$Pfx = 'C:\Dev\build\VAGWin7Test.pfx'
)
$ErrorActionPreference = 'Stop'
$ver = "8.17.1.$Minor"
$repo = 'Z:\Projects\VirtualAeroGlassOnAppleSilicon'
$src  = Join-Path $repo 'Source\Build\Win7-Drivers\viogpu3d'
$pkg  = Join-Path $repo ("Source\Build\Win7-Drivers\pkg" + $Minor)
$built = Join-Path $repo 'Source\Build\GPU-src\viogpu-wddm\viogpu3d\objfre_win10_amd64\amd64\viogpu3d.sys'
$umd64 = 'C:\Dev\build\mesa-win7-x64\src\virtio\neptune\triton\neptune_umd.dll'
$umd86 = 'C:\Dev\build\mesa-win7-x86\src\virtio\neptune\triton\neptune_umd.dll'
New-Item -ItemType Directory -Force -Path $pkg | Out-Null
Copy-Item -Force (Join-Path $src 'viogpu3d.inf') (Join-Path $pkg 'viogpu3d.inf')
Copy-Item -Force $built (Join-Path $pkg 'viogpu3d.sys')
if (Test-Path $umd64) {
  Copy-Item -Force $umd64 (Join-Path $src 'neptune_umd.dll')
}
if (Test-Path $umd86) {
  Copy-Item -Force $umd86 (Join-Path $src 'neptune_umd_x86.dll')
}
foreach ($f in @('neptune_umd.dll','neptune_umd_x86.dll','vgpusrv.exe','viogpuap.exe')) {
  Copy-Item -Force (Join-Path $src $f) (Join-Path $pkg $f)
}
foreach ($f in @('viogpu3d.sys','neptune_umd.dll','neptune_umd_x86.dll')) {
  $p = Join-Path $pkg $f
  $h = (Get-FileHash -Algorithm SHA256 $p).Hash.Substring(0,12)
  $fi = Get-Item $p
  Write-Output ("  {0,-20} {1,9} bytes  sha256={2}  mtime={3}" -f $f, $fi.Length, $h, $fi.LastWriteTime.ToString('s'))
}
$inf = Join-Path $pkg 'viogpu3d.inf'
(Get-Content -LiteralPath $inf) | ForEach-Object { if ($_ -match '^DriverVer=') { 'DriverVer=' + $Date + ',' + $ver } else { $_ } } | Set-Content -LiteralPath $inf -Encoding ascii

$kits = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0'
& (Join-Path $kits 'x86\Inf2Cat.exe') /os:7_X64 ('/driver:' + $pkg) | Select-Object -Last 2
if ($LASTEXITCODE -ne 0) { throw 'Inf2Cat failed' }

$cat = Join-Path $pkg 'viogpu3d.cat'
$signed = $false
# The Windows 7 guest already trusts the virtio test root (earlier driver packages were signed
# with it), so sign with that certificate when the repository has it.
# The Windows 7 guest already trusts the WDK test certificate (86645069...), which is what the
# earlier packages 58069-58071 were signed with, so prefer it when it is present.
$wdk = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match 'WDKTestCert' } | Select-Object -First 1
if ($wdk) {
  & (Join-Path $kits 'x64\signtool.exe') sign /sha1 $wdk.Thumbprint /fd sha1 $cat 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 0) { $signed = $true; Write-Output ('signed with WDK test cert ' + $wdk.Thumbprint) }
}
$repoCert = Join-Path $repo 'Source\Build\GPU-src\viogpu-wddm\build\VirtIOTestCert.pfx'
if (-not $signed -and (Test-Path $repoCert)) {
  & certutil -user -f -importPFX -p '' $repoCert 2>&1 | Out-Null
  # The certificate's subject reads "CN=Virto test certificate" (sic), so match loosely.
  $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match 'Virt' } | Select-Object -First 1
  if ($cert) {
    & (Join-Path $kits 'x64\signtool.exe') sign /sha1 $cert.Thumbprint /fd sha1 $cat 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $signed = $true; Write-Output ('signed with ' + $cert.Subject) }
  }
}
if ($env:VAG_PFX_PASSWORD -and (Test-Path $Pfx)) {
  & (Join-Path $kits 'x64\signtool.exe') sign /f $Pfx /p $env:VAG_PFX_PASSWORD /fd sha1 $cat 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 0) { $signed = $true }
}
if (-not $signed) {
  # Fall back to a self-signed code-signing certificate: the Win7 test guest runs
  # with testsigning on, so an untrusted publisher is enough to get past the
  # "Windows can't verify this driver's publisher" prompt.
  $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
          Where-Object { $_.Subject -eq 'CN=VAG Test Signing' } | Select-Object -First 1
  if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=VAG Test Signing' -CertStoreLocation Cert:\CurrentUser\My
  }
  & (Join-Path $kits 'x64\signtool.exe') sign /sha1 $cert.Thumbprint /fd sha1 $cat 2>&1 | Select-Object -Last 2
  if ($LASTEXITCODE -eq 0) { $signed = $true }
}
Write-Output ("packed " + $pkg + " signed=" + $signed)
