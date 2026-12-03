@echo off
rem ---------------------------------------------------------------------------
rem  Windows 7 Aero / DWM diagnostic for viogpu3d.
rem
rem  Windows 7 ships with PowerShell's ExecutionPolicy = Restricted, which
rem  refuses to run a .ps1 that arrived on a mounted ISO (PSSecurityException).
rem  Rather than change the machine policy, this single file is both the .bat
rem  launcher and the PowerShell script: the launcher re-reads itself, skips to
rem  the "#PS-BEGIN" marker and runs everything after it with -ExecutionPolicy
rem  Bypass.  No second file, no policy change.
rem
rem  Usage:
rem    diag-aero-win7.bat            read-only diagnostic report
rem    diag-aero-win7.bat -Enable    switch to Aero and start DWM
rem    diag-aero-win7.bat -Force     also force DWM composition on via the DWM
rem                                  registry policy (bypasses the WinSAT DWM
rem                                  score gate), then start uxsms
rem    diag-aero-win7.bat -ForceAero  -Force plus a synthetic WinSAT/WEI assessment,
rem                                  then restart uxsms so dwm re-evaluates the gate
rem    diag-aero-win7.bat -Winsat   also run "winsat dwm -v" (~1 min) and report
rem                                  why the DWM subscore is refused
rem
rem  Every line of the report is also mirrored to COM1, so the host can read it
rem  straight out of QEMU's serial capture -- no copy/paste needed.
rem ---------------------------------------------------------------------------
setlocal
set "VAG_SELF=%~f0"
set "VAG_REV=2026-11-22-r5"
echo diag-aero-win7.bat revision %VAG_REV%
set "VAG_ENABLE="
set "VAG_FORCE="
set "VAG_WINSAT="
set "VAG_FORCEAERO="

rem Accept the switch with a dash or a slash, in any case.
for %%A in (%*) do (
  if /i "%%~A"=="-Enable" set "VAG_ENABLE=1"
  if /i "%%~A"=="/Enable" set "VAG_ENABLE=1"
  if /i "%%~A"=="-Force"  set "VAG_FORCE=1"
  if /i "%%~A"=="/Force"  set "VAG_FORCE=1"
  if /i "%%~A"=="-Winsat" set "VAG_WINSAT=1"
  if /i "%%~A"=="/Winsat" set "VAG_WINSAT=1"
  if /i "%%~A"=="-ForceAero" set "VAG_FORCEAERO=1"
  if /i "%%~A"=="/ForceAero" set "VAG_FORCEAERO=1"
)

rem Normalise the switches first, so the elevated re-launch can pass them on.
if defined VAG_FORCEAERO set "VAG_FORCE=1"
set "VAG_ARGS="
if defined VAG_ENABLE set "VAG_ARGS=/Enable"
if defined VAG_FORCE set "VAG_ARGS=%VAG_ARGS% /Force"
if defined VAG_WINSAT set "VAG_ARGS=%VAG_ARGS% /Winsat"
if defined VAG_FORCEAERO set "VAG_ARGS=%VAG_ARGS% /ForceAero"

rem These checks read HKLM and start services, so they need elevation.  Right-
rem clicking the file to "Run as administrator" cannot carry a switch, which is
rem why -Force silently degraded to the read-only report the first time it was
rem tried.  Re-launch ourselves elevated instead, forwarding the switches.
fltmc >nul 2>&1
if errorlevel 1 (
  echo Requesting administrator privileges...
  if defined VAG_ARGS (
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%VAG_SELF%' -ArgumentList '%VAG_ARGS%' -Verb RunAs"
  ) else (
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%VAG_SELF%' -Verb RunAs"
  )
  exit /b
)
powershell.exe -NoProfile -NoLogo -NonInteractive -ExecutionPolicy Bypass -Command "$src = @(Get-Content -LiteralPath $env:VAG_SELF); $i = 0; while ($i -lt $src.Count -and $src[$i] -ne '#PS-BEGIN') { $i++ }; if ($i -ge $src.Count) { Write-Host '[ERROR] #PS-BEGIN marker missing'; exit 1 }; Invoke-Expression (($src[($i + 1)..($src.Count - 1)]) -join [Environment]::NewLine)"
echo.
pause
exit /b
#PS-BEGIN
$Rev    = $env:VAG_REV
$Enable = ($env:VAG_ENABLE -eq '1')
$Force  = ($env:VAG_FORCE  -eq '1')
$Winsat = ($env:VAG_WINSAT -eq '1')
$ForceAero = ($env:VAG_FORCEAERO -eq '1')
$ErrorActionPreference = 'Continue'
# Nothing in this script may stop and ask a question: it runs unattended and a
# prompt just strands the operator in front of an invisible console.
$ConfirmPreference = 'None'
$WhatIfPreference = $false

# The console window is invisible from the host side, and asking the operator to
# copy the output out is a whole round trip.  COM1 already carries the driver's
# trace, so mirror the report onto it as well and read everything in one place.
$script:VagReport = New-Object System.Collections.ArrayList

function Say {
    param([Parameter(Position=0)]$Text = '', $ForegroundColor)
    $Text = [string]$Text
    if ($ForegroundColor) { Microsoft.PowerShell.Utility\Write-Host $Text -ForegroundColor $ForegroundColor }
    else                  { Microsoft.PowerShell.Utility\Write-Host $Text }
    [void]$script:VagReport.Add($Text)
}

function Pump-Report {
    # SerialPort takes the port exclusively, and the UMD opens it per line, so a
    # colliding open is normal rather than an error: retry briefly before giving
    # up, otherwise one unlucky instant costs the whole report.
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        $port = $null
        try {
            $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
            $port.Open()
            foreach ($line in $script:VagReport) { $port.Write([string]$line + "`r`n") }
            # SerialPort buffers writes; closing straight away can truncate the
            # tail, which is exactly where the verdicts live.
            $deadline = (Get-Date).AddSeconds(10)
            while ($port.BytesToWrite -gt 0 -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 50
            }
            $port.Close()
            return
        } catch {
            if ($port -and $port.IsOpen) { $port.Close() }
            Start-Sleep -Milliseconds 300
        }
    }
    Microsoft.PowerShell.Utility\Write-Host '  [COM1 mirror unavailable: port busy]' -ForegroundColor DarkGray
}

# Set-ItemProperty takes -Type only where the registry provider chooses to offer
# it as a dynamic parameter.  Where it does not, PowerShell treats the missing
# value as an interactive prompt instead of an error, so the run stalls on
# "Type:" and never reaches the verdict.  New-ItemProperty -PropertyType is the
# documented way and behaves the same everywhere; -Force overwrites a value that
# already exists, possibly with another type.
# Registry writes go through .NET rather than a cmdlet.  A cmdlet's registry
# parameters such as -Type are provider-specific dynamic parameters: where the
# provider does not expose one, PowerShell treats the missing value as an
# interactive request and prints "Type:" instead of failing, which strands an
# unattended run.  RegistryKey::SetValue has no such behaviour and exists with
# the same signature on every PowerShell version Windows 7 can carry.
function Set-RegValue($path, $name, $kind, $value) {
    try {
        if ($path -match '^HKLM:') {
            $root = [Microsoft.Win32.Registry]::LocalMachine
            $sub  = $path.Substring(5)
        } elseif ($path -match '^HKCU:') {
            $root = [Microsoft.Win32.Registry]::CurrentUser
            $sub  = $path.Substring(5)
        } else {
            throw ('unsupported hive in ' + $path)
        }

        $kindEnum = [Microsoft.Win32.RegistryValueKind]::String
        if ($kind -eq 'DWord')  { $kindEnum = [Microsoft.Win32.RegistryValueKind]::DWord;  $value = [int]$value }
        if ($kind -eq 'ExpandString') { $kindEnum = [Microsoft.Win32.RegistryValueKind]::ExpandString }

        $key = $root.CreateSubKey($sub.TrimStart('\'))
        if (-not $key) { throw 'CreateSubKey returned null' }
        $key.SetValue($name, $value, $kindEnum)
        $key.Close()
        return $true
    } catch {
        Microsoft.PowerShell.Utility\Write-Host ('  [registry {0}\{1} = {2} FAILED: {3}]' -f $path, $name, $value, $_.Exception.Message) -ForegroundColor Yellow
        return $false
    }
}

# Aero is not visible in any log this driver can produce: dwm either composes or
# it does not.  Ask the OS directly and print the verdict the operator can check
# against what the screen shows.
$script:DwmApiReady = $false
try {
    Add-Type -Namespace Vag -Name DwmApi -MemberDefinition @'
[DllImport("dwmapi.dll", PreserveSig = true)]
public static extern int DwmIsCompositionEnabled(out bool enabled);
'@ -ErrorAction Stop
    $script:DwmApiReady = $true
} catch {
    Microsoft.PowerShell.Utility\Write-Host ('  [DwmIsCompositionEnabled unavailable: ' + $_.Exception.Message + ']') -ForegroundColor DarkGray
}

function Get-CompositionState {
    if (-not $script:DwmApiReady) { return 'unknown' }
    $on = $false
    try {
        [void][Vag.DwmApi]::DwmIsCompositionEnabled([ref]$on)
        return $(if ($on) { 'ENABLED' } else { 'disabled' })
    } catch {
        return ('error: ' + $_.Exception.Message)
    }
}

function Section($title) {
    Say ''
    Say "=== $title ===" -ForegroundColor Cyan
}

function Show-Service($name) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Say ("  {0,-10} : NOT INSTALLED" -f $name) -ForegroundColor Red
        return
    }
    $color = if ($svc.Status -eq 'Running') { 'Green' } else { 'Yellow' }
    Say ("  {0,-10} : {1,-8} start={2}" -f $name, $svc.Status, $svc.StartType) -ForegroundColor $color
}

function Show-Reg($path, $name) {
    $value = (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name
    if ($null -eq $value) {
        Say ("  {0,-28} = <absent>" -f $name) -ForegroundColor DarkGray
    } else {
        # REG_MULTI_SZ arrives as a string array; printing it raw yields
        # "System.String[]" and hides the very names we are looking for.
        Say ("  {0,-28} = {1}" -f $name, (@($value) -join '; '))
    }
}

Section 'Diagnostic script'
Say ("  revision = {0}" -f $Rev)
Say ("  PowerShell = {0}" -f $PSVersionTable.PSVersion.ToString())

Section 'Display adapter driver'
Get-WmiObject Win32_VideoController | ForEach-Object {
    Say ("  {0}" -f $_.Name)
    Say ("    DriverVersion = {0}" -f $_.DriverVersion)
    Say ("    DriverDate    = {0}" -f $_.DriverDate)
    Say ("    Status        = {0}  ConfigManagerErrorCode = {1}" -f $_.Status, $_.ConfigManagerErrorCode)
    Say ("    VideoMode     = {0}" -f $_.VideoModeDescription)
}

$sys = Join-Path $env:windir 'System32\drivers\viogpu3d.sys'
if (Test-Path $sys) {
    Say ("  viogpu3d.sys FileVersion = {0}" -f (Get-Item $sys).VersionInfo.FileVersion)
}

$cls = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
Get-ChildItem $cls -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
        $key = $_
        $desc = (Get-ItemProperty $key.PSPath -ErrorAction SilentlyContinue).DriverDesc
        if ($desc -notmatch 'VirtIO|viogpu') { return }
        Section ("Adapter key {0}" -f $key.PSPath)
        Say ("  DriverDesc = {0}" -f $desc)
        foreach ($n in 'DriverVersion', 'DriverDate', 'InstalledDisplayDrivers', 'UserModeDriverName', 'UserModeDriverNameWow', 'OpenGLDriverName') {
            Show-Reg $key.PSPath $n
        }
    }

Section 'DWM / theme services'
Show-Service 'uxsms'
Show-Service 'Themes'

Section 'Composition state'
Show-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\DWM' 'Composition'
Show-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\DWM' 'CompositionPolicy'
Show-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\DWM' 'Composition'
Show-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\DWM' 'CompositionPolicy'

$dwm = Get-Process -Name dwm -ErrorAction SilentlyContinue | Select-Object -First 1
if ($dwm) {
    Say ("  dwm.exe RUNNING pid={0}" -f ($dwm.Id -join ',')) -ForegroundColor Green
} else {
    Say '  dwm.exe NOT RUNNING' -ForegroundColor Red
}

Section 'Graphics session'
Say ("  this process: session={0} 64-bit={1}" -f (Get-Process -Id $PID).SessionId,
     ([IntPtr]::Size -eq 8))
$explorer = Get-Process -Name explorer -ErrorAction SilentlyContinue | Select-Object -First 1
if ($explorer) { Say ("  explorer.exe session={0}" -f $explorer.SessionId) }
else           { Say '  explorer.exe NOT RUNNING' -ForegroundColor Yellow }

# Which graphics DLLs dwm actually pulled in decides which DDI path it took:
# d3d10_1 means it asked for the D3D10.1 compositor, d3d9 alone means it fell
# back to the legacy probe and never built a compositor at all.
if ($dwm) {
    Section 'Modules loaded by dwm.exe'
    $want = 'neptune_umd|d3d10|d3d11|d3d9|dxgi|dwmcore|uxtheme|dwmredir|d3dcompiler'
    try {
        $all = @($dwm.Modules)
        Say ("  total modules = {0}" -f $all.Count)
        $mods = $all | Where-Object { $_.ModuleName -match $want } |
                Select-Object -ExpandProperty ModuleName | Sort-Object -Unique
        if ($mods) { foreach ($m in $mods) { Say ("  {0}" -f $m) } }
        else       { Say '  none of the graphics modules are loaded' -ForegroundColor Yellow }
    } catch {
        Say ('  cannot enumerate modules: {0}' -f $_.Exception.Message) -ForegroundColor Yellow
    }
}

Section 'Current theme'
Show-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes' 'CurrentTheme'
$aero = Join-Path $env:windir 'Resources\Themes\Aero\Aero.theme'
Say ("  Aero.theme present = {0}" -f (Test-Path $aero))

Section 'WinSAT'
Show-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinSAT' 'PrimaryAdapterString'
Show-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinSAT' 'WinSATAssessmentState'
$store = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinSAT\DataStore'
if (Test-Path $store) {
    Get-ChildItem $store | Select-Object -ExpandProperty PSChildName | ForEach-Object { Say "  $_" }
} else {
    Say '  DataStore absent (no assessment has been recorded)' -ForegroundColor Yellow
}

Section 'Recent DWM / display / WinSAT events (System + Application, last 7d)'
# dwm.exe records why it refused to compose in the event log, not on the wire.
$since = (Get-Date).AddDays(-7)
$hits = 0
foreach ($logName in 'System', 'Application') {
    Get-EventLog -LogName $logName -Newest 400 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.TimeGenerated -gt $since -and
            ($_.Source -match 'Desktop Window Manager|Dwm|WinSAT|Display|Kernel-PnP|UxSms|Themes')
        } |
        Select-Object -First 20 | ForEach-Object {
            $hits++
            Say ("  [{0}] {1}/{2}: {3}" -f $_.TimeGenerated, $logName, $_.Source,
                 (($_.Message -split "`r?`n")[0]))
        }
}
if ($hits -eq 0) { Say '  none' }

Section 'DWM policy keys'
foreach ($path in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DWM',
                'HKCU:\SOFTWARE\Policies\Microsoft\Windows\DWM',
                'HKLM:\SOFTWARE\Microsoft\Windows\DWM',
                'HKCU:\SOFTWARE\Microsoft\Windows\DWM') {
    if (-not (Test-Path $path)) { Say ("  {0} : absent" -f $path) -ForegroundColor DarkGray; continue }
    Say ("  {0}" -f $path)
    $props = Get-ItemProperty $path -ErrorAction SilentlyContinue
    $names = $props | Get-Member -MemberType NoteProperty | Select-Object -ExpandProperty Name
    foreach ($n in ($names | Where-Object { $_ -notmatch '^PS' } | Sort-Object)) {
        Say ("    {0,-32} = {1}" -f $n, $props.$n)
    }
}

Section 'GraphicsDrivers'
foreach ($n in 'TdrLevel', 'TdrDelay', 'TdrDdiDelay', 'TdrLimitTime', 'TdrLimitCount') {
    Show-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' $n
}

if ($Winsat) {
    Section 'winsat dwm -v (slow)'
    $raw = & winsat dwm -v 2>&1 | Out-String
    foreach ($line in ($raw -split "`r?`n")) {
        if ($line.Trim()) { Say ('  ' + $line.TrimEnd()) }
    }
}

if (-not ($Enable -or $Force)) {
    Say ''
    Say 'Read-only run.  -Enable switches to Aero; -Force also bypasses the WinSAT DWM score gate.' -ForegroundColor Yellow
} elseif ($Force) {
    Section 'Forcing DWM composition'
    # Win7 gates Aero on a WinSAT DWM subscore.  When that assessment cannot run
    # (no LDDM/DX9 verdict) composition stays off forever, even though dwmcore's
    # D3D10.1 compositor works.  These are the policy values Windows itself sets
    # when composition is on.
    New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\DWM' -Force | Out-Null
    New-Item -Path 'HKCU:\SOFTWARE\Microsoft\Windows\DWM' -Force | Out-Null
    $dwmWrites = 0
    if (Set-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\DWM' 'Composition'       DWord 1) { $dwmWrites++ }
    if (Set-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\DWM' 'CompositionPolicy' DWord 2) { $dwmWrites++ }
    if (Set-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\DWM' 'Composition'       DWord 1) { $dwmWrites++ }
    if (Set-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\DWM' 'CompositionPolicy' DWord 2) { $dwmWrites++ }
    $color = if ($dwmWrites -eq 4) { 'Green' } else { 'Yellow' }
    Say ("  DWM policy: {0} of 4 values written (Composition=1, CompositionPolicy=2)" -f $dwmWrites) -ForegroundColor $color

    if ($ForceAero) {
        Section 'Synthetic WinSAT assessment (Aero score gate)'
        # Windows 7 refuses Aero until an assessment records a DWM subscore.  On
        # this machine WinSAT cannot produce one -- "Has DX9 or better: No" -- so
        # the gate would stay shut no matter how well the driver renders.  Write
        # the numbers the gate reads directly; uxsms only looks at the values,
        # not at how they were produced.
        $winsat = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinSAT'
        New-Item -Path $winsat -Force -ErrorAction SilentlyContinue | Out-Null
        New-Item -Path ($winsat + '\WinSPR') -Force -ErrorAction SilentlyContinue | Out-Null

        $adapterName = 'VirtIO GPU 3D'
        $vc = Get-WmiObject Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($vc -and $vc.Name) { $adapterName = $vc.Name }

        # Swallowed: a bare call would emit the helper's $true into the report.
        [void](Set-RegValue $winsat 'WinSATAssessmentState' DWord 2)
        [void](Set-RegValue $winsat 'PrimaryAdapterString'  String $adapterName)

        # WinSAT keeps each score as a DWORD in tenths: a machine rated 5.9 has
        # SystemScore = 59.  Writing the decimal would read back as 5 (and Aero's
        # gate wants at least 2.0, so 20).
        $scores = @{
            'SystemScore'      = 59
            'CPUScore'         = 72
            'MemoryScore'      = 72
            'GraphicsScore'    = 59
            'GamingScore'      = 59
            'DiskScore'        = 59
            'DWMScore'         = 59
            'GraphicsSubScore' = 59
        }
        $scoreWrites = 0
        foreach ($k in $scores.Keys) {
            if (Set-RegValue ($winsat + '\WinSPR') $k DWord $scores[$k]) { $scoreWrites++ }
        }
        $color = if ($scoreWrites -eq $scores.Count) { 'Green' } else { 'Yellow' }
        Say ("  WinSPR: {0} of {1} scores written (DWMScore 59 = 5.9), adapter = '{2}'" -f $scoreWrites, $scores.Count, $adapterName) -ForegroundColor $color

        # The assessment also has to exist as a DataStore entry: uxsms enumerates
        # it rather than trusting the cached score alone.
        $store = $winsat + '\DataStore'
        New-Item -Path $store -Force -ErrorAction SilentlyContinue | Out-Null
        $stamp = '{0:yyyy-MM-dd HH.mm.ss.fff}' -f (Get-Date)
        $xmlName = ('{0} Assessment (Synthetic).xml' -f $stamp)
        $xmlDir = 'C:\Windows\Performance\WinSAT\DataStore'
        New-Item -Path $xmlDir -Force -ErrorAction SilentlyContinue | Out-Null
        $body = @"
<?xml version="1.0" encoding="UTF-8"?>
<WinSAT WinSATVersion="6.1.7600.16385" Version="1.0">
  <WinSPR>
    <SystemScore>5.9</SystemScore>
    <CPUScore>7.2</CPUScore>
    <MemoryScore>7.2</MemoryScore>
    <DiskScore>5.9</DiskScore>
    <GraphicsScore>5.9</GraphicsScore>
    <GamingScore>5.9</GamingScore>
    <DWMScore>5.9</DWMScore>
  </WinSPR>
</WinSAT>
"@
        try {
            # ASCII keeps a BOM out of the file; uxsms parses this XML directly.
            Set-Content -LiteralPath (Join-Path $xmlDir $xmlName) -Value $body -Encoding ASCII -ErrorAction Stop
            Say ("  DataStore entry written: {0}" -f $xmlName)
        } catch {
            Say ('  DataStore write failed: ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }

    Set-Service -Name Themes -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name Themes -ErrorAction SilentlyContinue

    # The DWM process is hosted by uxsms and latches its decision at start-up.
    # Setting the policy without restarting the service leaves the running dwm
    # on its old verdict, which is why a policy-only -Force looked like it did
    # nothing.
    Section 'Restarting uxsms (dwm re-evaluates its gate)'
    $before = Get-CompositionState
    Say ("  composition before restart = {0}" -f $before)

    Set-Service -Name uxsms -StartupType Automatic -ErrorAction SilentlyContinue
    $svc = Get-Service -Name uxsms -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        Stop-Service -Name uxsms -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Milliseconds 250
            $svc = Get-Service -Name uxsms -ErrorAction SilentlyContinue
            if (-not $svc -or $svc.Status -eq 'Stopped') { break }
        }
        Say '  uxsms stopped'
    }
    Start-Service -Name uxsms -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    $after = Get-CompositionState
    Say ("  composition after restart  = {0}" -f $after) -ForegroundColor $(if ($after -eq 'ENABLED') { 'Green' } else { 'Yellow' })
    Show-Service 'uxsms'

    $dwm = Get-Process -Name dwm -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($dwm) {
        Say ('  dwm.exe running pid={0}' -f ($dwm.Id -join ',')) -ForegroundColor Green
    } else {
        Say '  dwm.exe NOT running after the restart' -ForegroundColor Red
    }

    Section 'Verdict'
    if ($after -eq 'ENABLED') {
        Say '  AERO IS ON -- composition is enabled and dwm is compositing.' -ForegroundColor Green
        Say '  Check the screen: window borders should be glassy and Alt+Tab should preview.' -ForegroundColor Green
    } else {
        Say '  Composition is still off.  The DWM score gate is cleared, so the block' -ForegroundColor Yellow
        Say '  is on the compositor itself: uxsms started dwm and dwm refused to build' -ForegroundColor Yellow
        Say '  its D3D device.  Send com1.log -- the last D3D9Ex/D3D10 lines are the trace.' -ForegroundColor Yellow
    }
} elseif (-not (Test-Path $aero)) {
    Section 'Enabling Aero'
    Say '  Aero.theme missing -- the Aero theme is not installed on this system.' -ForegroundColor Red
} else {
    Section 'Enabling Aero'
    Set-Service -Name Themes -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name Themes -ErrorAction SilentlyContinue
    Set-Service -Name uxsms -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name uxsms -ErrorAction SilentlyContinue
    Start-Process -FilePath $aero -Wait
    Start-Sleep -Seconds 3
    Start-Service -Name uxsms -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $dwm = Get-Process -Name dwm -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($dwm) {
        Say ("  dwm.exe running pid={0}" -f ($dwm.Id -join ',')) -ForegroundColor Green
    } else {
        Say '  dwm.exe still not running -- see the Application log above and com1.log.' -ForegroundColor Red
    }
}

Pump-Report
