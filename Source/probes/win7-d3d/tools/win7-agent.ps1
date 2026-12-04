# Windows 7 guest agent for relay-server.py (v2, PowerShell 2.0 compatible).
#
# Installed persistently via install-win7-agent.ps1 (ONLOGON, HIGHEST privileges),
# or launched manually for bootstrap:
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\vag\win7-agent.ps1
#
# Protocol (zero external JSON dependencies for bare Win7 SP1):
#   POST /hello                      key=value lines (pid, user, host, elevated, boot_id, driver, ver=2)
#   GET  /cmd?v=2                    "" or "JOB2 <id> <kind> <base64-payload>"
#   POST /out?job=<id>&rc=<n>&ms=<m> UTF-8 stdout+stderr
#   POST /up?name=<filename>         raw file upload

$ErrorActionPreference = 'Continue'
$base = 'http://10.0.2.2:8765'
$agentVer = '2'

try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

function New-WebClient {
    $c = New-Object Net.WebClient
    $c.Headers.Add('User-Agent', 'vag-agent/2')
    return $c
}

function Post-Bytes([string]$u, [byte[]]$b) {
    $c = New-WebClient
    try {
        $c.UploadData($u, 'POST', $b) | Out-Null
        return $true
    } catch {
        return $false
    } finally {
        $c.Dispose()
    }
}

function Get-Text([string]$u) {
    $c = New-WebClient
    try {
        return $c.DownloadString($u)
    } catch {
        return $null
    } finally {
        $c.Dispose()
    }
}

function Download-File([string]$u, [string]$dst) {
    $dir = Split-Path -Parent $dst
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $c = New-WebClient
    try {
        $c.DownloadFile($u, $dst)
        return $true
    } catch {
        return $false
    } finally {
        $c.Dispose()
    }
}

function Test-IsElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-BootId {
    try {
        $os = Get-WmiObject Win32_OperatingSystem
        if ($os -and $os.LastBootUpTime) { return $os.LastBootUpTime.Substring(0, 14) }
    } catch { }
    return 'unknown'
}

function Get-VioGpuDriverVersion {
    try {
        $d = Get-WmiObject Win32_PnPSignedDriver | Where-Object { $_.DeviceID -match 'VEN_1AF4&DEV_1050' } | Select-Object -First 1
        if ($d -and $d.DriverVersion) { return $d.DriverVersion }
    } catch { }
    try {
        $sys = 'C:\Windows\System32\drivers\viogpu3d.sys'
        if (Test-Path $sys) { return (Get-Item $sys).VersionInfo.FileVersion }
    } catch { }
    return 'none'
}

function Send-Hello {
    $elev = Test-IsElevated
    $bootId = Get-BootId
    $drv = Get-VioGpuDriverVersion
    $lines = @(
        "ver=$agentVer"
        "pid=$PID"
        "user=$env:USERNAME"
        "host=$env:COMPUTERNAME"
        "elevated=$elev"
        "boot_id=$bootId"
        "ps=$($PSVersionTable.PSVersion.ToString())"
        "driver=$drv"
    )
    $body = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))
    Post-Bytes "$base/hello" $body | Out-Null
}

function Run-InstallPkg([string]$pkgName) {
    $pkgRoot = Join-Path 'C:\vag\pkgs' $pkgName
    New-Item -ItemType Directory -Force -Path $pkgRoot | Out-Null
    $log = New-Object System.Collections.ArrayList
    $manifest = Get-Text "$base/pkg/$pkgName/manifest.txt"
    if (-not $manifest) {
        [void]$log.Add("ERROR: failed to download /pkg/$pkgName/manifest.txt")
        return @{ rc = 2; out = ($log -join "`r`n") }
    }
    $files = $manifest -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 }
    foreach ($f in $files) {
        $fn = $f.Trim()
        $dst = Join-Path $pkgRoot $fn
        if (-not (Download-File "$base/pkg/$pkgName/$fn" $dst)) {
            [void]$log.Add("ERROR: download failed for $fn")
            return @{ rc = 3; out = ($log -join "`r`n") }
        }
        [void]$log.Add("downloaded $fn ($((Get-Item $dst).Length) bytes)")
    }

    $inf = Join-Path $pkgRoot 'viogpu3d.inf'
    if (-not (Test-Path -LiteralPath $inf)) {
        [void]$log.Add("ERROR: missing viogpu3d.inf in $pkgRoot")
        return @{ rc = 4; out = ($log -join "`r`n") }
    }

    $pnpOut = (& pnputil.exe -a $inf 2>&1 | Out-String)
    $pnpRc = $LASTEXITCODE
    [void]$log.Add("--- pnputil -a rc=$pnpRc ---")
    [void]$log.Add($pnpOut.Trim())

    $sig = '[DllImport("newdev.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr hwnd, string hwid, string inf, uint flags, out bool reboot);'
    try {
        if (-not ([System.Management.Automation.PSTypeName]'VAG.NewDev').Type) {
            Add-Type -MemberDefinition $sig -Name NewDev -Namespace VAG | Out-Null
        }
        $rb = $false
        $ok = [VAG.NewDev]::UpdateDriverForPlugAndPlayDevicesW([IntPtr]::Zero, 'PCI\VEN_1AF4&DEV_1050', $inf, 1, [ref]$rb)
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        [void]$log.Add("UpdateDriver ok=$ok reboot=$rb lastErr=$err")
    } catch {
        [void]$log.Add("UpdateDriver exception: $($_.Exception.Message)")
        $ok = $false
    }

    $vc = Get-WmiObject Win32_VideoController | Where-Object { $_.PNPDeviceID -match 'VEN_1AF4&DEV_1050' } | Select-Object -First 1
    $drvVer = if ($vc) { $vc.DriverVersion } else { 'unknown' }
    $status = if ($vc) { $vc.Status } else { 'unknown' }
    $code = if ($vc) { $vc.ConfigManagerErrorCode } else { -1 }
    $summary = "driver=$drvVer status=$status code=$code reboot=$rb"
    [void]$log.Add($summary)

    $text = $log -join "`r`n"
    try { Set-Content -LiteralPath 'C:\vag\install.log' -Value $text -Encoding utf8 } catch { }
    Send-Hello
    $finalRc = if ($ok -and $code -eq 0) { 0 } else { 1 }
    return @{ rc = $finalRc; out = $text }
}

function Run-CmdLine([string]$cmdText) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmd.exe'
    $psi.Arguments = '/c ' + $cmdText
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = New-Object Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $combined = $stdout
    if ($stderr) {
        if ($combined) { $combined += "`r`n" }
        $combined += $stderr
    }
    return @{ rc = $p.ExitCode; out = $combined }
}

function Run-PowerShell([string]$scriptText) {
    $tmp = Join-Path $env:TEMP ("vag-ps-" + [Guid]::NewGuid().ToString('N') + ".ps1")
    [IO.File]::WriteAllText($tmp, $scriptText, [Text.Encoding]::UTF8)
    try {
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = 'powershell.exe'
        $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$tmp`""
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = New-Object Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $stdout = $p.StandardOutput.ReadToEnd()
        $stderr = $p.StandardError.ReadToEnd()
        $p.WaitForExit()
        $combined = $stdout
        if ($stderr) {
            if ($combined) { $combined += "`r`n" }
            $combined += $stderr
        }
        return @{ rc = $p.ExitCode; out = $combined }
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

# Initial hello (retry until relay is up)
Send-Hello
$lastHello = Get-Date

while ($true) {
    if (((Get-Date) - $lastHello).TotalSeconds -ge 30) {
        Send-Hello
        $lastHello = Get-Date
    }

    $line = Get-Text "$base/cmd?v=2"
    if ($null -eq $line) {
        Start-Sleep -Milliseconds 600
        continue
    }
    $line = $line.Trim()
    if ($line.Length -eq 0) {
        Start-Sleep -Milliseconds 250
        continue
    }

    $parts = $line.Split(' ')
    if ($parts.Length -lt 3 -or $parts[0] -ne 'JOB2') {
        Start-Sleep -Milliseconds 250
        continue
    }

    $id = $parts[1]
    $kind = $parts[2]
    $payload = if ($parts.Length -ge 4 -and $parts[3].Length -gt 0) {
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[3]))
    } else { '' }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $res = @{ rc = 0; out = '' }

    try {
        switch ($kind) {
            'ping' {
                $res = @{ rc = 0; out = "pong pid=$PID elevated=$(Test-IsElevated) boot_id=$(Get-BootId) driver=$(Get-VioGpuDriverVersion)" }
            }
            'sysinfo' {
                $vc = Get-WmiObject Win32_VideoController | Select-Object Name, DriverVersion, Status, ConfigManagerErrorCode, CurrentHorizontalResolution, CurrentVerticalResolution | Format-List | Out-String
                $res = @{ rc = 0; out = ("user=$env:USERNAME elevated=$(Test-IsElevated) boot_id=$(Get-BootId)`r`n" + $vc) }
            }
            'upload' {
                # payload: "<guest_path>|<remote_name>"
                $tok = $payload.Split('|', 2)
                $src = $tok[0]
                $rname = if ($tok.Length -gt 1 -and $tok[1]) { $tok[1] } else { Split-Path -Leaf $src }
                if (Test-Path -LiteralPath $src) {
                    $bytes = [IO.File]::ReadAllBytes($src)
                    $ok = Post-Bytes ("$base/up?name=" + [Uri]::EscapeDataString($rname)) $bytes
                    $res = @{ rc = $(if ($ok) { 0 } else { 1 }); out = "uploaded $src -> $rname ($($bytes.Length) bytes) ok=$ok" }
                } else {
                    $res = @{ rc = 2; out = "file not found: $src" }
                }
            }
            'download' {
                # payload: "<url_path>|<guest_path>"
                $tok = $payload.Split('|', 2)
                $urlPath = $tok[0]
                $dst = $tok[1]
                $ok = Download-File "$base$urlPath" $dst
                $sz = if ($ok -and (Test-Path -LiteralPath $dst)) { (Get-Item -LiteralPath $dst).Length } else { 0 }
                $res = @{ rc = $(if ($ok) { 0 } else { 1 }); out = "downloaded $urlPath -> $dst ($sz bytes) ok=$ok" }
            }
            'install_pkg' {
                $res = Run-InstallPkg $payload.Trim()
            }
            'ps' {
                $res = Run-PowerShell $payload
            }
            'exit' {
                $sw.Stop()
                Post-Bytes "$base/out?job=$id&rc=0&ms=$($sw.ElapsedMilliseconds)" ([Text.Encoding]::UTF8.GetBytes("agent exiting`n")) | Out-Null
                break
            }
            default {
                $res = Run-CmdLine $payload
            }
        }
    } catch {
        $res = @{ rc = 1; out = ('agent exception: ' + $_.Exception.Message) }
    }

    $sw.Stop()
    $outStr = if ($null -eq $res.out) { '' } else { [string]$res.out }
    $rc = [int]$res.rc
    Post-Bytes "$base/out?job=$id&rc=$rc&ms=$($sw.ElapsedMilliseconds)" ([Text.Encoding]::UTF8.GetBytes($outStr)) | Out-Null
}
