# One-time persistent setup for the Windows 7 guest agent (PS 2.0 compatible).
#
# Run elevated once on the Windows 7 guest:
#   certutil -urlcache -split -f http://10.0.2.2:8765/install.ps1 C:\install-win7-agent.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\install-win7-agent.ps1
#
# What it sets up:
#   1. Installs C:\vag\win7-agent.ps1 from the host relay.
#   2. Optionally downloads helper tools (d3dprobe.exe, diag-aero-win7.bat) if staged.
#   3. Optionally imports wdk-test.cer into LocalMachine\Root and TrustedPublisher
#      so subsequent driver installs do not trigger signature popups.
#   4. Creates an elevated ONLOGON Scheduled Task (VAGWin7Agent) so the agent
#      survives every VM reboot with admin privileges (no UAC prompts).

$ErrorActionPreference = 'Continue'
$base = 'http://10.0.2.2:8765'
$root = 'C:\vag'
New-Item -ItemType Directory -Force -Path $root | Out-Null

function Fetch([string]$url, [string]$dst) {
    $wc = New-Object Net.WebClient
    try {
        $wc.DownloadFile($url, $dst)
        return $true
    } catch {
        return $false
    } finally {
        $wc.Dispose()
    }
}

$agentDst = Join-Path $root 'win7-agent.ps1'
if (-not (Fetch "$base/a.ps1" $agentDst)) {
    Write-Output "ERROR: could not download $base/a.ps1"
    exit 1
}
Write-Output "installed $agentDst ($((Get-Item $agentDst).Length) bytes)"

foreach ($opt in @('d3dprobe.exe', 'diag-aero-win7.bat', 'capture-dwm-debug.ps1', 'kmt-probe.ps1', 'dwm-trace.cmd')) {
    $dst = Join-Path $root $opt
    if (Fetch "$base/f/$opt" $dst) {
        Write-Output "installed $dst"
    }
}

$cer = Join-Path $root 'wdk-test.cer'
if (Fetch "$base/f/wdk-test.cer" $cer) {
    & certutil.exe -addstore -f Root $cer | Out-Null
    & certutil.exe -addstore -f TrustedPublisher $cer | Out-Null
    Write-Output "imported $cer into LocalMachine\Root and LocalMachine\TrustedPublisher"
}

$taskName = 'VAGWin7Agent'
$tr = 'powershell.exe -NoProfile -WindowStyle Minimized -ExecutionPolicy Bypass -File C:\vag\win7-agent.ps1'
& schtasks.exe /Create /F /TN $taskName /SC ONLOGON /RL HIGHEST /TR $tr
if ($LASTEXITCODE -ne 0) {
    Write-Output "ERROR: schtasks /Create failed rc=$LASTEXITCODE"
    exit 2
}
Write-Output "registered scheduled task $taskName (ONLOGON, HIGHEST)"

# Stop any older running win7-agent / a.ps1 PowerShell processes (excluding self)
try {
    $procs = Get-WmiObject Win32_Process -Filter "Name='powershell.exe'" | Where-Object {
        $_.ProcessId -ne $PID -and ($_.CommandLine -match 'win7-agent\.ps1' -or $_.CommandLine -match '\ba\.ps1')
    }
    foreach ($p in $procs) {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Output "stopped old agent pid=$($p.ProcessId)"
    }
} catch { }

& schtasks.exe /Run /TN $taskName
Write-Output "started scheduled task $taskName rc=$LASTEXITCODE"
exit 0
