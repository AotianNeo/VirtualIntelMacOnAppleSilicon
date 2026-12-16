# Run on the interactive Windows desktop. No mode, driver or registry changes.
# -CompareTimers also measures temporary timer requests and a final baseline.
param(
    [ValidateRange(10, 1000)] [int] $Samples = 90,
    [switch] $CompareTimers
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$display = [System.Windows.Forms.Screen]::PrimaryScreen.DeviceName
$driver = Get-CimInstance Win32_SystemDriver -Filter "Name='vm3dmp' AND State='Running'"
if ($driver) {
    $path = $driver.PathName -replace '^\\SystemRoot\\', "$env:SystemRoot\"
    "vm3dmp.sys $((Get-Item -LiteralPath $path).VersionInfo.FileVersion) SHA256=$((Get-FileHash -LiteralPath $path).Hash)"
}

if (-not ('VimVBlankProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

public static class VimVBlankProbe {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct Adapter {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=32)] public string name;
        public uint handle, luidLow, luidHigh, source;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Wait { public uint adapter, device, source; }

    // Relevant fields of the Unicode DEVMODE returned by EnumDisplaySettingsW.
    [StructLayout(LayoutKind.Explicit, Size=220)]
    struct Mode {
        [FieldOffset(68)] public ushort size;
        [FieldOffset(172)] public uint width;
        [FieldOffset(176)] public uint height;
        [FieldOffset(184)] public uint hz;
    }

    [DllImport("user32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern bool EnumDisplaySettingsW(string name, int index, ref Mode mode);
    [DllImport("gdi32.dll")] static extern int D3DKMTOpenAdapterFromGdiDisplayName(ref Adapter open);
    [DllImport("gdi32.dll")] static extern int D3DKMTCloseAdapter(ref uint handle);
    [DllImport("gdi32.dll")] static extern int D3DKMTWaitForVerticalBlankEvent(ref Wait wait);
    [DllImport("dwmapi.dll")] static extern int DwmFlush();
    [DllImport("ntdll.dll")] static extern int NtQueryTimerResolution(out uint max, out uint min, out uint current);
    [DllImport("ntdll.dll")] static extern int NtSetTimerResolution(uint units, byte enable, out uint current);
    [DllImport("winmm.dll")] static extern uint timeBeginPeriod(uint ms);
    [DllImport("winmm.dll")] static extern uint timeEndPeriod(uint ms);

    static void Check(string api, int status) {
        if (status != 0) throw new Exception(String.Format("{0} failed 0x{1:X8}", api, status));
    }

    static double TimerMs() {
        uint hi, lo, current;
        Check("NtQueryTimerResolution", NtQueryTimerResolution(out hi, out lo, out current));
        return current / 10000.0;
    }

    static void Measure(StringBuilder log, string phase, ref Wait wait, bool dwm, int n) {
        double[] gaps = new double[n];
        double timer = TimerMs();
        long prev = 0, start = 0;
        // Discard startup and the partial interval before the first VBlank.
        for (int i = -8; i < n; ++i) {
            if (dwm) Check("DwmFlush", DwmFlush());
            else Check("D3DKMTWaitForVerticalBlankEvent", D3DKMTWaitForVerticalBlankEvent(ref wait));
            long now = Stopwatch.GetTimestamp();
            if (i == -1) start = now;
            if (i >= 0) gaps[i] = (now - prev) * 1000.0 / Stopwatch.Frequency;
            prev = now;
        }
        Array.Sort(gaps);
        log.AppendFormat("{0} {1} timer={2:F4}->{3:F4} ms n={4} rate={5:F2} Hz p50={6:F3} ms p90={7:F3} ms\n",
            phase, dwm ? "DwmFlush" : "VBlank", timer, TimerMs(), n,
            n * (double)Stopwatch.Frequency / (prev - start), gaps[n/2], gaps[9*n/10]);
    }

    public static string Run(string display, int samples, bool compare) {
        StringBuilder log = new StringBuilder();
        Mode mode = new Mode { size=220 };
        if (!EnumDisplaySettingsW(display, -1, ref mode)) throw new Exception("No current mode");
        log.AppendFormat("{0} {1}x{2} @ {3} Hz\n", display, mode.width, mode.height, mode.hz);
        Adapter open = new Adapter { name=display };
        Check("D3DKMTOpenAdapterFromGdiDisplayName", D3DKMTOpenAdapterFromGdiDisplayName(ref open));
        try {
            Wait wait = new Wait { adapter=open.handle, source=open.source };
            string[] phases = compare ? new[]{"base", "winmm-1ms", "nt-1ms", "nt-0.5ms", "after"} : new[]{"base"};
            foreach (string phase in phases) {
                bool winmm = phase=="winmm-1ms";
                uint current, units = phase=="nt-1ms" ? 10000u : phase=="nt-0.5ms" ? 5000u : 0u;
                if (winmm) Check("timeBeginPeriod", (int)timeBeginPeriod(1));
                if (units != 0) Check("NtSetTimerResolution", NtSetTimerResolution(units, 1, out current));
                try {
                    Measure(log, phase, ref wait, false, samples);
                    Measure(log, phase, ref wait, true, samples);
                } finally {
                    if (units != 0) Check("NtSetTimerResolution release", NtSetTimerResolution(units, 0, out current));
                    if (winmm) Check("timeEndPeriod", (int)timeEndPeriod(1));
                }
            }
        } finally {
            Check("D3DKMTCloseAdapter", D3DKMTCloseAdapter(ref open.handle));
        }
        return log.ToString();
    }
}
'@
}

[VimVBlankProbe]::Run($display, $Samples, $CompareTimers.IsPresent)
