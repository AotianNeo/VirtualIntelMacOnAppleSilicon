# Capture OutputDebugString from every process while dwm restarts.
#
# This is how the guest UMD's own trace ("Triton: ..." from neptune_umd.dll) is
# read: in a release Windows 7 there is no debugger attached, and the UMD's
# COM1 mirror cannot be relied on (only the first process to open the port
# transmits).  Restarting uxsms re-runs dwm, so the capture shows exactly which
# driver entry points dwm calls before it gives up.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using System.Collections.Generic;

public static class DbgView {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateFileMapping(IntPtr hFile, IntPtr lpAttributes, uint flProtect, uint dwMaximumSizeHigh, uint dwMaximumSizeLow, string lpName);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess, uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateEvent(IntPtr lpEventAttributes, bool bManualReset, bool bInitialState, string lpName);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetEvent(IntPtr hEvent);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    static List<string> lines = new List<string>();
    static Thread worker;
    static bool running;

    public static void Start() {
        IntPtr bufferReady = CreateEvent(IntPtr.Zero, false, false, "DBWIN_BUFFER_READY");
        IntPtr dataReady = CreateEvent(IntPtr.Zero, false, false, "DBWIN_DATA_READY");
        IntPtr mapping = CreateFileMapping(new IntPtr(-1), IntPtr.Zero, 0x04, 0, 4096, "DBWIN_BUFFER");
        IntPtr view = MapViewOfFile(mapping, 0x0004, 0, 0, new UIntPtr(4096));
        if (view == IntPtr.Zero) { lines.Add("[dbg] MapViewOfFile failed: " + Marshal.GetLastWin32Error()); return; }
        running = true;
        worker = new Thread(delegate() {
            while (running) {
                SetEvent(bufferReady);
                if (WaitForSingleObject(dataReady, 500) == 0) {
                    int pid = Marshal.ReadInt32(view);
                    string msg = Marshal.PtrToStringAnsi(new IntPtr(view.ToInt64() + 4));
                    lock (lines) { lines.Add("[" + pid + "] " + msg.TrimEnd('\r', '\n')); }
                }
            }
        });
        worker.IsBackground = true;
        worker.Start();
    }

    public static void Stop() { running = false; }

    public static string[] Take() {
        lock (lines) { string[] r = lines.ToArray(); lines.Clear(); return r; }
    }
}
"@
[DbgView]::Start()
Start-Sleep -Milliseconds 800
'restarting uxsms'
Restart-Service uxsms -Force
Start-Sleep -Seconds 6
$out = [DbgView]::Take()
[DbgView]::Stop()
"--- captured $($out.Count) lines ---"
$out | ForEach-Object { $_ }
