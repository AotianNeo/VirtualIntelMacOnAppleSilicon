# D3DKMT adapter probe for Windows 7.
#
# dwm.exe and WinSAT decide whether "WDDM is in use" by opening the display
# adapter through D3DKMT and querying it.  This script does the same two calls
# from a process we control and prints every status, so a failure there can be
# told apart from a failure inside the D3D device path.
#
# Windows 7 only has D3DKMTOpenAdapterFromHdc/D3DKMTOpenAdapterFromDeviceName;
# D3DKMTOpenAdapterFromGdiDisplayName arrived with Windows 8.
#
# Note the per-type buffer sizes: dxgkrnl validates them, so a wrong size comes
# back as STATUS_INVALID_PARAMETER (0xC000000D) and says nothing about the
# driver.  DXGKQAITYPE_DRIVERCAPS = 1 takes sizeof(DXGK_DRIVERCAPS), 528 bytes
# with the Windows 10 WDK headers.
$ErrorActionPreference = 'Continue'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Kmt {
    [StructLayout(LayoutKind.Sequential)]
    public struct OPENADAPTERFROMHDC {
        public IntPtr hDc;
        public uint   hAdapter;
        public long   AdapterLuid;
        public uint   VidPnSourceId;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct QUERYADAPTERINFO {
        public uint   hAdapter;
        public uint   Type;
        public IntPtr pPrivateDriverData;
        public uint   PrivateDriverDataSize;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct CLOSEADAPTER {
        public uint hAdapter;
    }
    [DllImport("gdi32.dll")]
    public static extern int D3DKMTOpenAdapterFromHdc(ref OPENADAPTERFROMHDC pData);
    [DllImport("gdi32.dll")]
    public static extern int D3DKMTQueryAdapterInfo(ref QUERYADAPTERINFO pData);
    [DllImport("gdi32.dll")]
    public static extern int D3DKMTCloseAdapter(ref CLOSEADAPTER pData);
    [DllImport("user32.dll")]
    public static extern IntPtr GetDC(IntPtr h);
}

public static class KmtProbe {
    public static void Run() {
        Kmt.OPENADAPTERFROMHDC o = new Kmt.OPENADAPTERFROMHDC();
        o.hDc = Kmt.GetDC(IntPtr.Zero);
        int rc = Kmt.D3DKMTOpenAdapterFromHdc(ref o);
        Console.WriteLine("[kmt] OpenAdapterFromHdc rc=0x" + rc.ToString("X8") + " hAdapter=0x" + o.hAdapter.ToString("X8") + " luid=" + o.AdapterLuid.ToString("X16") + " vidpn=" + o.VidPnSourceId);
        if (rc != 0 || o.hAdapter == 0) return;
        for (uint t = 0; t <= 20; t++) {
            uint size = 1024;
            if (t == 1) size = 528;   /* DXGKQAITYPE_DRIVERCAPS */
            if (t == 2) size = 32;    /* DXGKQAITYPE_QUERYSEGMENT */
            byte[] buf = new byte[size];
            GCHandle h = GCHandle.Alloc(buf, GCHandleType.Pinned);
            Kmt.QUERYADAPTERINFO q = new Kmt.QUERYADAPTERINFO();
            q.hAdapter = o.hAdapter;
            q.Type = t;
            q.pPrivateDriverData = h.AddrOfPinnedObject();
            q.PrivateDriverDataSize = size;
            int r = Kmt.D3DKMTQueryAdapterInfo(ref q);
            h.Free();
            if (r == 0) {
                string hex = "";
                for (int i = 0; i < 16 && i < size; i++) { hex += buf[i].ToString("X2"); }
                Console.WriteLine("[kmt]   query type=" + t + " size=" + size + " OK first16=" + hex);
            } else {
                Console.WriteLine("[kmt]   query type=" + t + " size=" + size + " rc=0x" + r.ToString("X8"));
            }
        }
        Kmt.CLOSEADAPTER c = new Kmt.CLOSEADAPTER();
        c.hAdapter = o.hAdapter;
        Console.WriteLine("[kmt] CloseAdapter rc=0x" + Kmt.D3DKMTCloseAdapter(ref c).ToString("X8"));
    }
}
"@ -ErrorAction Stop
[KmtProbe]::Run()
