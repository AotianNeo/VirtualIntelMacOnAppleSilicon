/*
 * d3dprobe - ask the display driver directly, from a process we control.
 *
 * dwm.exe opens the D3D10.1 adapter and then stops without calling another DDI
 * and without reporting an error, so its own decision is invisible from the
 * driver side.  This probe makes the same calls a compositor makes, on purpose,
 * and prints the HRESULT each one returns.  A failure here is a driver bug; a
 * success here means dwm's refusal comes from one of its own gates (caps,
 * WinSAT, policy) rather than from the UMD.
 *
 * Every step runs under SEH so a fault inside the UMD is reported as such
 * instead of taking the whole probe down before the later steps run.
 *
 * Output goes to stdout, COM1 (QEMU records it) and a log file, because on a
 * bare Windows 7 the console window is the only copy the operator can see.
 *
 * Usage: d3dprobe.exe [dxgi|dx9|d10|d10_0|d11|dwm|all]   (default: all)
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define _WIN32_WINNT 0x0601
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <dwmapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include <d3d9.h>
#include <d3d10_1.h>
#include <d3d11.h>
#include <dxgi.h>

static IDXGIAdapter *g_adapter0 = NULL;   /* kept for the explicit-adapter steps */
static FILE *g_log = NULL;
static char  g_log_path[MAX_PATH];
static volatile LONG g_com_out = 0;

/* --- kernel log channel -----------------------------------------------------
 *
 * COM1 in this guest is a dead end for user mode: whichever process opened the
 * port first keeps the only working writer, and by the time anything of ours
 * runs that is dwm.  A D3DKMT escape has no such problem -- it lands in the
 * display driver, which prints with a direct port write, so the text always
 * reaches the host.  The driver's VIOGPU_LOG escape does exactly that. */
typedef unsigned int D3DKMT_HANDLE_L;

typedef struct { LUID Luid; D3DKMT_HANDLE_L hAdapter; } D3DKMT_OPENADAPTERFROMLUID_L;

typedef struct {
    D3DKMT_HANDLE_L hAdapter;
    D3DKMT_HANDLE_L hDevice;
    UINT  Type;
    UINT  Flags;
    void *pPrivateDriverData;
    UINT  PrivateDriverDataSize;
    D3DKMT_HANDLE_L hContext;
} D3DKMT_ESCAPE_L;

#define D3DKMT_ESCAPE_DRIVERPRIVATE_L 0
#define VIOGPU_LOG_TYPE 0x403

#pragma pack(push, 1)
typedef struct {
    USHORT Type;
    USHORT DataLength;
    union { ULONG Id; struct { char Text[120]; } Log; } u;
} VIOGPU_ESCAPE_UM;
#pragma pack(pop)

typedef HRESULT (WINAPI *PFN_D3DKMTOpenAdapterFromLuid)(D3DKMT_OPENADAPTERFROMLUID_L *);
typedef HRESULT (WINAPI *PFN_D3DKMTEscape)(const D3DKMT_ESCAPE_L *);
typedef HRESULT (WINAPI *PFN_D3DKMTCloseAdapter)(const D3DKMT_HANDLE_L *);

static PFN_D3DKMTEscape g_pEscape = NULL;
static D3DKMT_HANDLE_L   g_hAdapter = 0;
static int               g_escape_ok = 0;
static int               g_escape_tried = 0;
static int               g_escape_lines = 0;

/* Windows 7 delivers serial output only through whichever handle took the port
 * first: a process that keeps COM1 open for the whole run silently swallows
 * both its own later writes and the UMD's per-line writer, which is how the
 * first version of this probe produced a screenful of results on the guest
 * console and nothing at all on the wire.  Open, write and close per line, the
 * same way triton_log.h does, and retry briefly on contention. */
static void escape_write(const char *text, DWORD len)
{
    if (!g_escape_ok || g_escape_lines > 4000)
        return;

    /* The driver's line buffer is 120 bytes and it appends the newline. */
    while (len) {
        DWORD n = len;
        if (n > sizeof(((VIOGPU_ESCAPE_UM *)0)->u.Log.Text))
            n = sizeof(((VIOGPU_ESCAPE_UM *)0)->u.Log.Text);

        VIOGPU_ESCAPE_UM req;
        memset(&req, 0, sizeof(req));
        req.Type = VIOGPU_LOG_TYPE;
        req.DataLength = (USHORT)n;
        memcpy(req.u.Log.Text, text, n);

        D3DKMT_ESCAPE_L esc;
        memset(&esc, 0, sizeof(esc));
        esc.hAdapter = g_hAdapter;
        esc.hDevice = 0;
        esc.Type = D3DKMT_ESCAPE_DRIVERPRIVATE_L;
        esc.pPrivateDriverData = &req;
        esc.PrivateDriverDataSize = sizeof(req);

        HRESULT hr = g_pEscape(&esc);
        if (FAILED(hr)) {
            /* One failure closes the channel for the rest of the run rather
             * than retrying for every line. */
            g_escape_ok = 0;
            return;
        }
        g_escape_lines++;
        text += n;
        len -= n;
    }
}

static void com_write(const char *text, DWORD len)
{
    if (InterlockedIncrement(&g_com_out) > 4000)
        return;

    for (int attempt = 0; attempt < 2; ++attempt) {
        HANDLE h = CreateFileA("\\\\.\\COM1", GENERIC_WRITE,
                               FILE_SHARE_WRITE | FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(h, text, len, &written, NULL);
            CloseHandle(h);
            return;
        }
        Sleep(20);
    }
}

static void out(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);

    fputs(buf, stdout);
    fflush(stdout);
    if (g_log) { fputs(buf, g_log); fflush(g_log); }
    escape_write(buf, (DWORD)strlen(buf));
    com_write(buf, (DWORD)strlen(buf));
}

/* Called after DXGI has enumerated adapter 0: the escape channel needs its
 * LUID, which only DXGI hands out. */
static void open_escape_channel(const LUID *luid)
{
    if (g_escape_tried)
        return;
    g_escape_tried = 1;

    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) {
        out("[probe] gdi32.dll missing; no kernel log channel\n");
        return;
    }

    PFN_D3DKMTOpenAdapterFromLuid pOpen =
        (PFN_D3DKMTOpenAdapterFromLuid)GetProcAddress(gdi, "D3DKMTOpenAdapterFromLuid");
    g_pEscape = (PFN_D3DKMTEscape)GetProcAddress(gdi, "D3DKMTEscape");
    if (!pOpen || !g_pEscape) {
        out("[probe] D3DKMT entry points missing; no kernel log channel\n");
        return;
    }

    D3DKMT_OPENADAPTERFROMLUID_L o;
    memset(&o, 0, sizeof(o));
    o.Luid = *luid;
    HRESULT hr = pOpen(&o);
    if (FAILED(hr) || !o.hAdapter) {
        out("[probe] D3DKMTOpenAdapterFromLuid failed 0x%08lx; no kernel log channel\n",
            (unsigned long)hr);
        return;
    }
    g_hAdapter = o.hAdapter;
    g_escape_ok = 1;
    out("[probe] kernel log channel open (adapter handle 0x%x)\n", g_hAdapter);
}

static void open_sinks(void)
{
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    if (n && n < sizeof(tmp)) {
        _snprintf_s(g_log_path, sizeof(g_log_path), _TRUNCATE, "%sd3dprobe.txt", tmp);
        g_log = fopen(g_log_path, "w");
    }
}

static void close_sinks(void)
{
    if (g_log) { fclose(g_log); g_log = NULL; }
}

static const char *hr_name(long hr)
{
    switch ((unsigned long)hr) {
    case 0x00000000: return "S_OK";
    case 0x80004001: return "E_NOTIMPL";
    case 0x80004002: return "E_NOINTERFACE";
    case 0x80004005: return "E_FAIL";
    case 0x80070005: return "E_ACCESSDENIED";
    case 0x8007000E: return "E_OUTOFMEMORY";
    case 0x80070057: return "E_INVALIDARG";
    case 0x887A0001: return "DXGI_ERROR_INVALID_CALL";
    case 0x887A0002: return "DXGI_ERROR_NOT_FOUND";
    case 0x887A0004: return "DXGI_ERROR_UNSUPPORTED";
    case 0x887A0005: return "DXGI_ERROR_DEVICE_REMOVED";
    case 0x887A0006: return "DXGI_ERROR_DEVICE_HUNG";
    case 0x887A0020: return "DXGI_ERROR_DRIVER_INTERNAL_ERROR";
    case 0x887A0022: return "DXGI_ERROR_NOT_CURRENTLY_AVAILABLE";
    case 0x8876086A: return "D3DERR_NOTAVAILABLE";
    case 0x8876086C: return "D3DERR_INVALIDCALL";
    case 0x88760868: return "D3DERR_DEVICELOST";
    case 0x88760869: return "D3DERR_DEVICENOTRESET";
    default:         return "";
    }
}

#if 0 /* Disabled: d3dkmthk.h does not compile in a user-mode TU without the
       * kernel-side D3DKMT_PTR plumbing; keep the code for a future probe that
       * declares the KMT ABI by hand. */
/* Isolate the VidPn source-ownership API: open the adapter through the KMT
 * layer, create a real KMT device, and try to claim / release source 0.  This
 * separates "the API works on this driver" from "dwm does not call it". */
static void step_kmtowner(void)
{
    D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME oa;
    memset(&oa, 0, sizeof(oa));
    lstrcpynW(oa.DeviceName, L"\\\\.\\DISPLAY1", (int)(sizeof(oa.DeviceName) / sizeof(WCHAR)));
    NTSTATUS st = D3DKMTOpenAdapterFromGdiDisplayName(&oa);
    out("[probe] D3DKMTOpenAdapterFromGdiDisplayName  st=0x%08lx\n", (unsigned long)st);
    if (st != 0)
        return;

    D3DKMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof(cd));
    cd.hAdapter = oa.hAdapter;
    st = D3DKMTCreateDevice(&cd);
    out("[probe] D3DKMTCreateDevice (KMT)            st=0x%08lx hDevice=%u\n",
        (unsigned long)st, (unsigned)cd.hDevice);
    if (st != 0)
        return;

    D3DDDI_VIDEO_PRESENT_SOURCE_ID sid = 0;
    D3DKMT_VIDPNSOURCEOWNER_TYPE typ = D3DKMT_VIDPNSOURCEOWNER_EXCLUSIVE;
    D3DKMT_SETVIDPNSOURCEOWNER so;
    memset(&so, 0, sizeof(so));
    so.hDevice = cd.hDevice;
    so.pVidPnSourceId = &sid;
    so.pType = &typ;
    so.VidPnSourceCount = 1;
    st = D3DKMTSetVidPnSourceOwner(&so);
    out("[probe] SetVidPnSourceOwner(EXCLUSIVE, 0)   st=0x%08lx\n", (unsigned long)st);

    D3DKMT_VIDPNSOURCEOWNER_TYPE un = D3DKMT_VIDPNSOURCEOWNER_UNOWNED;
    so.pType = &un;
    st = D3DKMTSetVidPnSourceOwner(&so);
    out("[probe] SetVidPnSourceOwner(UNOWNED, 0)     st=0x%08lx\n", (unsigned long)st);
}
#endif

static void report_hr(const char *what, long hr)
{
    const char *name = hr_name(hr);
    if (name[0])
        out("[probe] %-46s hr=0x%08lx  %s\n", what, (unsigned long)hr, name);
    else
        out("[probe] %-46s hr=0x%08lx\n", what, (unsigned long)hr);
}

/* Every D3D entry point is resolved at run time.  Linking the import libs
 * would make the probe refuse to start on a machine that simply lacks one of
 * the optional DLLs, which is exactly the situation the probe has to report. */
typedef HRESULT (WINAPI *PFN_CreateDXGIFactory)(REFIID, void **);
typedef HRESULT (WINAPI *PFN_Direct3DCreate9Ex)(UINT, IDirect3D9Ex **);
typedef HRESULT (WINAPI *PFN_D3D10CreateDevice1)(IDXGIAdapter *, D3D10_DRIVER_TYPE,
                                                 HMODULE, UINT, D3D10_FEATURE_LEVEL1,
                                                 UINT, ID3D10Device1 **);
typedef HRESULT (WINAPI *PFN_D3D10CreateDevice)(IDXGIAdapter *, D3D10_DRIVER_TYPE,
                                                HMODULE, UINT, UINT, ID3D10Device **);
typedef HRESULT (WINAPI *PFN_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE,
                                               HMODULE, UINT, const D3D_FEATURE_LEVEL *,
                                               UINT, UINT, ID3D11Device **,
                                               D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
typedef HRESULT (WINAPI *PFN_DwmIsCompositionEnabled)(BOOL *);
typedef HRESULT (WINAPI *PFN_DwmGetCompositionTimingInfo)(HWND, DWM_TIMING_INFO *);

static FARPROC resolve(const char *dll, const char *name)
{
    HMODULE h = LoadLibraryA(dll);
    if (!h) {
        out("[probe] LoadLibrary(\"%s\") FAILED err=%lu\n", dll, (unsigned long)GetLastError());
        return NULL;
    }
    FARPROC fn = GetProcAddress(h, name);
    if (!fn)
        out("[probe] GetProcAddress(%s!%s) FAILED\n", dll, name);
    return fn;
}

/* Steps can be requested one at a time, in which case the DXGI walk that keeps
 * adapter 0 may never have run. */
static IDXGIAdapter *get_adapter0(void)
{
    if (g_adapter0) return g_adapter0;
    PFN_CreateDXGIFactory pCreate = (PFN_CreateDXGIFactory)resolve("dxgi.dll", "CreateDXGIFactory");
    if (!pCreate) return NULL;
    IDXGIFactory *f = NULL;
    if (FAILED(pCreate(__uuidof(IDXGIFactory), (void **)&f)) || !f) return NULL;
    IDXGIAdapter *a = NULL;
    if (FAILED(f->EnumAdapters(0, &a))) a = NULL;
    f->Release();
    if (a) {
        DXGI_ADAPTER_DESC d;
        memset(&d, 0, sizeof(d));
        if (SUCCEEDED(a->GetDesc(&d)))
            open_escape_channel(&d.AdapterLuid);
    }
    g_adapter0 = a;              /* owns the reference taken from EnumAdapters */
    return g_adapter0;
}

/* ---------- DXGI ---------- */

static void step_dxgi(void)
{
    out("[probe] ---- DXGI adapters ----\n");

    PFN_CreateDXGIFactory pCreate = (PFN_CreateDXGIFactory)resolve("dxgi.dll", "CreateDXGIFactory");
    if (!pCreate) return;

    IDXGIFactory *factory = NULL;
    HRESULT hr = pCreate(__uuidof(IDXGIFactory), (void **)&factory);
    report_hr("CreateDXGIFactory", hr);
    if (FAILED(hr) || !factory) return;

    for (UINT i = 0; ; ++i) {
        IDXGIAdapter *adapter = NULL;
        hr = factory->EnumAdapters(i, &adapter);
        if (hr == DXGI_ERROR_NOT_FOUND) break;
        report_hr("EnumAdapters", hr);
        if (FAILED(hr) || !adapter) break;

        DXGI_ADAPTER_DESC desc;
        memset(&desc, 0, sizeof(desc));
        if (SUCCEEDED(adapter->GetDesc(&desc))) {
            out("[probe]   [%u] \"%ls\"\n", i, desc.Description);
            out("[probe]       VendorId=0x%04x DeviceId=0x%04x SubSys=0x%08x Rev=%u\n",
                desc.VendorId, desc.DeviceId, desc.SubSysId, desc.Revision);
            out("[probe]       DedicatedVideo=%llu DedicatedSystem=%llu SharedSystem=%llu\n",
                (unsigned long long)desc.DedicatedVideoMemory,
                (unsigned long long)desc.DedicatedSystemMemory,
                (unsigned long long)desc.SharedSystemMemory);

        }

        /* CheckInterfaceSupport is the query behind dxdiag's "Direct3D 10:
         * Not Available" line and behind the runtime's own adapter admission:
         * it asks the display driver for the UMD version that backs a given
         * device interface GUID.  A failure here refuses the adapter before any
         * device is ever created, which is exactly the shape dwm shows -- an
         * adapter opened and then dropped with no error reported anywhere. */
        LARGE_INTEGER umd;
        const struct { const GUID *iid; const char *name; } ifaces[] = {
            { &IID_ID3D10Device,  "CheckInterfaceSupport(ID3D10Device)"  },
            { &IID_ID3D10Device1, "CheckInterfaceSupport(ID3D10Device1)" },
            { &IID_ID3D11Device,  "CheckInterfaceSupport(ID3D11Device)"  },
        };
        for (int k = 0; k < 3; ++k) {
            umd.QuadPart = 0;
            hr = adapter->CheckInterfaceSupport(*ifaces[k].iid, &umd);
            report_hr(ifaces[k].name, hr);
            if (SUCCEEDED(hr))
                out("[probe]     UMD version = 0x%08x%08x\n",
                    (unsigned)(umd.QuadPart >> 32), (unsigned)(umd.QuadPart & 0xffffffff));
        }

        if (i == 0 && !g_adapter0) {
            adapter->AddRef();
            g_adapter0 = adapter;
            open_escape_channel(&desc.AdapterLuid);
        }

        /* What a compositor asks before it commits to this adapter. */
        for (UINT o = 0; ; ++o) {
            IDXGIOutput *output = NULL;
            if (adapter->EnumOutputs(o, &output) != S_OK || !output) break;
            DXGI_OUTPUT_DESC od;
            memset(&od, 0, sizeof(od));
            if (SUCCEEDED(output->GetDesc(&od))) {
                RECT r = od.DesktopCoordinates;
                out("[probe]     output[%u] \"%ls\" %ldx%ld attached=%d\n",
                    o, od.DeviceName, r.right - r.left, r.bottom - r.top,
                    (int)od.AttachedToDesktop);
            }
            output->Release();
        }
        adapter->Release();
    }
    factory->Release();
}

/* ---------- D3D9Ex ---------- */

/* GetDeviceCaps(HAL) fails on this driver before the UMD is opened, and the
 * failure marks the adapter; the plain dx9 step therefore never reaches the
 * device call.  dx9dev skips the caps query so the device-creation path can be
 * measured on its own (that is the path dwm actually takes). */
static int g_skip_caps = 0;

static void step_dx9(void)
{
    out("[probe] ---- D3D9Ex ----\n");

    PFN_Direct3DCreate9Ex pCreate = (PFN_Direct3DCreate9Ex)resolve("d3d9.dll", "Direct3DCreate9Ex");
    if (!pCreate) return;

    IDirect3D9Ex *d3d = NULL;
    HRESULT hr = pCreate(D3D_SDK_VERSION, &d3d);
    report_hr("Direct3DCreate9Ex", hr);
    if (FAILED(hr) || !d3d) return;

    UINT count = d3d->GetAdapterCount();
    out("[probe]   GetAdapterCount = %u\n", count);

    for (UINT a = 0; a < count; ++a) {
        D3DADAPTER_IDENTIFIER9 id;
        memset(&id, 0, sizeof(id));
        if (SUCCEEDED(d3d->GetAdapterIdentifier(a, 0, &id))) {
            out("[probe]   adapter[%u] \"%s\" vendor=0x%04x device=0x%04x drv=%s\n",
                a, id.Description, id.VendorId, id.DeviceId, id.Driver);
        }
        D3DCAPS9 caps;
        memset(&caps, 0, sizeof(caps));
        if (g_skip_caps) {
            out("[probe]       GetDeviceCaps(HAL) skipped (dx9dev)\n");
        } else if (SUCCEEDED(d3d->GetDeviceCaps(a, D3DDEVTYPE_HAL, &caps))) {
            out("[probe]       DevType=%u Caps2=0x%08x DevCaps2=0x%08x VS=0x%08x PS=0x%08x\n",
                caps.DeviceType, caps.Caps2, caps.DevCaps2,
                caps.VertexShaderVersion, caps.PixelShaderVersion);
        } else {
            out("[probe]       GetDeviceCaps(HAL) FAILED\n");
        }
    }

    /* d3d9 loads the UMD itself; if that load fails in this process the
     * runtime reports NOTAVAILABLE without ever calling into the driver, which
     * is exactly what has to be distinguished from a driver-side refusal. */
    {
        SetLastError(0);
        HMODULE hUmd = LoadLibraryA("neptune_umd.dll");
        out("[probe]   LoadLibrary(neptune_umd.dll) = %p (err %lu)\n",
            (void *)hUmd, (unsigned long)GetLastError());
        if (hUmd) {
            out("[probe]   GetProcAddress(OpenAdapter) = %p\n",
                (void *)GetProcAddress(hUmd, "OpenAdapter"));
        }
    }

    HWND hwnd = CreateWindowA("STATIC", "d3dprobe", WS_OVERLAPPEDWINDOW,
                              0, 0, 320, 240, NULL, NULL, NULL, NULL);
    if (!hwnd)
        report_hr("CreateWindow (covered by no window)", (long)GetLastError());

    D3DPRESENT_PARAMETERS pp;
    memset(&pp, 0, sizeof(pp));
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = 320;
    pp.BackBufferHeight = 240;
    pp.hDeviceWindow = hwnd;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
    pp.Flags = D3DPRESENTFLAG_LOCKABLE_BACKBUFFER;

    for (UINT a = 0; a < (count ? count : 1); ++a) {
        IDirect3DDevice9Ex *dev = NULL;
        hr = d3d->CreateDeviceEx(a, D3DDEVTYPE_HAL, hwnd,
                                 D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE,
                                 &pp, NULL, &dev);
        if (SUCCEEDED(hr) && dev) {
            out("[probe]   CreateDeviceEx(HAL) adapter[%u] -> S_OK\n", a);
            if (hwnd) {
                dev->Clear(0, NULL, D3DCLEAR_TARGET, D3DCOLOR_XRGB(0, 64, 128), 1.0f, 0);
                report_hr("Present", (long)dev->Present(NULL, NULL, NULL, NULL));
            }
            /* Aero's Win7 path hands a shared D3D9Ex surface to dwm. */
            {
                HANDLE hShared = NULL;
                IDirect3DTexture9 *pTex = NULL;
                HRESULT hrt = dev->CreateTexture(256, 256, 1,
                                                 D3DUSAGE_RENDERTARGET,
                                                 D3DFMT_A8R8G8B8, D3DPOOL_DEFAULT,
                                                 &pTex, &hShared);
                report_hr("CreateTexture(RT, shared handle)", hrt);
                if (SUCCEEDED(hrt)) {
                    out("[probe]     shared handle = %p\n", hShared);
                    if (pTex) pTex->Release();
                }
            }
            dev->Release();
        } else {
            char what[64];
            _snprintf_s(what, sizeof(what), _TRUNCATE, "CreateDeviceEx(HAL) adapter[%u]", a);
            report_hr(what, hr);
        }
    }

    if (hwnd) DestroyWindow(hwnd);
    d3d->Release();
}

/* ---------- D3D10.1 / D3D10 ---------- */

static void step_d10_1(void)
{
    out("[probe] ---- D3D10.1 ----\n");

    PFN_D3D10CreateDevice1 pCreate =
        (PFN_D3D10CreateDevice1)resolve("d3d10_1.dll", "D3D10CreateDevice1");
    if (!pCreate) return;

    ID3D10Device1 *dev = NULL;
    HRESULT hr = pCreate(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL,
                         D3D10_CREATE_DEVICE_BGRA_SUPPORT,
                         D3D10_FEATURE_LEVEL_10_1,
                         D3D10_1_SDK_VERSION, &dev);
    report_hr("D3D10CreateDevice1(NULL, FL10_1)", hr);
    if (FAILED(hr)) {
        hr = pCreate(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL,
                     D3D10_CREATE_DEVICE_BGRA_SUPPORT,
                     D3D10_FEATURE_LEVEL_10_0,
                     D3D10_1_SDK_VERSION, &dev);
        report_hr("D3D10CreateDevice1(NULL, FL10_0)", hr);
    }
    /* dwm does not pass NULL: it hands the runtime an adapter it picked from
     * DXGI, and the two paths diverge inside the runtime.  Exercise the
     * explicit-adapter call as well and prefer its device when it works. */
    IDXGIAdapter *adapter0 = get_adapter0();
    if (adapter0) {
        ID3D10Device1 *devA = NULL;
        HRESULT hrA = pCreate(adapter0, D3D10_DRIVER_TYPE_HARDWARE, NULL,
                              D3D10_CREATE_DEVICE_BGRA_SUPPORT,
                              D3D10_FEATURE_LEVEL_10_1,
                              D3D10_1_SDK_VERSION, &devA);
        report_hr("D3D10CreateDevice1(adapter0) [dwm path]", hrA);
        if (SUCCEEDED(hrA) && devA) {
            if (dev) dev->Release();
            dev = devA;
            hr = S_OK;
        }
    } else {
        out("[probe]   no DXGI adapter for the explicit-adapter call\n");
    }

    if (FAILED(hr) || !dev) return;

    out("[probe]   GetFeatureLevel = 0x%04x\n", (unsigned)dev->GetFeatureLevel());

    /* dwmcore calls exactly this immediately after D3D10CreateDevice1 and
     * releases the device if it fails (dwmcore RVA 0x52F61 / 0x83677). */
    report_hr("SetExceptionMode(0)", (long)dev->SetExceptionMode(0));

    /* A compositor does not stop at the device: it allocates a back buffer and
     * presents it.  Exercising that here catches failures device creation alone
     * hides. */
    D3D10_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = 320;
    td.Height = 240;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D10_USAGE_DEFAULT;
    td.BindFlags = D3D10_BIND_RENDER_TARGET | D3D10_BIND_SHADER_RESOURCE;

    ID3D10Texture2D *tex = NULL;
    hr = dev->CreateTexture2D(&td, NULL, &tex);
    report_hr("CreateTexture2D(BGRA8 RT)", hr);
    if (SUCCEEDED(hr) && tex) {
        ID3D10RenderTargetView *rtv = NULL;
        hr = dev->CreateRenderTargetView(tex, NULL, &rtv);
        report_hr("CreateRenderTargetView", hr);
        if (SUCCEEDED(hr) && rtv) {
            const FLOAT clear[4] = { 0.0f, 0.25f, 0.5f, 1.0f };
            dev->ClearRenderTargetView(rtv, clear);
            dev->Flush();
            out("[probe]   Clear + Flush ok\n");
            rtv->Release();
        }
        tex->Release();
    }

    /* Aero composites by sharing surfaces across processes, so a device that
     * cannot produce a shareable resource is useless to dwm even when it is
     * otherwise fully functional. */
    D3D10_TEXTURE2D_DESC sd = td;
    sd.MiscFlags = D3D10_RESOURCE_MISC_SHARED;
    ID3D10Texture2D *sh = NULL;
    hr = dev->CreateTexture2D(&sd, NULL, &sh);
    report_hr("CreateTexture2D(BGRA8 RT, MISC_SHARED)", hr);
    if (SUCCEEDED(hr) && sh) {
        HANDLE hShared = NULL;
        IDXGIResource *res = NULL;
        hr = sh->QueryInterface(__uuidof(IDXGIResource), (void **)&res);
        report_hr("QueryInterface(IDXGIResource)", hr);
        if (SUCCEEDED(hr) && res) {
            hr = res->GetSharedHandle(&hShared);
            report_hr("IDXGIResource::GetSharedHandle", hr);
            if (SUCCEEDED(hr))
                out("[probe]     shared handle = %p\n", hShared);
            res->Release();
        }
        sh->Release();
    }
    dev->Release();
}

static void step_d10_0(void)
{
    out("[probe] ---- D3D10.0 ----\n");

    PFN_D3D10CreateDevice pCreate =
        (PFN_D3D10CreateDevice)resolve("d3d10.dll", "D3D10CreateDevice");
    if (!pCreate) return;

    ID3D10Device *dev = NULL;
    HRESULT hr = pCreate(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL,
                         D3D10_CREATE_DEVICE_BGRA_SUPPORT,
                         D3D10_SDK_VERSION, &dev);
    report_hr("D3D10CreateDevice(NULL, FL10_0)", hr);
    if (SUCCEEDED(hr) && dev) {
        D3D10_TEXTURE2D_DESC td;
        memset(&td, 0, sizeof(td));
        td.Width = 320;
        td.Height = 240;
        td.MipLevels = 1;
        td.ArraySize = 1;
        td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        td.SampleDesc.Count = 1;
        td.Usage = D3D10_USAGE_DEFAULT;
        td.BindFlags = D3D10_BIND_RENDER_TARGET;
        ID3D10Texture2D *tex = NULL;
        hr = dev->CreateTexture2D(&td, NULL, &tex);
        report_hr("CreateTexture2D(BGRA8 RT)", hr);
        if (tex) tex->Release();
        dev->Release();
    }
}

/* ---------- D3D11 ---------- */

static void step_d11(void)
{
    out("[probe] ---- D3D11 ----\n");

    static const D3D_FEATURE_LEVEL levels[] = {
        D3D_FEATURE_LEVEL_11_1,
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0,
    };

    PFN_D3D11CreateDevice pCreate =
        (PFN_D3D11CreateDevice)resolve("d3d11.dll", "D3D11CreateDevice");
    if (!pCreate) return;

    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    D3D_FEATURE_LEVEL got = (D3D_FEATURE_LEVEL)0;
    HRESULT hr = pCreate(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
                         levels, 4, D3D11_SDK_VERSION,
                         &dev, &got, &ctx);
    report_hr("D3D11CreateDevice(NULL, 11_1..10_0)", hr);
    if (FAILED(hr)) {
        /* The Windows 7 D3D11 runtime rejects the whole call with E_INVALIDARG
         * when the list contains 11_1, rather than clamping to the highest
         * level it knows. */
        hr = pCreate(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
                     &levels[1], 3, D3D11_SDK_VERSION,
                     &dev, &got, &ctx);
        report_hr("D3D11CreateDevice(NULL, 11_0..10_0)", hr);
    }
    if (SUCCEEDED(hr) && dev) {
        out("[probe]   feature level = 0x%04x\n", (unsigned)got);
        dev->Release();
    }
    if (ctx) ctx->Release();
}

static void step_winsat(void)
{
    out("[probe] ---- WinSAT ----\n");

    HKEY key = NULL;
    LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinSAT",
                            0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) {
        out("[probe]   open WinSAT key FAILED %ld\n", rc);
        return;
    }

    const char *names[] = { "WinSATAssessmentState", "PrimaryAdapterString",
                            "PrimaryAdapterId" };
    for (int i = 0; i < 3; ++i) {
        DWORD type = 0, cb = 0;
        rc = RegQueryValueExA(key, names[i], NULL, &type, NULL, &cb);
        if (rc != ERROR_SUCCESS) {
            out("[probe]   %-26s = <absent> (0x%08lx)\n", names[i], (unsigned long)rc);
            continue;
        }
        if (type == REG_DWORD && cb == 4) {
            DWORD v = 0;
            RegQueryValueExA(key, names[i], NULL, &type, (BYTE *)&v, &cb);
            out("[probe]   %-26s = %lu\n", names[i], (unsigned long)v);
        } else if (type == REG_SZ) {
            char buf[260];
            memset(buf, 0, sizeof(buf));
            RegQueryValueExA(key, names[i], NULL, &type, (BYTE *)buf, &cb);
            out("[probe]   %-26s = \"%s\"\n", names[i], buf);
        } else {
            out("[probe]   %-26s = type %lu, %lu bytes\n",
                names[i], (unsigned long)type, (unsigned long)cb);
        }
    }
    RegCloseKey(key);

    /* The DWM subscore is what Win7's Aero gate reads.  dwm refuses to compose
     * when it is missing, regardless of how capable the driver is. */
    const char *store =
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinSAT\\DataStore";
    rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, store, 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) {
        out("[probe]   WinSAT DataStore absent (0x%08lx) -> no assessment ever ran\n",
            (unsigned long)rc);
        return;
    }
    char sub[260];
    DWORD idx = 0;
    for (;; ++idx) {
        DWORD cch = sizeof(sub);
        if (RegEnumKeyExA(key, idx, sub, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        out("[probe]   assessment: %s\n", sub);
    }
    RegCloseKey(key);
}

static void step_dwm(void)
{
    out("[probe] ---- DWM ----\n");
    PFN_DwmIsCompositionEnabled pEnabled =
        (PFN_DwmIsCompositionEnabled)resolve("dwmapi.dll", "DwmIsCompositionEnabled");
    PFN_DwmGetCompositionTimingInfo pTiming =
        (PFN_DwmGetCompositionTimingInfo)resolve("dwmapi.dll", "DwmGetCompositionTimingInfo");
    if (!pEnabled || !pTiming) return;

    BOOL enabled = FALSE;
    HRESULT hr = pEnabled(&enabled);
    report_hr("DwmIsCompositionEnabled", hr);
    if (SUCCEEDED(hr)) out("[probe]   composition enabled = %d\n", (int)enabled);

    DWM_TIMING_INFO ti;
    memset(&ti, 0, sizeof(ti));
    ti.cbSize = sizeof(ti);
    hr = pTiming(NULL, &ti);
    report_hr("DwmGetCompositionTimingInfo", hr);
    if (SUCCEEDED(hr)) {
        if (ti.rateRefresh.uiDenominator)
            out("[probe]   refresh %u Hz\n",
                ti.rateRefresh.uiNumerator / ti.rateRefresh.uiDenominator);
    }
}

int main(int argc, char **argv)
{
    open_sinks();

    OSVERSIONINFOA vi;
    memset(&vi, 0, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    GetVersionExA(&vi);

    DWORD sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);

    out("\n");
    out("[probe] ===== d3dprobe =====\n");
    out("[probe] OS %lu.%lu build %lu  %s\n",
        vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber, vi.szCSDVersion);
    out("[probe] 64-bit process = %d   session = %lu\n",
        (int)(sizeof(void *) == 8), (unsigned long)sid);

    const char *only = (argc > 1) ? argv[1] : "all";
    int all = (strcmp(only, "all") == 0);

    /* Each step in its own SEH frame: a fault inside the UMD must not cost the
     * results of the steps after it. */
    if (all || !_stricmp(only, "dxgi")) {
        __try { step_dxgi(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] DXGI step FAULTED 0x%08lx\n", GetExceptionCode());
        }
    }
    if (all || !_stricmp(only, "dx9") || !_stricmp(only, "dx9dev")) {
        g_skip_caps = (strcmp(only, "dx9dev") == 0);
        __try { step_dx9(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D9Ex step FAULTED 0x%08lx\n", GetExceptionCode());
        }
        g_skip_caps = 0;
    }
    if (all || !_stricmp(only, "d10")) {
        __try { step_d10_1(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D10.1 step FAULTED 0x%08lx\n", GetExceptionCode());
        }
    }
    if (all || !_stricmp(only, "d10_0")) {
        __try { step_d10_0(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D10.0 step FAULTED 0x%08lx\n", GetExceptionCode());
        }
    }
    if (all || !_stricmp(only, "d11")) {
        __try { step_d11(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D11 step FAULTED 0x%08lx\n", GetExceptionCode());
        }
    }
    if (all || !_stricmp(only, "winsat")) {
        __try { step_winsat(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] WinSAT step FAULTED 0x%08lx\n", GetExceptionCode());
        }
    }
    if (all || !_stricmp(only, "dwm")) {
        __try { step_dwm(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] DWM step FAULTED 0x%08lx\n", GetExceptionCode());
        }
    }

    out("[probe] kernel channel: ok=%d lines=%d\n", g_escape_ok, g_escape_lines);
    out("[probe] ===== done =====\n\n");
    close_sinks();
    return 0;
}
