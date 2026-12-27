/*
 * viogpu_vm3ddevapi64.dll - VMware Tools DevAPI shim for viogpu3d.sys
 *
 * Implements the VM3DDevApi v5 exports consumed by stock VMwareResolutionSet.exe:
 *   - VM3DDevApiInit(uint32_t *pVersion, void *pApiTable)
 *   - VM3DDevApiCleanup(void)
 *   - Table slot +0xE8: SetDisplayTopology(const VM3D_DISPLAY_TOPOLOGY_REQ *req)
 *
 * Zero PCI ID spoofing and zero dependency on vm3dmp_loader / vm3ddevapi64-release.dll.
 * Resolves the primary active display adapter via EnumDisplayDevicesW, sends
 * VM3D_ESCAPE_ADD_CUSTOM_MODES (cmd=0x06) to viogpu3d.sys via D3DKMTEscape,
 * invalidates the active VidPn so dxgkrnl exposes the new mode, and applies
 * it with ChangeDisplaySettingsExW.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif
#ifndef HRESULT_FROM_NT
#define HRESULT_FROM_NT(x) ((HRESULT)((x) | 0x10000000))
#endif

typedef UINT D3DKMT_HANDLE;

typedef struct _VIO_D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME {
    WCHAR         DeviceName[32];
    D3DKMT_HANDLE hAdapter;
    LUID          AdapterLuid;
    UINT          VidPnSourceId;
} VIO_D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME;

typedef struct _VIO_D3DKMT_CLOSEADAPTER {
    D3DKMT_HANDLE hAdapter;
} VIO_D3DKMT_CLOSEADAPTER;

typedef struct _VIO_D3DKMT_ESCAPE {
    D3DKMT_HANDLE hAdapter;
    D3DKMT_HANDLE hDevice;
    UINT          Type;              /* D3DKMT_ESCAPE_DRIVERPRIVATE = 0 */
    UINT          Flags;
    VOID         *pPrivateDriverData;
    UINT          PrivateDriverDataSize;
    D3DKMT_HANDLE hContext;
} VIO_D3DKMT_ESCAPE;

typedef struct _VIO_D3DKMT_INVALIDATEACTIVEVIDPN {
    D3DKMT_HANDLE hAdapter;
    VOID         *pPrivateDriverData;
    UINT          PrivateDriverDataSize;
} VIO_D3DKMT_INVALIDATEACTIVEVIDPN;

typedef NTSTATUS (WINAPI *PFN_D3DKMTOpenAdapterFromGdiDisplayName)(
    VIO_D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTCloseAdapter)(VIO_D3DKMT_CLOSEADAPTER *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTEscape)(CONST VIO_D3DKMT_ESCAPE *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTInvalidateActiveVidPn)(
    CONST VIO_D3DKMT_INVALIDATEACTIVEVIDPN *);

/* VMware Tools 13.1.10 VMwareResolutionSet.exe verified topology request (0xCC B). */
#pragma pack(push, 1)
typedef struct _VM3D_TOPO_DISPLAY_ENTRY {
    UINT width;      /* +0x00 */
    UINT height;     /* +0x04 */
    INT  x;          /* +0x08 */
    INT  y;          /* +0x0C */
    UINT bpp;        /* +0x10 (0 or 32) */
    UINT refreshHz;  /* +0x14 (0 or Hz) */
} VM3D_TOPO_DISPLAY_ENTRY;

typedef struct _VM3D_DISPLAY_TOPOLOGY_REQ {
    UINT                    reserved0;    /* +0x00 = 0 */
    UCHAR                   setMode;      /* +0x04 = 1 */
    UCHAR                   pad[3];       /* +0x05..0x07 */
    UINT                    numDisplays;  /* +0x08 */
    VM3D_TOPO_DISPLAY_ENTRY displays[8];  /* +0x0C..+0xCB */
} VM3D_DISPLAY_TOPOLOGY_REQ;

/* viogpu3d.sys VM3D escape payload (cmd=0x06, payloadSize=4+20). */
typedef struct _VM3D_CUSTOM_MODE_ENTRY {
    ULONG screenId;
    ULONG width;
    ULONG height;
    ULONG refreshMHz;
    ULONG bpp;
} VM3D_CUSTOM_MODE_ENTRY;

typedef struct _VM3D_ADD_CUSTOM_MODES_ESC {
    ULONG                  cmd;          /* 0x06 */
    ULONG                  payloadSize;  /* 24 */
    ULONG                  count;        /* 1 */
    VM3D_CUSTOM_MODE_ENTRY entry;
} VM3D_ADD_CUSTOM_MODES_ESC;
#pragma pack(pop)

typedef char _assert_topo_entry_size[(sizeof(VM3D_TOPO_DISPLAY_ENTRY) == 0x18) ? 1 : -1];
typedef char _assert_topo_req_size[(sizeof(VM3D_DISPLAY_TOPOLOGY_REQ) == 0xCC) ? 1 : -1];
typedef char _assert_esc_size[(sizeof(VM3D_ADD_CUSTOM_MODES_ESC) == 32) ? 1 : -1];
typedef char _assert_d3dkmt_esc_size[(sizeof(VIO_D3DKMT_ESCAPE) == 32) ? 1 : -1];
typedef char _assert_d3dkmt_inv_size[(sizeof(VIO_D3DKMT_INVALIDATEACTIVEVIDPN) == 24) ? 1 : -1];

#define VM3D_DEVAPI_TABLE_SIZE          0x110u
#define VM3D_DEVAPI_SET_TOPOLOGY_OFFSET 0xE8u
#define VM3D_ESCAPE_ADD_CUSTOM_MODES    0x06u
#define VM3D_MAX_DISPLAYS               8u
#define VM3D_MAX_WIDTH                  7680u
#define VM3D_MAX_HEIGHT                 4320u

static HMODULE g_gdi32 = NULL;
static PFN_D3DKMTOpenAdapterFromGdiDisplayName g_openAdapter = NULL;
static PFN_D3DKMTCloseAdapter g_closeAdapter = NULL;
static PFN_D3DKMTEscape g_escape = NULL;
static PFN_D3DKMTInvalidateActiveVidPn g_invalidateVidPn = NULL;
static BOOL g_initialized = FALSE;

static void LogDbg(const WCHAR *fmt, ...)
{
    WCHAR buf[256];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    OutputDebugStringW(buf);
}

static BOOL ContainsInsensitiveW(const WCHAR *haystack, const WCHAR *needle)
{
    size_t nlen = wcslen(needle);
    if (nlen == 0) {
        return TRUE;
    }
    for (const WCHAR *p = haystack; *p != L'\0'; ++p) {
        if (_wcsnicmp(p, needle, nlen) == 0) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL FindVioGpuDisplayName(WCHAR outName[32])
{
    DISPLAY_DEVICEW dd;
    BOOL haveFallback = FALSE;
    WCHAR fallback[32] = { 0 };

    for (DWORD i = 0; ; ++i) {
        ZeroMemory(&dd, sizeof(dd));
        dd.cb = sizeof(dd);
        if (!EnumDisplayDevicesW(NULL, i, &dd, 0)) {
            break;
        }
        if ((dd.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) != 0) {
            continue;
        }
        if ((dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) == 0) {
            continue;
        }
        /* Restrict strictly to viogpu3d so private cmd=0x06 is never sent to
         * another adapter on a dual-GPU guest. */
        if (!ContainsInsensitiveW(dd.DeviceID, L"VEN_1AF4&DEV_1050") &&
            _wcsnicmp(dd.DeviceString, L"VMware SVGA 3D (VirtIO GPU)", 27) != 0) {
            continue;
        }
        if ((dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0) {
            wcsncpy_s(outName, 32, dd.DeviceName, _TRUNCATE);
            return TRUE;
        }
        if (!haveFallback) {
            wcsncpy_s(fallback, 32, dd.DeviceName, _TRUNCATE);
            haveFallback = TRUE;
        }
    }
    if (haveFallback) {
        wcsncpy_s(outName, 32, fallback, _TRUNCATE);
        return TRUE;
    }
    return FALSE;
}

static HRESULT VioGpuVm3dSetTopology(const VM3D_DISPLAY_TOPOLOGY_REQ *req)
{
    WCHAR devName[32] = { 0 };
    UINT pick = 0;
    UINT width, height, bpp, hz, refreshMHz, dmHz;
    VIO_D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME openArg;
    VM3D_ADD_CUSTOM_MODES_ESC esc;
    VIO_D3DKMT_ESCAPE escArg;
    NTSTATUS st;
    DEVMODEW dm;
    LONG dispRc;

    if (!g_initialized || req == NULL) {
        return E_INVALIDARG;
    }
    if (req->numDisplays == 0 || req->numDisplays > VM3D_MAX_DISPLAYS) {
        return E_INVALIDARG;
    }
    if (req->numDisplays > 1u || req->setMode == 0u) {
        LogDbg(L"[viogpu_vm3ddevapi64] note: numDisplays=%u setMode=%u (applying primary)\n",
               req->numDisplays, (UINT)req->setMode);
    }

    for (UINT i = 0; i < req->numDisplays; ++i) {
        if (req->displays[i].x == 0 && req->displays[i].y == 0) {
            pick = i;
            break;
        }
    }

    width = req->displays[pick].width;
    height = req->displays[pick].height;
    /* WDDM 2.x desktop modes are 32bpp; keep escape and DEVMODE consistent. */
    bpp = 32u;
    hz = req->displays[pick].refreshHz;

    if (width < 320u || width > VM3D_MAX_WIDTH ||
        height < 200u || height > VM3D_MAX_HEIGHT) {
        LogDbg(L"[viogpu_vm3ddevapi64] invalid mode %ux%u\n", width, height);
        return E_INVALIDARG;
    }

    refreshMHz = 0u;
    if (hz >= 24u && hz <= 240u) {
        refreshMHz = hz * 1000u;
    } else if (hz >= 24000u && hz <= 240000u) {
        refreshMHz = hz;
    }
    dmHz = refreshMHz ? ((refreshMHz + 500u) / 1000u) : 0u;

    if (!FindVioGpuDisplayName(devName)) {
        LogDbg(L"[viogpu_vm3ddevapi64] no active viogpu3d display found\n");
        return E_FAIL;
    }

    /* 1. Register the requested custom mode in viogpu3d.sys via D3DKMTEscape. */
    if (g_openAdapter && g_closeAdapter && g_escape) {
        ZeroMemory(&openArg, sizeof(openArg));
        wcsncpy_s(openArg.DeviceName, ARRAYSIZE(openArg.DeviceName), devName, _TRUNCATE);
        st = g_openAdapter(&openArg);
        if (NT_SUCCESS(st) && openArg.hAdapter != 0) {
            ZeroMemory(&esc, sizeof(esc));
            esc.cmd = VM3D_ESCAPE_ADD_CUSTOM_MODES;
            esc.payloadSize = sizeof(ULONG) + sizeof(VM3D_CUSTOM_MODE_ENTRY);
            esc.count = 1u;
            esc.entry.screenId = 0u;
            esc.entry.width = width;
            esc.entry.height = height;
            esc.entry.refreshMHz = refreshMHz;
            esc.entry.bpp = bpp;

            ZeroMemory(&escArg, sizeof(escArg));
            escArg.hAdapter = openArg.hAdapter;
            escArg.Type = 0u; /* D3DKMT_ESCAPE_DRIVERPRIVATE */
            escArg.pPrivateDriverData = &esc;
            escArg.PrivateDriverDataSize = sizeof(esc);
            st = g_escape(&escArg);
            LogDbg(L"[viogpu_vm3ddevapi64] escape cmd=6 %ux%u (%u mHz) st=0x%08X\n",
                   width, height, refreshMHz, (UINT)st);

            if (NT_SUCCESS(st) && g_invalidateVidPn) {
                VIO_D3DKMT_INVALIDATEACTIVEVIDPN invArg;
                ZeroMemory(&invArg, sizeof(invArg));
                invArg.hAdapter = openArg.hAdapter;
                NTSTATUS invSt = g_invalidateVidPn(&invArg);
                LogDbg(L"[viogpu_vm3ddevapi64] InvalidateActiveVidPn st=0x%08X\n",
                       (UINT)invSt);
            }

            {
                VIO_D3DKMT_CLOSEADAPTER closeArg;
                closeArg.hAdapter = openArg.hAdapter;
                g_closeAdapter(&closeArg);
            }

            if (!NT_SUCCESS(st)) {
                return HRESULT_FROM_NT(st);
            }
        } else {
            LogDbg(L"[viogpu_vm3ddevapi64] OpenAdapter(%s) failed st=0x%08X\n",
                   devName, (UINT)st);
            return E_FAIL;
        }
    }

    /* 2. Commit the mode on the desktop display via ChangeDisplaySettingsExW. */
    ZeroMemory(&dm, sizeof(dm));
    dm.dmSize = sizeof(dm);
    dm.dmPelsWidth = width;
    dm.dmPelsHeight = height;
    dm.dmBitsPerPel = bpp;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
    if (dmHz >= 24u && dmHz <= 240u) {
        dm.dmDisplayFrequency = dmHz;
        dm.dmFields |= DM_DISPLAYFREQUENCY;
    }

    dispRc = ChangeDisplaySettingsExW(devName, &dm, NULL, CDS_UPDATEREGISTRY, NULL);
    if (dispRc == DISP_CHANGE_BADMODE) {
        Sleep(50);
        dispRc = ChangeDisplaySettingsExW(devName, &dm, NULL, CDS_UPDATEREGISTRY, NULL);
    }
    if (dispRc != DISP_CHANGE_SUCCESSFUL && (dm.dmFields & DM_DISPLAYFREQUENCY) != 0) {
        dm.dmFields &= ~DM_DISPLAYFREQUENCY;
        dispRc = ChangeDisplaySettingsExW(devName, &dm, NULL, CDS_UPDATEREGISTRY, NULL);
    }
    if (dispRc != DISP_CHANGE_SUCCESSFUL) {
        dispRc = ChangeDisplaySettingsExW(devName, &dm, NULL, 0, NULL);
    }

    LogDbg(L"[viogpu_vm3ddevapi64] ChangeDisplaySettingsExW(%s, %ux%u) rc=%ld\n",
           devName, width, height, dispRc);
    return (dispRc == DISP_CHANGE_SUCCESSFUL) ? S_OK : E_FAIL;
}

__declspec(dllexport) HRESULT __cdecl VM3DDevApiInit(UINT *pVersion, VOID *pApiTable)
{
    UCHAR *table;

    if (pVersion == NULL || pApiTable == NULL || *pVersion != 5u) {
        return E_INVALIDARG;
    }

    if (g_gdi32 == NULL) {
        g_gdi32 = GetModuleHandleW(L"gdi32.dll");
        if (g_gdi32 == NULL) {
            g_gdi32 = LoadLibraryW(L"gdi32.dll");
        }
    }
    if (g_gdi32 == NULL) {
        return E_FAIL;
    }

    g_openAdapter = (PFN_D3DKMTOpenAdapterFromGdiDisplayName)GetProcAddress(
        g_gdi32, "D3DKMTOpenAdapterFromGdiDisplayName");
    g_closeAdapter = (PFN_D3DKMTCloseAdapter)GetProcAddress(
        g_gdi32, "D3DKMTCloseAdapter");
    g_escape = (PFN_D3DKMTEscape)GetProcAddress(
        g_gdi32, "D3DKMTEscape");
    g_invalidateVidPn = (PFN_D3DKMTInvalidateActiveVidPn)GetProcAddress(
        g_gdi32, "D3DKMTInvalidateActiveVidPn");

    if (!g_openAdapter || !g_closeAdapter || !g_escape) {
        return E_NOINTERFACE;
    }

    table = (UCHAR *)pApiTable;
    ZeroMemory(table, VM3D_DEVAPI_TABLE_SIZE);
    *(void **)(table + VM3D_DEVAPI_SET_TOPOLOGY_OFFSET) = (void *)VioGpuVm3dSetTopology;
    g_initialized = TRUE;
    LogDbg(L"[viogpu_vm3ddevapi64] initialized (caller ver=%u)\n", *pVersion);
    return S_OK;
}

__declspec(dllexport) VOID __cdecl VM3DDevApiCleanup(VOID)
{
    g_initialized = FALSE;
    LogDbg(L"[viogpu_vm3ddevapi64] cleanup\n");
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst;
    (void)reason;
    (void)reserved;
    /* Keep thread attach/detach notifications enabled for static /MT CRT. */
    return TRUE;
}
