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
 * Usage: d3dprobe.exe [--json [path|-]] [--json-only]
 *                     [all|dxgi|dxgi12|wddm|dx8|dx9_legacy|dx9|dx9dev|d10|d10_0|d11|gl|dcomp|winsat|dwm ...]
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <dwmapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <stdarg.h>
#include <string.h>

#include <d3d9.h>
#include <d3d10_1.h>
#include <d3d11.h>
#include <dxgi.h>
#ifndef _WIN64
#include "dxtest/d3d8_min.h"
#endif

static IDXGIAdapter *g_adapter0 = NULL;   /* kept for the explicit-adapter steps */
static FILE *g_log = NULL;
static char  g_log_path[MAX_PATH];
static volatile LONG g_com_out = 0;
static int   g_quiet_stdout = 0;

/* Structured summary collected for --json output */
typedef struct {
    int  ran;
    int  ok;
    long hr;
    char status[32];
    char detail[256];
} ProbeStepSummary;

typedef struct {
    DWORD os_major;
    DWORD os_minor;
    DWORD os_build;
    BYTE  os_product_type;
    char  os_csd[128];
    char  os_name[96];
    int   is_x64;
    DWORD session_id;
    char  umd_reg_name[260];
    int   wddm_version_raw;
    char  wddm_version_str[32];
    char  gl_vendor[128];
    char  gl_renderer[128];
    char  gl_version[128];
    int   dwm_enabled;
    unsigned int dwm_refresh_hz;
    int    winsat_exe_present;
    int    winsat_xml_count;
    int    winsat_assessed;
    int    winsat_is_software_adapter;
    double winsat_system_score;
    double winsat_cpu_score;
    double winsat_memory_score;
    double winsat_graphics_score;
    double winsat_gaming_score;
    double winsat_disk_score;
    char   winsat_adapter[160];
    char   winsat_xml_name[128];
    ProbeStepSummary dxgi;
    ProbeStepSummary dxgi12;
    ProbeStepSummary wddm;
    ProbeStepSummary dx8;
    ProbeStepSummary dx9_legacy;
    ProbeStepSummary dx9;
    ProbeStepSummary d10;
    ProbeStepSummary d10_0;
    ProbeStepSummary d11;
    ProbeStepSummary gl;
    ProbeStepSummary dcomp;
    ProbeStepSummary winsat;
    ProbeStepSummary dwm;
} ProbeSummary;

static ProbeSummary g_sum;

static void sum_set(ProbeStepSummary *s, int ok, long hr, const char *status, const char *detail_fmt, ...)
{
    s->ran = 1;
    s->ok = ok;
    s->hr = hr;
    _snprintf_s(s->status, sizeof(s->status), _TRUNCATE, "%s", status ? status : (ok ? "ok" : "fail"));
    if (detail_fmt) {
        va_list ap;
        va_start(ap, detail_fmt);
        _vsnprintf_s(s->detail, sizeof(s->detail), _TRUNCATE, detail_fmt, ap);
        va_end(ap);
    } else {
        s->detail[0] = '\0';
    }
}

static void json_escape_fputs(FILE *f, const char *s)
{
    fputc('"', f);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            unsigned char c = *p;
            if (c == '"') fputs("\\\"", f);
            else if (c == '\\') fputs("\\\\", f);
            else if (c == '\b') fputs("\\b", f);
            else if (c == '\f') fputs("\\f", f);
            else if (c == '\n') fputs("\\n", f);
            else if (c == '\r') fputs("\\r", f);
            else if (c == '\t') fputs("\\t", f);
            else if (c < 0x20) fprintf(f, "\\u%04x", (unsigned)c);
            else fputc((int)c, f);
        }
    }
    fputc('"', f);
}

static void write_step_json(FILE *f, const char *name, const ProbeStepSummary *s, int comma)
{
    fprintf(f, "    \"%s\": {\"ran\": %s, \"ok\": %s, \"hr\": \"0x%08lx\", \"status\": ",
            name, s->ran ? "true" : "false", s->ok ? "true" : "false", (unsigned long)s->hr);
    json_escape_fputs(f, s->ran ? s->status : "not_run");
    fputs(", \"detail\": ", f);
    json_escape_fputs(f, s->detail);
    fprintf(f, "}%s\n", comma ? "," : "");
}

static void write_summary_json(FILE *f)
{
    fputs("{\n", f);
    fprintf(f, "  \"os\": {\"major\": %lu, \"minor\": %lu, \"build\": %lu, \"productType\": %u, \"name\": ",
            (unsigned long)g_sum.os_major, (unsigned long)g_sum.os_minor,
            (unsigned long)g_sum.os_build, (unsigned)g_sum.os_product_type);
    json_escape_fputs(f, g_sum.os_name);
    fputs(", \"csd\": ", f);
    json_escape_fputs(f, g_sum.os_csd);
    fputs("},\n", f);
    fprintf(f, "  \"arch\": \"%s\",\n", g_sum.is_x64 ? "x64" : "x86");
    fprintf(f, "  \"session\": %lu,\n", (unsigned long)g_sum.session_id);
    fputs("  \"umdRegistryName\": ", f);
    json_escape_fputs(f, g_sum.umd_reg_name);
    fputs(",\n", f);
    fprintf(f, "  \"wddm\": {\"raw\": %d, \"version\": ", g_sum.wddm_version_raw);
    json_escape_fputs(f, g_sum.wddm_version_str);
    fputs("},\n", f);
    fputs("  \"opengl\": {\"vendor\": ", f);
    json_escape_fputs(f, g_sum.gl_vendor);
    fputs(", \"renderer\": ", f);
    json_escape_fputs(f, g_sum.gl_renderer);
    fputs(", \"version\": ", f);
    json_escape_fputs(f, g_sum.gl_version);
    fputs("},\n", f);
    fprintf(f, "  \"dwm\": {\"enabled\": %s, \"refreshHz\": %u},\n",
            g_sum.dwm_enabled ? "true" : "false", g_sum.dwm_refresh_hz);
    fprintf(f, "  \"winsat\": {\"exePresent\": %s, \"assessed\": %s, \"xmlCount\": %d, \"softwareAdapter\": %s, "
               "\"system\": %.2f, \"cpu\": %.2f, \"memory\": %.2f, \"graphics\": %.2f, \"gaming\": %.2f, \"disk\": %.2f, \"adapter\": ",
            g_sum.winsat_exe_present ? "true" : "false",
            g_sum.winsat_assessed ? "true" : "false",
            g_sum.winsat_xml_count,
            g_sum.winsat_is_software_adapter ? "true" : "false",
            g_sum.winsat_system_score,
            g_sum.winsat_cpu_score,
            g_sum.winsat_memory_score,
            g_sum.winsat_graphics_score,
            g_sum.winsat_gaming_score,
            g_sum.winsat_disk_score);
    json_escape_fputs(f, g_sum.winsat_adapter);
    fputs(", \"xmlFile\": ", f);
    json_escape_fputs(f, g_sum.winsat_xml_name);
    fputs("},\n", f);
    fputs("  \"steps\": {\n", f);
    write_step_json(f, "dxgi",       &g_sum.dxgi,       1);
    write_step_json(f, "dxgi12",     &g_sum.dxgi12,     1);
    write_step_json(f, "wddm",       &g_sum.wddm,       1);
    write_step_json(f, "dx8",        &g_sum.dx8,        1);
    write_step_json(f, "dx9_legacy", &g_sum.dx9_legacy, 1);
    write_step_json(f, "dx9",        &g_sum.dx9,        1);
    write_step_json(f, "d10",        &g_sum.d10,        1);
    write_step_json(f, "d10_0",      &g_sum.d10_0,      1);
    write_step_json(f, "d11",        &g_sum.d11,        1);
    write_step_json(f, "gl",         &g_sum.gl,         1);
    write_step_json(f, "dcomp",      &g_sum.dcomp,      1);
    write_step_json(f, "winsat",     &g_sum.winsat,     1);
    write_step_json(f, "dwm",        &g_sum.dwm,        0);
    fputs("  }\n}\n", f);
}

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

static PFN_D3DKMTEscape       g_pEscape = NULL;
static PFN_D3DKMTCloseAdapter g_pCloseAdapter = NULL;
static D3DKMT_HANDLE_L        g_hAdapter = 0;
static int                    g_escape_ok = 0;
static int                    g_escape_tried = 0;
static int                    g_escape_lines = 0;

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

    if (!g_quiet_stdout) {
        fputs(buf, stdout);
        fflush(stdout);
    }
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
    g_pCloseAdapter = (PFN_D3DKMTCloseAdapter)GetProcAddress(gdi, "D3DKMTCloseAdapter");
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

static void close_escape_channel(void)
{
    g_escape_ok = 0;
    if (g_hAdapter && g_pCloseAdapter) {
        D3DKMT_HANDLE_L h = g_hAdapter;
        g_hAdapter = 0;
        g_pCloseAdapter(&h);
    }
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
    if (!pCreate) {
        sum_set(&g_sum.dxgi, 0, E_NOTIMPL, "unavailable", "dxgi.dll unavailable");
        return;
    }

    IDXGIFactory *factory = NULL;
    HRESULT hr = pCreate(__uuidof(IDXGIFactory), (void **)&factory);
    report_hr("CreateDXGIFactory", hr);
    if (FAILED(hr) || !factory) {
        sum_set(&g_sum.dxgi, 0, FAILED(hr) ? hr : E_FAIL, "fail", "CreateDXGIFactory failed");
        return;
    }

    UINT adapterCount = 0;
    HRESULT lastEnumHr = S_OK;
    for (UINT i = 0; ; ++i) {
        IDXGIAdapter *adapter = NULL;
        hr = factory->EnumAdapters(i, &adapter);
        if (hr == DXGI_ERROR_NOT_FOUND) break;
        lastEnumHr = hr;
        report_hr("EnumAdapters", hr);
        if (FAILED(hr) || !adapter) break;
        adapterCount++;

        DXGI_ADAPTER_DESC desc;
        memset(&desc, 0, sizeof(desc));
        int descOk = SUCCEEDED(adapter->GetDesc(&desc));
        if (descOk) {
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
            if (descOk) open_escape_channel(&desc.AdapterLuid);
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
    if (adapterCount > 0) {
        sum_set(&g_sum.dxgi, 1, S_OK, "ok", "adapters=%u", adapterCount);
    } else {
        sum_set(&g_sum.dxgi, 0, FAILED(lastEnumHr) ? lastEnumHr : DXGI_ERROR_NOT_FOUND,
                "fail", "no DXGI adapters enumerated");
    }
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
    if (!pCreate) {
        sum_set(&g_sum.dx9, 0, E_NOTIMPL, "unavailable", "Direct3DCreate9Ex unavailable");
        return;
    }

    IDirect3D9Ex *d3d = NULL;
    HRESULT hr = pCreate(D3D_SDK_VERSION, &d3d);
    report_hr("Direct3DCreate9Ex", hr);
    if (FAILED(hr) || !d3d) {
        sum_set(&g_sum.dx9, 0, FAILED(hr) ? hr : E_FAIL, "fail", "Direct3DCreate9Ex failed");
        return;
    }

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

    /* Resolve UserModeDriverName / UserModeDriverNameWoW dynamically from the
     * active display adapter class key instead of hardcoding neptune_umd.dll. */
    {
        char umdName[260];
        memset(umdName, 0, sizeof(umdName));
        HKEY clsKey = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}",
                          0, KEY_READ, &clsKey) == ERROR_SUCCESS) {
            BOOL isWow64 = FALSE;
#ifndef _WIN64
            typedef BOOL (WINAPI *PFN_IsWow64Process)(HANDLE, PBOOL);
            PFN_IsWow64Process pWow = (PFN_IsWow64Process)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process");
            if (pWow) pWow(GetCurrentProcess(), &isWow64);
#endif
            const char *valName = isWow64 ? "UserModeDriverNameWoW" : "UserModeDriverName";
            for (int idx = 0; idx < 16 && !umdName[0]; ++idx) {
                char sub[16];
                _snprintf_s(sub, sizeof(sub), _TRUNCATE, "%04d", idx);
                HKEY sk = NULL;
                if (RegOpenKeyExA(clsKey, sub, 0, KEY_READ, &sk) == ERROR_SUCCESS) {
                    DWORD type = 0, cb = sizeof(umdName) - 1;
                    memset(umdName, 0, sizeof(umdName));
                    LONG qrc = RegQueryValueExA(sk, valName, NULL, &type, (BYTE *)umdName, &cb);
                    if (qrc == ERROR_SUCCESS && (type == REG_SZ || type == REG_MULTI_SZ) && cb > 0) {
                        umdName[cb < sizeof(umdName) ? cb : sizeof(umdName) - 1] = '\0';
                    } else {
                        umdName[0] = '\0';
                    }
                    if (!umdName[0] && isWow64) {
                        type = 0;
                        cb = sizeof(umdName) - 1;
                        memset(umdName, 0, sizeof(umdName));
                        qrc = RegQueryValueExA(sk, "UserModeDriverName", NULL, &type, (BYTE *)umdName, &cb);
                        if (qrc == ERROR_SUCCESS && (type == REG_SZ || type == REG_MULTI_SZ) && cb > 0) {
                            umdName[cb < sizeof(umdName) ? cb : sizeof(umdName) - 1] = '\0';
                        } else {
                            umdName[0] = '\0';
                        }
                    }
                    RegCloseKey(sk);
                }
            }
            RegCloseKey(clsKey);
        }
        if (umdName[0]) {
            _snprintf_s(g_sum.umd_reg_name, sizeof(g_sum.umd_reg_name), _TRUNCATE, "%s", umdName);
        }
        const char *probeDll = umdName[0] ? umdName : "neptune_umd.dll";
        SetLastError(0);
        HMODULE hUmd = LoadLibraryA(probeDll);
        out("[probe]   LoadLibrary(%s) = %p (err %lu)\n",
            probeDll, (void *)hUmd, (unsigned long)GetLastError());
        if (hUmd) {
            out("[probe]   GetProcAddress(OpenAdapter) = %p\n",
                (void *)GetProcAddress(hUmd, "OpenAdapter"));
            FreeLibrary(hUmd);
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

    int createdOk = 0;
    int sharedOk = 0;
    HRESULT firstErrHr = E_FAIL;
    for (UINT a = 0; a < (count ? count : 1); ++a) {
        IDirect3DDevice9Ex *dev = NULL;
        hr = d3d->CreateDeviceEx(a, D3DDEVTYPE_HAL, hwnd,
                                 D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE,
                                 &pp, NULL, &dev);
        if (SUCCEEDED(hr) && dev) {
            createdOk++;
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
                    sharedOk++;
                    out("[probe]     shared handle = %p\n", hShared);
                    if (pTex) pTex->Release();
                }
            }
            dev->Release();
        } else {
            if (createdOk == 0 && firstErrHr == E_FAIL) firstErrHr = hr;
            char what[64];
            _snprintf_s(what, sizeof(what), _TRUNCATE, "CreateDeviceEx(HAL) adapter[%u]", a);
            report_hr(what, hr);
        }
    }

    if (hwnd) DestroyWindow(hwnd);
    d3d->Release();
    if (createdOk > 0) {
        sum_set(&g_sum.dx9, 1, S_OK, "ok", "adapters=%u created=%d sharedRT=%d", count, createdOk, sharedOk);
    } else {
        sum_set(&g_sum.dx9, 0, firstErrHr, "fail", "adapters=%u CreateDeviceEx(HAL) failed", count);
    }
}

/* ---------- D3D10.1 / D3D10 ---------- */

static void step_d10_1(void)
{
    out("[probe] ---- D3D10.1 ----\n");

    PFN_D3D10CreateDevice1 pCreate =
        (PFN_D3D10CreateDevice1)resolve("d3d10_1.dll", "D3D10CreateDevice1");
    if (!pCreate) {
        sum_set(&g_sum.d10, 0, E_NOTIMPL, "unavailable", "d3d10_1.dll unavailable");
        return;
    }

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
    int dwmPathOk = 0;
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
            dwmPathOk = 1;
        }
    } else {
        out("[probe]   no DXGI adapter for the explicit-adapter call\n");
    }

    if (FAILED(hr) || !dev) {
        sum_set(&g_sum.d10, 0, FAILED(hr) ? hr : E_FAIL, "fail", "D3D10CreateDevice1 failed");
        return;
    }

    D3D10_FEATURE_LEVEL1 fl = dev->GetFeatureLevel();
    out("[probe]   GetFeatureLevel = 0x%04x\n", (unsigned)fl);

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
    HRESULT hrTex = dev->CreateTexture2D(&td, NULL, &tex);
    report_hr("CreateTexture2D(BGRA8 RT)", hrTex);
    if (SUCCEEDED(hrTex) && tex) {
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
    HRESULT hrSharedHandle = E_FAIL;
    hr = dev->CreateTexture2D(&sd, NULL, &sh);
    report_hr("CreateTexture2D(BGRA8 RT, MISC_SHARED)", hr);
    if (SUCCEEDED(hr) && sh) {
        HANDLE hShared = NULL;
        IDXGIResource *res = NULL;
        hr = sh->QueryInterface(__uuidof(IDXGIResource), (void **)&res);
        report_hr("QueryInterface(IDXGIResource)", hr);
        if (SUCCEEDED(hr) && res) {
            hrSharedHandle = res->GetSharedHandle(&hShared);
            report_hr("IDXGIResource::GetSharedHandle", hrSharedHandle);
            if (SUCCEEDED(hrSharedHandle))
                out("[probe]     shared handle = %p\n", hShared);
            res->Release();
        }
        sh->Release();
    }
    dev->Release();
    sum_set(&g_sum.d10, SUCCEEDED(hrTex), SUCCEEDED(hrTex) ? S_OK : hrTex,
            SUCCEEDED(hrTex) ? "ok" : "fail",
            "fl=0x%04x dwmPath=%d rt=%d shared=%d",
            (unsigned)fl, dwmPathOk, SUCCEEDED(hrTex) ? 1 : 0, SUCCEEDED(hrSharedHandle) ? 1 : 0);
}

static void step_d10_0(void)
{
    out("[probe] ---- D3D10.0 ----\n");

    PFN_D3D10CreateDevice pCreate =
        (PFN_D3D10CreateDevice)resolve("d3d10.dll", "D3D10CreateDevice");
    if (!pCreate) {
        sum_set(&g_sum.d10_0, 0, E_NOTIMPL, "unavailable", "d3d10.dll unavailable");
        return;
    }

    ID3D10Device *dev = NULL;
    /* D3D10.0 (d3d10.dll) strips D3D10_CREATE_DEVICE_BGRA_SUPPORT and rejects
     * B8G8R8A8_UNORM render targets on Win7 and Win8.1+. Use spec-legal
     * flags=0 and R8G8B8A8_UNORM here; BGRA8 RT is exercised by D3D10.1/D3D11. */
    HRESULT hr = pCreate(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL,
                         0,
                         D3D10_SDK_VERSION, &dev);
    report_hr("D3D10CreateDevice(NULL, FL10_0)", hr);
    if (FAILED(hr) || !dev) {
        sum_set(&g_sum.d10_0, 0, FAILED(hr) ? hr : E_FAIL, "fail", "D3D10CreateDevice failed");
        return;
    }

    D3D10_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = 320;
    td.Height = 240;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D10_USAGE_DEFAULT;
    td.BindFlags = D3D10_BIND_RENDER_TARGET;
    ID3D10Texture2D *tex = NULL;
    HRESULT hrTex = dev->CreateTexture2D(&td, NULL, &tex);
    report_hr("CreateTexture2D(RGBA8 RT)", hrTex);
    if (tex) tex->Release();
    dev->Release();
    sum_set(&g_sum.d10_0, SUCCEEDED(hrTex), hrTex, SUCCEEDED(hrTex) ? "ok" : "fail",
            "device=ok rt=0x%08lx", (unsigned long)hrTex);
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
    if (!pCreate) {
        sum_set(&g_sum.d11, 0, E_NOTIMPL, "unavailable", "d3d11.dll unavailable");
        return;
    }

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
        if (ctx) ctx->Release();
        sum_set(&g_sum.d11, 1, S_OK, "ok", "featureLevel=0x%04x", (unsigned)got);
    } else {
        if (ctx) ctx->Release();
        sum_set(&g_sum.d11, 0, FAILED(hr) ? hr : E_FAIL, "fail", "D3D11CreateDevice failed");
    }
}

static const char *strcasestr_local(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return hay;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return p;
    }
    return NULL;
}

static int extract_xml_tag_text(const char *xml, const char *tag, char *outBuf, size_t outSz)
{
    if (!xml || !tag || !*tag || !outBuf || outSz < 2) return 0;
    outBuf[0] = '\0';
    size_t tagLen = strlen(tag);
    const char *p = xml;
    while ((p = strchr(p, '<')) != NULL) {
        ++p;
        if (*p == '/' || *p == '!' || *p == '?') continue;
        size_t i = 0;
        while (i < tagLen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)tag[i])) {
            ++i;
        }
        if (i != tagLen) continue;
        char next = p[tagLen];
        if (next != '>' && next != ' ' && next != '\t' && next != '\r' && next != '\n')
            continue;
        const char *gt = strchr(p + tagLen, '>');
        if (!gt) return 0;
        if (gt > p && gt[-1] == '/') {
            p = gt + 1;
            continue;
        }
        const char *valStart = gt + 1;
        const char *end = valStart;
        char closePat[96];
        _snprintf_s(closePat, sizeof(closePat), _TRUNCATE, "</%s>", tag);
        const char *closePos = strcasestr_local(valStart, closePat);
        if (!closePos) return 0;
        end = closePos;
        while (valStart < end && (*valStart == ' ' || *valStart == '\t' || *valStart == '\r' || *valStart == '\n'))
            ++valStart;
        while (end > valStart && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
            --end;
        if ((size_t)(end - valStart) >= 12 &&
            strncmp(valStart, "<![CDATA[", 9) == 0 &&
            strncmp(end - 3, "]]>", 3) == 0) {
            valStart += 9;
            end -= 3;
            while (valStart < end && (*valStart == ' ' || *valStart == '\t' || *valStart == '\r' || *valStart == '\n'))
                ++valStart;
            while (end > valStart && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
                --end;
        }
        size_t len = (size_t)(end - valStart);
        if (len >= outSz) len = outSz - 1;
        memcpy(outBuf, valStart, len);
        outBuf[len] = '\0';
        return len > 0;
    }
    return 0;
}

static int winsat_adapter_looks_software(const char *name)
{
    if (!name || !*name) return 0;
    return strcasestr_local(name, "Microsoft Basic") != NULL ||
           strcasestr_local(name, "Standard VGA") != NULL ||
           strcasestr_local(name, "WARP") != NULL ||
           strcasestr_local(name, "Basic Render") != NULL;
}

static int parse_winsat_formal_xml(const char *fullPath, const char *fileName)
{
    HANDLE hf = CreateFileA(fullPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;

    DWORD fileSize = GetFileSize(hf, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize < 16) {
        CloseHandle(hf);
        return 0;
    }
    const DWORD kMaxBytes = 512u * 1024u;
    DWORD toRead = (fileSize > kMaxBytes) ? kMaxBytes : fileSize;
    unsigned char *raw = (unsigned char *)malloc((size_t)toRead + 4u);
    if (!raw) {
        CloseHandle(hf);
        return 0;
    }
    DWORD got = 0;
    BOOL okRead = ReadFile(hf, raw, toRead, &got, NULL);
    CloseHandle(hf);
    if (!okRead || got < 16) {
        free(raw);
        return 0;
    }
    raw[got] = 0;
    raw[got + 1] = 0;

    char *utf8 = NULL;
    int isUtf16Le = (got >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) ||
                    (got >= 4 && raw[1] == 0x00 && raw[3] == 0x00 && raw[0] != 0x00);
    if (isUtf16Le) {
        size_t startOff = (raw[0] == 0xFF && raw[1] == 0xFE) ? 2u : 0u;
        int wchars = (int)((got - startOff) / 2u);
        const WCHAR *wptr = (const WCHAR *)(raw + startOff);
        int need = WideCharToMultiByte(CP_UTF8, 0, wptr, wchars, NULL, 0, NULL, NULL);
        if (need > 0) {
            utf8 = (char *)malloc((size_t)need + 1u);
            if (utf8) {
                int wrote = WideCharToMultiByte(CP_UTF8, 0, wptr, wchars, utf8, need, NULL, NULL);
                utf8[(wrote > 0 && wrote <= need) ? wrote : 0] = '\0';
            }
        }
    } else {
        size_t startOff = (got >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) ? 3u : 0u;
        size_t len = got - startOff;
        utf8 = (char *)malloc(len + 1u);
        if (utf8) {
            memcpy(utf8, raw + startOff, len);
            utf8[len] = '\0';
        }
    }
    free(raw);
    if (!utf8) return 0;

    const char *winSpr = strcasestr_local(utf8, "<WinSPR");
    const char *scoreRoot = winSpr ? winSpr : utf8;
    char tmp[160];
    int hasGfx = 0, hasD3d = 0;

    if (extract_xml_tag_text(scoreRoot, "SystemScore", tmp, sizeof(tmp)))
        g_sum.winsat_system_score = strtod(tmp, NULL);
    if (extract_xml_tag_text(scoreRoot, "CpuScore", tmp, sizeof(tmp)))
        g_sum.winsat_cpu_score = strtod(tmp, NULL);
    if (extract_xml_tag_text(scoreRoot, "MemoryScore", tmp, sizeof(tmp)))
        g_sum.winsat_memory_score = strtod(tmp, NULL);
    if (extract_xml_tag_text(scoreRoot, "GraphicsScore", tmp, sizeof(tmp))) {
        g_sum.winsat_graphics_score = strtod(tmp, NULL);
        hasGfx = 1;
    }
    if (extract_xml_tag_text(scoreRoot, "GamingScore", tmp, sizeof(tmp))) {
        g_sum.winsat_gaming_score = strtod(tmp, NULL);
        hasD3d = 1;
    }
    if (extract_xml_tag_text(scoreRoot, "DiskScore", tmp, sizeof(tmp)))
        g_sum.winsat_disk_score = strtod(tmp, NULL);

    const char *gfxSec = strcasestr_local(utf8, "<Graphics>");
    if (!extract_xml_tag_text(gfxSec ? gfxSec : utf8, "AdapterDescription",
                              g_sum.winsat_adapter, sizeof(g_sum.winsat_adapter))) {
        extract_xml_tag_text(utf8, "PrimaryAdapterString",
                             g_sum.winsat_adapter, sizeof(g_sum.winsat_adapter));
    }

    _snprintf_s(g_sum.winsat_xml_name, sizeof(g_sum.winsat_xml_name), _TRUNCATE, "%s",
                fileName ? fileName : "");
    free(utf8);
    return (hasGfx || hasD3d);
}

static void step_winsat(void)
{
    out("[probe] ---- WinSAT ----\n");

    char winDir[MAX_PATH];
    memset(winDir, 0, sizeof(winDir));
    UINT wlen = GetWindowsDirectoryA(winDir, sizeof(winDir));
    if (wlen == 0 || wlen >= sizeof(winDir)) {
        _snprintf_s(winDir, sizeof(winDir), _TRUNCATE, "C:\\Windows");
    }

    /* Check WinSAT.exe presence (System32 or Sysnative under WoW64). */
    char exePath[MAX_PATH];
    _snprintf_s(exePath, sizeof(exePath), _TRUNCATE, "%s\\System32\\WinSAT.exe", winDir);
    DWORD attr = GetFileAttributesA(exePath);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        _snprintf_s(exePath, sizeof(exePath), _TRUNCATE, "%s\\Sysnative\\WinSAT.exe", winDir);
        attr = GetFileAttributesA(exePath);
    }
    int exePresent = (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
    g_sum.winsat_exe_present = exePresent;
    out("[probe]   WinSAT.exe present = %d\n", exePresent);

    /* 1. Inspect legacy registry (Vista/Win7 primary, also check 64-bit view under WoW64). */
    HKEY key = NULL;
    DWORD assessState = 0;
    int hasAssessState = 0;
    DWORD regAssessCount = 0;
    char regAdapter[160];
    memset(regAdapter, 0, sizeof(regAdapter));

    LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinSAT",
                            0, KEY_READ | KEY_WOW64_64KEY, &key);
    if (rc != ERROR_SUCCESS) {
        rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                           "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinSAT",
                           0, KEY_READ, &key);
    }
    if (rc == ERROR_SUCCESS) {
        const char *names[] = { "WinSATAssessmentState", "PrimaryAdapterString",
                                "PrimaryAdapterId" };
        for (int i = 0; i < 3; ++i) {
            DWORD type = 0, cb = 0;
            LONG qrc = RegQueryValueExA(key, names[i], NULL, &type, NULL, &cb);
            if (qrc != ERROR_SUCCESS) {
                out("[probe]   %-26s = <absent> (0x%08lx)\n", names[i], (unsigned long)qrc);
                continue;
            }
            if (type == REG_DWORD && cb == 4) {
                DWORD v = 0;
                DWORD vcb = sizeof(v);
                if (RegQueryValueExA(key, names[i], NULL, &type, (BYTE *)&v, &vcb) == ERROR_SUCCESS) {
                    out("[probe]   %-26s = %lu\n", names[i], (unsigned long)v);
                    if (i == 0) {
                        assessState = v;
                        hasAssessState = 1;
                    }
                }
            } else if (type == REG_SZ) {
                char buf[260];
                memset(buf, 0, sizeof(buf));
                DWORD bufCb = sizeof(buf) - 1;
                if (RegQueryValueExA(key, names[i], NULL, &type, (BYTE *)buf, &bufCb) == ERROR_SUCCESS) {
                    buf[bufCb < sizeof(buf) ? bufCb : sizeof(buf) - 1] = '\0';
                    out("[probe]   %-26s = \"%s\"\n", names[i], buf);
                    if (i == 1) {
                        _snprintf_s(regAdapter, sizeof(regAdapter), _TRUNCATE, "%s", buf);
                    }
                }
            }
        }
        RegCloseKey(key);
        key = NULL;

        const char *store = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinSAT\\DataStore";
        LONG drc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, store, 0, KEY_READ | KEY_WOW64_64KEY, &key);
        if (drc != ERROR_SUCCESS) {
            drc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, store, 0, KEY_READ, &key);
        }
        if (drc == ERROR_SUCCESS) {
            char sub[260];
            for (;; ++regAssessCount) {
                DWORD cch = sizeof(sub);
                if (RegEnumKeyExA(key, regAssessCount, sub, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                    break;
                out("[probe]   reg assessment: %s\n", sub);
            }
            RegCloseKey(key);
            key = NULL;
        }
    } else {
        out("[probe]   WinSAT registry key absent (rc=%ld; normal on Win8+/Win10 before assessment)\n", rc);
    }

    /* 2. Inspect %WinDir%\Performance\WinSAT\DataStore formal XMLs (Win7+: *Formal.Assessment*.xml, Vista: *Assessment (Formal)*.xml). */
    static const char *const kWinSatPatterns[] = {
        "%s\\Performance\\WinSAT\\DataStore\\*Formal.Assessment*.xml",
        "%s\\Performance\\WinSAT\\DataStore\\*Assessment (Formal)*.xml",
    };
    int xmlCount = 0;
    char newestName[MAX_PATH];
    FILETIME newestTime;
    memset(newestName, 0, sizeof(newestName));
    memset(&newestTime, 0, sizeof(newestTime));
    for (int pi = 0; pi < 2; ++pi) {
        char pattern[MAX_PATH];
        _snprintf_s(pattern, sizeof(pattern), _TRUNCATE, kWinSatPatterns[pi], winDir);
        WIN32_FIND_DATAA fd;
        HANDLE hFind = FindFirstFileA(pattern, &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                ++xmlCount;
                if (xmlCount == 1 || CompareFileTime(&fd.ftLastWriteTime, &newestTime) >= 0) {
                    newestTime = fd.ftLastWriteTime;
                    _snprintf_s(newestName, sizeof(newestName), _TRUNCATE, "%s", fd.cFileName);
                }
            } while (FindNextFileA(hFind, &fd));
            FindClose(hFind);
        }
    }
    g_sum.winsat_xml_count = xmlCount;

    int parsedXml = 0;
    if (xmlCount > 0 && newestName[0]) {
        char fullXml[MAX_PATH];
        _snprintf_s(fullXml, sizeof(fullXml), _TRUNCATE,
                    "%s\\Performance\\WinSAT\\DataStore\\%s", winDir, newestName);
        parsedXml = parse_winsat_formal_xml(fullXml, newestName);
        if (!g_sum.winsat_adapter[0] && regAdapter[0]) {
            _snprintf_s(g_sum.winsat_adapter, sizeof(g_sum.winsat_adapter), _TRUNCATE, "%s", regAdapter);
        }
        out("[probe]   DataStore XML (%d found, newest=\"%s\"): parsed=%d sys=%.1f cpu=%.1f mem=%.1f gfx=%.1f d3d=%.1f disk=%.1f adapter=\"%s\"\n",
            xmlCount, newestName, parsedXml,
            g_sum.winsat_system_score, g_sum.winsat_cpu_score, g_sum.winsat_memory_score,
            g_sum.winsat_graphics_score, g_sum.winsat_gaming_score, g_sum.winsat_disk_score,
            g_sum.winsat_adapter);
    }

    if (!exePresent && !parsedXml && regAssessCount == 0) {
        sum_set(&g_sum.winsat, 0, E_NOTIMPL, "unavailable",
                "WinSAT.exe absent (pre-Vista / unsupported SKU)");
        return;
    }

    if (parsedXml) {
        g_sum.winsat_assessed = 1;
        int isSw = winsat_adapter_looks_software(g_sum.winsat_adapter);
        g_sum.winsat_is_software_adapter = isSw;
        /* Honest gate: require hardware adapter and real >1.0 GraphicsScore + GamingScore (no WARP/software fallback). */
        int hwPass = (!isSw) && (g_sum.winsat_graphics_score > 1.0) && (g_sum.winsat_gaming_score > 1.0);
        sum_set(&g_sum.winsat, hwPass, hwPass ? S_OK : S_FALSE,
                hwPass ? "ok" : (isSw ? "software_adapter" : "low_score"),
                "gfx=%.1f d3d=%.1f cpu=%.1f mem=%.1f disk=%.1f xml=%d%s",
                g_sum.winsat_graphics_score, g_sum.winsat_gaming_score,
                g_sum.winsat_cpu_score, g_sum.winsat_memory_score, g_sum.winsat_disk_score,
                xmlCount, isSw ? " (WARP/software)" : "");
        return;
    }

    /* Fallback for legacy Vista/Win7 registry-only state without XML. */
    if (regAssessCount > 0 || (hasAssessState && assessState == 1)) {
        g_sum.winsat_assessed = 1;
        sum_set(&g_sum.winsat, 1, S_OK, "ok",
                "state=%lu regAssessments=%lu (no DataStore XML)",
                (unsigned long)assessState, (unsigned long)regAssessCount);
        return;
    }

    sum_set(&g_sum.winsat, 0, S_FALSE, "not_assessed",
            "WinSAT.exe present; no formal assessment in DataStore (run winsat formal)");
}

static void step_dwm(void)
{
    out("[probe] ---- DWM ----\n");
    PFN_DwmIsCompositionEnabled pEnabled =
        (PFN_DwmIsCompositionEnabled)resolve("dwmapi.dll", "DwmIsCompositionEnabled");
    PFN_DwmGetCompositionTimingInfo pTiming =
        (PFN_DwmGetCompositionTimingInfo)resolve("dwmapi.dll", "DwmGetCompositionTimingInfo");
    if (!pEnabled || !pTiming) {
        sum_set(&g_sum.dwm, 0, E_NOTIMPL, "unavailable", "dwmapi.dll unavailable");
        return;
    }

    BOOL enabled = FALSE;
    HRESULT hrEn = pEnabled(&enabled);
    report_hr("DwmIsCompositionEnabled", hrEn);
    if (SUCCEEDED(hrEn)) {
        g_sum.dwm_enabled = enabled ? 1 : 0;
        out("[probe]   composition enabled = %d\n", (int)enabled);
    }

    DWM_TIMING_INFO ti;
    memset(&ti, 0, sizeof(ti));
    ti.cbSize = sizeof(ti);
    HRESULT hr = pTiming(NULL, &ti);
    report_hr("DwmGetCompositionTimingInfo", hr);
    if (SUCCEEDED(hr)) {
        if (ti.rateRefresh.uiDenominator) {
            g_sum.dwm_refresh_hz = ti.rateRefresh.uiNumerator / ti.rateRefresh.uiDenominator;
            out("[probe]   refresh %u Hz\n", g_sum.dwm_refresh_hz);
        }
    }
    const char *st = "fail";
    int ok = 0;
    if (SUCCEEDED(hrEn) && !enabled) {
        st = "disabled";
        ok = 0;
    } else if (SUCCEEDED(hrEn) && enabled && SUCCEEDED(hr)) {
        st = "ok";
        ok = 1;
    }
    sum_set(&g_sum.dwm, ok, SUCCEEDED(hrEn) ? hr : hrEn, st,
            "enabled=%d refreshHz=%u", g_sum.dwm_enabled, g_sum.dwm_refresh_hz);
}

/* ---------- Cross-OS Probes: dx8, dx9_legacy, gl, dxgi12, dcomp, wddm ---------- */

static void step_dx8(void)
{
    out("[probe] ---- D3D8 ----\n");
#ifdef _WIN64
    out("[probe]   D3D8 is x86-only; skipped in 64-bit process\n");
    sum_set(&g_sum.dx8, 1, S_OK, "skipped_x64", "x86-only API");
#else
    typedef IDirect3D8 *(WINAPI *PFN_Direct3DCreate8)(UINT);
    PFN_Direct3DCreate8 pCreate8 = (PFN_Direct3DCreate8)resolve("d3d8.dll", "Direct3DCreate8");
    if (!pCreate8) {
        sum_set(&g_sum.dx8, 0, E_FAIL, "unavailable", "d3d8.dll unavailable");
        return;
    }
    IDirect3D8 *d3d8 = pCreate8(D3D8_SDK_VERSION);
    if (!d3d8) {
        out("[probe]   Direct3DCreate8(220) returned NULL\n");
        sum_set(&g_sum.dx8, 0, E_FAIL, "fail", "Direct3DCreate8 returned NULL");
        return;
    }
    UINT count = d3d8->GetAdapterCount();
    out("[probe]   GetAdapterCount = %u\n", count);
    if (count == 0) {
        d3d8->Release();
        sum_set(&g_sum.dx8, 0, E_FAIL, "fail", "adapters=0");
        return;
    }
    {
        D3DADAPTER_IDENTIFIER8 id;
        memset(&id, 0, sizeof(id));
        if (SUCCEEDED(d3d8->GetAdapterIdentifier(0, 0, &id))) {
            out("[probe]   adapter[0] \"%s\" vendor=0x%04x device=0x%04x drv=%s\n",
                id.Description, (unsigned)id.VendorId, (unsigned)id.DeviceId, id.Driver);
        }
        D3DCAPS8 caps;
        memset(&caps, 0, sizeof(caps));
        HRESULT hrc = d3d8->GetDeviceCaps(0, D3DDEVTYPE_HAL, &caps);
        report_hr("D3D8::GetDeviceCaps(HAL)", hrc);
        if (SUCCEEDED(hrc)) {
            out("[probe]     VS=0x%08lx PS=0x%08lx DevCaps=0x%08lx\n",
                (unsigned long)caps.VertexShaderVersion, (unsigned long)caps.PixelShaderVersion,
                (unsigned long)caps.DevCaps);
        }
    }
    HWND hwnd = CreateWindowA("STATIC", "d3dprobe8", WS_OVERLAPPEDWINDOW,
                              0, 0, 128, 128, NULL, NULL, NULL, NULL);
    D3DDISPLAYMODE dm;
    memset(&dm, 0, sizeof(dm));
    d3d8->GetAdapterDisplayMode(0, &dm);
    D3DPRESENT_PARAMETERS8 pp;
    memset(&pp, 0, sizeof(pp));
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = dm.Format ? dm.Format : D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = 128;
    pp.BackBufferHeight = 128;
    pp.hDeviceWindow = hwnd;
    IDirect3DDevice8 *dev = NULL;
    HRESULT hr = d3d8->CreateDevice(0, D3DDEVTYPE_HAL, hwnd,
                                    D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE,
                                    &pp, &dev);
    if (FAILED(hr)) {
        hr = d3d8->CreateDevice(0, D3DDEVTYPE_HAL, hwnd, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &dev);
    }
    report_hr("D3D8::CreateDevice(HAL)", hr);
    if (SUCCEEDED(hr) && dev) {
        dev->Clear(0, NULL, D3DCLEAR_TARGET, D3DCOLOR_XRGB(16, 48, 96), 1.0f, 0);
        dev->Release();
        sum_set(&g_sum.dx8, 1, S_OK, "ok", "adapters=%u", count);
    } else {
        sum_set(&g_sum.dx8, 0, hr, "fail", "CreateDevice(HAL) failed");
    }
    if (hwnd) DestroyWindow(hwnd);
    d3d8->Release();
#endif
}

static void step_dx9_legacy(void)
{
    out("[probe] ---- D3D9 (Legacy / XP-compatible) ----\n");
    typedef IDirect3D9 *(WINAPI *PFN_Direct3DCreate9)(UINT);
    PFN_Direct3DCreate9 pCreate9 = (PFN_Direct3DCreate9)resolve("d3d9.dll", "Direct3DCreate9");
    if (!pCreate9) {
        sum_set(&g_sum.dx9_legacy, 0, E_FAIL, "unavailable", "d3d9.dll unavailable");
        return;
    }
    IDirect3D9 *d3d = pCreate9(D3D_SDK_VERSION);
    if (!d3d) {
        out("[probe]   Direct3DCreate9 returned NULL\n");
        sum_set(&g_sum.dx9_legacy, 0, E_FAIL, "fail", "Direct3DCreate9 returned NULL");
        return;
    }
    UINT count = d3d->GetAdapterCount();
    out("[probe]   GetAdapterCount = %u\n", count);
    if (count == 0) {
        d3d->Release();
        sum_set(&g_sum.dx9_legacy, 0, E_FAIL, "fail", "adapters=0");
        return;
    }
    {
        D3DADAPTER_IDENTIFIER9 id;
        memset(&id, 0, sizeof(id));
        if (SUCCEEDED(d3d->GetAdapterIdentifier(0, 0, &id))) {
            out("[probe]   adapter[0] \"%s\" vendor=0x%04x device=0x%04x drv=%s\n",
                id.Description, (unsigned)id.VendorId, (unsigned)id.DeviceId, id.Driver);
        }
        D3DCAPS9 caps;
        memset(&caps, 0, sizeof(caps));
        HRESULT hrc = d3d->GetDeviceCaps(0, D3DDEVTYPE_HAL, &caps);
        report_hr("D3D9::GetDeviceCaps(HAL)", hrc);
        if (SUCCEEDED(hrc)) {
            out("[probe]     VS=0x%08x PS=0x%08x\n", caps.VertexShaderVersion, caps.PixelShaderVersion);
        }
    }
    HWND hwnd = CreateWindowA("STATIC", "d3dprobe9", WS_OVERLAPPEDWINDOW,
                              0, 0, 128, 128, NULL, NULL, NULL, NULL);
    D3DPRESENT_PARAMETERS pp;
    memset(&pp, 0, sizeof(pp));
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_UNKNOWN;
    pp.BackBufferWidth = 128;
    pp.BackBufferHeight = 128;
    pp.hDeviceWindow = hwnd;
    IDirect3DDevice9 *dev = NULL;
    HRESULT hr = d3d->CreateDevice(0, D3DDEVTYPE_HAL, hwnd,
                                   D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE,
                                   &pp, &dev);
    if (FAILED(hr)) {
        hr = d3d->CreateDevice(0, D3DDEVTYPE_HAL, hwnd, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &dev);
    }
    report_hr("D3D9::CreateDevice(HAL)", hr);
    if (SUCCEEDED(hr) && dev) {
        dev->Clear(0, NULL, D3DCLEAR_TARGET, D3DCOLOR_XRGB(0, 80, 40), 1.0f, 0);
        dev->Present(NULL, NULL, NULL, NULL);
        dev->Release();
        sum_set(&g_sum.dx9_legacy, 1, S_OK, "ok", "adapters=%u", count);
    } else {
        sum_set(&g_sum.dx9_legacy, 0, hr, "fail", "CreateDevice(HAL) failed");
    }
    if (hwnd) DestroyWindow(hwnd);
    d3d->Release();
}

static void step_gl(void)
{
    out("[probe] ---- OpenGL (WGL) ----\n");
    HMODULE hGl = LoadLibraryA("opengl32.dll");
    if (!hGl) {
        out("[probe]   LoadLibrary(\"opengl32.dll\") FAILED err=%lu\n", (unsigned long)GetLastError());
        sum_set(&g_sum.gl, 0, E_FAIL, "unavailable", "opengl32.dll missing");
        return;
    }
    typedef HGLRC (WINAPI *PFN_wglCreateContext)(HDC);
    typedef BOOL  (WINAPI *PFN_wglMakeCurrent)(HDC, HGLRC);
    typedef BOOL  (WINAPI *PFN_wglDeleteContext)(HGLRC);
    typedef const unsigned char *(WINAPI *PFN_glGetString)(unsigned int);
    PFN_wglCreateContext pCreate = (PFN_wglCreateContext)GetProcAddress(hGl, "wglCreateContext");
    PFN_wglMakeCurrent   pMake   = (PFN_wglMakeCurrent)GetProcAddress(hGl, "wglMakeCurrent");
    PFN_wglDeleteContext pDelete = (PFN_wglDeleteContext)GetProcAddress(hGl, "wglDeleteContext");
    PFN_glGetString      pGetStr = (PFN_glGetString)GetProcAddress(hGl, "glGetString");
    if (!pCreate || !pMake || !pDelete || !pGetStr) {
        sum_set(&g_sum.gl, 0, E_FAIL, "fail", "WGL entry points missing");
        FreeLibrary(hGl);
        return;
    }
    HWND hwnd = CreateWindowA("STATIC", "d3dprobe_gl", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, NULL, NULL);
    HDC hdc = hwnd ? GetDC(hwnd) : NULL;
    if (!hdc) {
        if (hwnd) DestroyWindow(hwnd);
        FreeLibrary(hGl);
        sum_set(&g_sum.gl, 0, E_FAIL, "fail", "GetDC failed");
        return;
    }
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    pfd.iLayerType = PFD_MAIN_PLANE;
    int pf = ChoosePixelFormat(hdc, &pfd);
    HGLRC rc = NULL;
    if (pf && SetPixelFormat(hdc, pf, &pfd)) {
        rc = pCreate(hdc);
    }
    if (rc && pMake(hdc, rc)) {
        const char *vendor   = (const char *)pGetStr(0x1F00); /* GL_VENDOR */
        const char *renderer = (const char *)pGetStr(0x1F01); /* GL_RENDERER */
        const char *version  = (const char *)pGetStr(0x1F02); /* GL_VERSION */
        if (vendor)   _snprintf_s(g_sum.gl_vendor,   sizeof(g_sum.gl_vendor),   _TRUNCATE, "%s", vendor);
        if (renderer) _snprintf_s(g_sum.gl_renderer, sizeof(g_sum.gl_renderer), _TRUNCATE, "%s", renderer);
        if (version)  _snprintf_s(g_sum.gl_version,  sizeof(g_sum.gl_version),  _TRUNCATE, "%s", version);
        out("[probe]   GL_VENDOR   = %s\n", g_sum.gl_vendor);
        out("[probe]   GL_RENDERER = %s\n", g_sum.gl_renderer);
        out("[probe]   GL_VERSION  = %s\n", g_sum.gl_version);
        pMake(NULL, NULL);
        pDelete(rc);
        sum_set(&g_sum.gl, 1, S_OK, "ok", "%s | %s", g_sum.gl_renderer, g_sum.gl_version);
    } else {
        out("[probe]   WGL context creation failed (pf=%d err=%lu)\n", pf, (unsigned long)GetLastError());
        if (rc) pDelete(rc);
        sum_set(&g_sum.gl, 0, E_FAIL, "fail", "wglCreateContext failed");
    }
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
    FreeLibrary(hGl);
}

static void step_dxgi12(void)
{
    out("[probe] ---- DXGI 1.2+ ----\n");
    PFN_CreateDXGIFactory pCreate1 = (PFN_CreateDXGIFactory)resolve("dxgi.dll", "CreateDXGIFactory1");
    if (!pCreate1) {
        sum_set(&g_sum.dxgi12, 0, E_NOTIMPL, "unavailable", "CreateDXGIFactory1 missing");
        return;
    }
    /* IID_IDXGIFactory2 = {50c83a1c-e072-4c48-87b0-3630fa36a6d0} */
    static const GUID kIID_IDXGIFactory2 =
        { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
    /* IID_IDXGIOutput1 = {00cddea8-939b-4b83-a340-a685226666cc} */
    static const GUID kIID_IDXGIOutput1 =
        { 0x00cddea8, 0x939b, 0x4b83, { 0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc } };

    IUnknown *fac2 = NULL;
    HRESULT hr = pCreate1(kIID_IDXGIFactory2, (void **)&fac2);
    report_hr("CreateDXGIFactory1(IDXGIFactory2)", hr);
    if (FAILED(hr) || !fac2) {
        sum_set(&g_sum.dxgi12, 0, hr, "unavailable", "IDXGIFactory2 not supported on this OS/update");
        return;
    }
    int hasOutput1 = 0;
    IDXGIAdapter *a0 = get_adapter0();
    if (a0) {
        IDXGIOutput *out0 = NULL;
        if (SUCCEEDED(a0->EnumOutputs(0, &out0)) && out0) {
            IUnknown *o1 = NULL;
            HRESULT hro = out0->QueryInterface(kIID_IDXGIOutput1, (void **)&o1);
            report_hr("IDXGIOutput::QueryInterface(IDXGIOutput1)", hro);
            if (SUCCEEDED(hro) && o1) {
                hasOutput1 = 1;
                o1->Release();
            }
            out0->Release();
        }
    }
    fac2->Release();
    sum_set(&g_sum.dxgi12, 1, S_OK, "ok", "IDXGIFactory2=ok IDXGIOutput1=%d", hasOutput1);
}

static void step_dcomp(void)
{
    out("[probe] ---- DirectComposition ----\n");
    typedef HRESULT (WINAPI *PFN_DCompositionCreateDevice)(IUnknown *, REFIID, void **);
    PFN_DCompositionCreateDevice pCreate =
        (PFN_DCompositionCreateDevice)resolve("dcomp.dll", "DCompositionCreateDevice");
    if (!pCreate) {
        sum_set(&g_sum.dcomp, 0, E_NOTIMPL, "unavailable", "dcomp.dll unavailable");
        return;
    }
    /* IID_IDCompositionDevice = {C37EA93A-E7AA-450D-B16F-9746CB0407F3} */
    static const GUID kIID_IDCompositionDevice =
        { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1, 0x6F, 0x97, 0x46, 0xCB, 0x04, 0x07, 0xF3 } };
    IUnknown *dcDev = NULL;
    HRESULT hr = pCreate(NULL, kIID_IDCompositionDevice, (void **)&dcDev);
    report_hr("DCompositionCreateDevice(NULL)", hr);
    if (SUCCEEDED(hr) && dcDev) {
        dcDev->Release();
        sum_set(&g_sum.dcomp, 1, S_OK, "ok", "DCompositionCreateDevice ok");
    } else {
        sum_set(&g_sum.dcomp, 0, hr, "fail", "DCompositionCreateDevice failed");
    }
}

static void step_wddm(void)
{
    out("[probe] ---- WDDM (D3DKMTQueryAdapterInfo) ----\n");
    typedef struct {
        D3DKMT_HANDLE_L hAdapter;
        UINT            Type;
        void           *pPrivateDriverData;
        UINT            PrivateDriverDataSize;
    } D3DKMT_QUERYADAPTERINFO_L;
    typedef struct {
        WCHAR           DeviceName[32];
        D3DKMT_HANDLE_L hAdapter;
        LUID            AdapterLuid;
        UINT            VidPnSourceId;
    } D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME_L;
    typedef LONG (WINAPI *PFN_OpenFromGdi)(D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME_L *);
    typedef LONG (WINAPI *PFN_QueryAdapterInfo)(const D3DKMT_QUERYADAPTERINFO_L *);
    typedef LONG (WINAPI *PFN_CloseAdapter)(const D3DKMT_HANDLE_L *);

    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (!hGdi) hGdi = LoadLibraryA("gdi32.dll");
    PFN_OpenFromGdi      pOpenGdi = hGdi ? (PFN_OpenFromGdi)GetProcAddress(hGdi, "D3DKMTOpenAdapterFromGdiDisplayName") : NULL;
    PFN_QueryAdapterInfo pQuery   = hGdi ? (PFN_QueryAdapterInfo)GetProcAddress(hGdi, "D3DKMTQueryAdapterInfo") : NULL;
    PFN_CloseAdapter     pClose   = hGdi ? (PFN_CloseAdapter)GetProcAddress(hGdi, "D3DKMTCloseAdapter") : NULL;
    if (!pOpenGdi || !pQuery) {
        out("[probe]   D3DKMT unavailable (XPDM / pre-WDDM)\n");
        sum_set(&g_sum.wddm, 0, E_NOTIMPL, "unavailable", "D3DKMT missing (XPDM / pre-WDDM)");
        return;
    }

    D3DKMT_HANDLE_L hAdp = 0;
    int closeLocal = 0;
    D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME_L oa;
    memset(&oa, 0, sizeof(oa));
    lstrcpynW(oa.DeviceName, L"\\\\.\\DISPLAY1", 32);
    LONG st = pOpenGdi(&oa);
    if (st == 0 && oa.hAdapter) {
        hAdp = oa.hAdapter;
        closeLocal = 1;
    } else if (g_escape_ok && g_hAdapter) {
        hAdp = g_hAdapter;
    } else {
        out("[probe]   D3DKMTOpenAdapterFromGdiDisplayName st=0x%08lx\n", (unsigned long)st);
        sum_set(&g_sum.wddm, 0, st, "fail", "OpenAdapterFromGdiDisplayName failed");
        return;
    }

    /* KMTQAITYPE_DRIVERVERSION = 13 -> returns WDDM version enum (1000=1.0, 1100=1.1, 1200=1.2, 1300=1.3, 2000+=2.x) */
    int drvVer = 0;
    D3DKMT_QUERYADAPTERINFO_L qi;
    memset(&qi, 0, sizeof(qi));
    qi.hAdapter = hAdp;
    qi.Type = 13;
    qi.pPrivateDriverData = &drvVer;
    qi.PrivateDriverDataSize = sizeof(drvVer);
    st = pQuery(&qi);
    if (st == 0) {
        g_sum.wddm_version_raw = drvVer;
        if (drvVer >= 1000) {
            _snprintf_s(g_sum.wddm_version_str, sizeof(g_sum.wddm_version_str), _TRUNCATE,
                        "%d.%d", drvVer / 1000, (drvVer % 1000) / 100);
        } else {
            _snprintf_s(g_sum.wddm_version_str, sizeof(g_sum.wddm_version_str), _TRUNCATE, "%d", drvVer);
        }
        out("[probe]   WDDM DriverVersion = %d (WDDM %s)\n", drvVer, g_sum.wddm_version_str);
    } else {
        out("[probe]   KMTQAITYPE_DRIVERVERSION st=0x%08lx\n", (unsigned long)st);
    }

    /* KMTQAITYPE_UMDRIVERNAME = 1 */
    struct { UINT Version; WCHAR UmdFileName[260]; } umn;
    memset(&umn, 0, sizeof(umn));
    qi.Type = 1;
    qi.pPrivateDriverData = &umn;
    qi.PrivateDriverDataSize = sizeof(umn);
    if (pQuery(&qi) == 0 && umn.UmdFileName[0]) {
        out("[probe]   KMT UMDriverName = \"%ls\"\n", umn.UmdFileName);
    }

    if (closeLocal && pClose) pClose(&hAdp);
    sum_set(&g_sum.wddm, st == 0, st, st == 0 ? "ok" : "fail",
            "wddm=%s raw=%d", g_sum.wddm_version_str, drvVer);
}

static void format_os_name(DWORD maj, DWORD min, DWORD bld, BYTE prodType, char *outBuf, size_t outSz)
{
    int isServer = (prodType != VER_NT_WORKSTATION);
    const char *label = NULL;
    if (maj == 5) {
        if (min == 0) label = isServer ? "Windows 2000 Server" : "Windows 2000";
        else if (min == 1) label = (bld < 2600) ? "Windows Whistler Preview" : "Windows XP";
        else if (min == 2) label = isServer ? "Windows Server 2003" : "Windows XP x64";
    } else if (maj == 6) {
        if (min == 0) {
            if (bld < 5000) label = "Windows Longhorn (Pre-Reset)";
            else if (bld < 6000) label = "Windows Longhorn / Vista Preview";
            else label = isServer ? "Windows Server 2008" : "Windows Vista";
        } else if (min == 1) {
            if (bld < 7600) label = "Windows 7 Preview";
            else label = isServer ? "Windows Server 2008 R2" : "Windows 7";
        } else if (min == 2) {
            if (bld < 9200) label = "Windows 8 Preview";
            else label = isServer ? "Windows Server 2012" : "Windows 8";
        } else if (min == 3) {
            if (bld < 9600) label = "Windows 8.1 Preview";
            else label = isServer ? "Windows Server 2012 R2" : "Windows 8.1";
        } else if (min == 4) {
            label = "Windows 10 Technical Preview (NT 6.4)";
        }
    } else if (maj == 10 && min == 0) {
        if (bld < 10240) label = "Windows 10 Technical Preview";
        else if (isServer) {
            if (bld >= 26000) label = "Windows Server 2025";
            else if (bld >= 20348) label = "Windows Server 2022";
            else if (bld >= 17763) label = "Windows Server 2019";
            else label = "Windows Server 2016";
        } else if (bld >= 21996) {
            label = "Windows 11";
        } else {
            label = "Windows 10";
        }
    }
    if (label) {
        _snprintf_s(outBuf, outSz, _TRUNCATE, "%s", label);
    } else {
        _snprintf_s(outBuf, outSz, _TRUNCATE, "Windows NT %lu.%lu (Build %lu)",
                    (unsigned long)maj, (unsigned long)min, (unsigned long)bld);
    }
}

static void get_true_os_version(DWORD *maj, DWORD *min, DWORD *bld, BYTE *prodType,
                                char *csd, size_t csd_sz, char *os_name, size_t os_name_sz)
{
    typedef struct {
        ULONG dwOSVersionInfoSize;
        ULONG dwMajorVersion;
        ULONG dwMinorVersion;
        ULONG dwBuildNumber;
        ULONG dwPlatformId;
        WCHAR szCSDVersion[128];
    } RTL_OSVERSIONINFOW_L;
    typedef struct {
        ULONG  dwOSVersionInfoSize;
        ULONG  dwMajorVersion;
        ULONG  dwMinorVersion;
        ULONG  dwBuildNumber;
        ULONG  dwPlatformId;
        WCHAR  szCSDVersion[128];
        USHORT wServicePackMajor;
        USHORT wServicePackMinor;
        USHORT wSuiteMask;
        UCHAR  wProductType;
        UCHAR  wReserved;
    } RTL_OSVERSIONINFOEXW_L;
    typedef LONG (WINAPI *PFN_RtlGetVersion)(void *);

    *prodType = VER_NT_WORKSTATION;
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    PFN_RtlGetVersion pRtl = hNt ? (PFN_RtlGetVersion)GetProcAddress(hNt, "RtlGetVersion") : NULL;
    if (pRtl) {
        RTL_OSVERSIONINFOEXW_L rvx;
        memset(&rvx, 0, sizeof(rvx));
        rvx.dwOSVersionInfoSize = sizeof(rvx);
        if (pRtl(&rvx) == 0) {
            *maj = rvx.dwMajorVersion;
            *min = rvx.dwMinorVersion;
            *bld = rvx.dwBuildNumber;
            *prodType = rvx.wProductType ? rvx.wProductType : VER_NT_WORKSTATION;
            WideCharToMultiByte(CP_UTF8, 0, rvx.szCSDVersion, -1, csd, (int)csd_sz, NULL, NULL);
            format_os_name(*maj, *min, *bld, *prodType, os_name, os_name_sz);
            return;
        }
        RTL_OSVERSIONINFOW_L rv;
        memset(&rv, 0, sizeof(rv));
        rv.dwOSVersionInfoSize = sizeof(rv);
        if (pRtl(&rv) == 0) {
            *maj = rv.dwMajorVersion;
            *min = rv.dwMinorVersion;
            *bld = rv.dwBuildNumber;
            WideCharToMultiByte(CP_UTF8, 0, rv.szCSDVersion, -1, csd, (int)csd_sz, NULL, NULL);
            format_os_name(*maj, *min, *bld, *prodType, os_name, os_name_sz);
            return;
        }
    }
    OSVERSIONINFOEXA vix;
    memset(&vix, 0, sizeof(vix));
    vix.dwOSVersionInfoSize = sizeof(vix);
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    if (GetVersionExA((OSVERSIONINFOA *)&vix)) {
        *maj = vix.dwMajorVersion;
        *min = vix.dwMinorVersion;
        *bld = vix.dwBuildNumber;
        *prodType = vix.wProductType ? vix.wProductType : VER_NT_WORKSTATION;
        _snprintf_s(csd, csd_sz, _TRUNCATE, "%s", vix.szCSDVersion);
    } else {
        OSVERSIONINFOA vi;
        memset(&vi, 0, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        GetVersionExA(&vi);
        *maj = vi.dwMajorVersion;
        *min = vi.dwMinorVersion;
        *bld = vi.dwBuildNumber;
        _snprintf_s(csd, csd_sz, _TRUNCATE, "%s", vi.szCSDVersion);
    }
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    format_os_name(*maj, *min, *bld, *prodType, os_name, os_name_sz);
}

static int is_known_step(const char *s)
{
    if (!s) return 0;
    return !_stricmp(s, "all") || !_stricmp(s, "dxgi") || !_stricmp(s, "dxgi12") ||
           !_stricmp(s, "wddm") || !_stricmp(s, "dx8") || !_stricmp(s, "dx9_legacy") ||
           !_stricmp(s, "dx9") || !_stricmp(s, "dx9dev") || !_stricmp(s, "d10") ||
           !_stricmp(s, "d10_0") || !_stricmp(s, "d11") || !_stricmp(s, "gl") ||
           !_stricmp(s, "dcomp") || !_stricmp(s, "winsat") || !_stricmp(s, "dwm");
}

static int want_step(int nsteps, const char **steps, const char *name)
{
    if (nsteps == 0) return 1;
    for (int i = 0; i < nsteps; ++i) {
        if (!_stricmp(steps[i], "all") || !_stricmp(steps[i], name)) return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    memset(&g_sum, 0, sizeof(g_sum));

    int emit_json = 0;
    const char *json_path = NULL;
    const char *req_steps[32];
    int n_req_steps = 0;

    for (int i = 1; i < argc; ++i) {
        if (!_stricmp(argv[i], "--json") || !_stricmp(argv[i], "--json-only")) {
            emit_json = 1;
            if (!_stricmp(argv[i], "--json-only")) {
                g_quiet_stdout = 1;
            }
            if (i + 1 < argc) {
                const char *nxt = argv[i + 1];
                if (strcmp(nxt, "-") == 0 || (nxt[0] != '-' && !is_known_step(nxt))) {
                    json_path = nxt;
                    ++i;
                }
            }
        } else if (n_req_steps < 32) {
            req_steps[n_req_steps++] = argv[i];
        }
    }

    open_sinks();

    get_true_os_version(&g_sum.os_major, &g_sum.os_minor, &g_sum.os_build, &g_sum.os_product_type,
                        g_sum.os_csd, sizeof(g_sum.os_csd), g_sum.os_name, sizeof(g_sum.os_name));
    g_sum.is_x64 = (sizeof(void *) == 8) ? 1 : 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &g_sum.session_id);

    out("\n");
    out("[probe] ===== d3dprobe =====\n");
    out("[probe] OS %lu.%lu build %lu (%s)  %s\n",
        (unsigned long)g_sum.os_major, (unsigned long)g_sum.os_minor,
        (unsigned long)g_sum.os_build, g_sum.os_name, g_sum.os_csd);
    out("[probe] 64-bit process = %d   session = %lu\n",
        g_sum.is_x64, (unsigned long)g_sum.session_id);

    /* Each step in its own SEH frame: a fault inside the UMD must not cost the
     * results of the steps after it. */
    if (want_step(n_req_steps, req_steps, "dxgi")) {
        __try { step_dxgi(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] DXGI step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dxgi, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "dxgi12")) {
        __try { step_dxgi12(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] DXGI 1.2+ step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dxgi12, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "wddm")) {
        __try { step_wddm(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] WDDM step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.wddm, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "dx8")) {
        __try { step_dx8(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D8 step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dx8, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "dx9_legacy")) {
        __try { step_dx9_legacy(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D9 legacy step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dx9_legacy, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "dx9") || want_step(n_req_steps, req_steps, "dx9dev")) {
        g_skip_caps = (n_req_steps == 1 && !_stricmp(req_steps[0], "dx9dev"));
        __try { step_dx9(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D9Ex step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dx9, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
        g_skip_caps = 0;
    }
    if (want_step(n_req_steps, req_steps, "d10")) {
        __try { step_d10_1(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D10.1 step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.d10, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "d10_0")) {
        __try { step_d10_0(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D10.0 step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.d10_0, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "d11")) {
        __try { step_d11(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] D3D11 step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.d11, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "gl")) {
        __try { step_gl(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] OpenGL step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.gl, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "dcomp")) {
        __try { step_dcomp(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] DirectComposition step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dcomp, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "winsat")) {
        __try { step_winsat(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] WinSAT step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.winsat, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }
    if (want_step(n_req_steps, req_steps, "dwm")) {
        __try { step_dwm(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            out("[probe] DWM step FAULTED 0x%08lx\n", GetExceptionCode());
            sum_set(&g_sum.dwm, 0, (long)GetExceptionCode(), "fault", "SEH exception");
        }
    }

    out("[probe] kernel channel: ok=%d lines=%d\n", g_escape_ok, g_escape_lines);
    out("[probe] ===== done =====\n\n");

    int exit_rc = 0;
    if (emit_json) {
        if (json_path && strcmp(json_path, "-") != 0) {
            FILE *jf = fopen(json_path, "wb");
            if (jf) {
                write_summary_json(jf);
                fclose(jf);
            } else {
                fprintf(stderr, "[probe] ERROR: failed to write JSON to %s\n", json_path);
                exit_rc = 1;
            }
        } else {
            write_summary_json(stdout);
            fflush(stdout);
        }
    }

    if (g_adapter0) {
        g_adapter0->Release();
        g_adapter0 = NULL;
    }
    close_escape_channel();
    close_sinks();
    return exit_rc;
}
