/*
 * D3D9 Shadow Arena — Playable 3D Direct3D 9 mini-game & self-verifying test
 * for DXVK + MoltenVK Dref/Color descriptor splitting.
 *
 * Zero CRT / zero external DLL dependencies (links only kernel32, user32, d3d9).
 * Runs natively on Windows XP SP3, Vista, Windows 7, Windows 10, Windows 11.
 *
 * Tests 4 D3D9 rendering paths simultaneously in one live 3D scene:
 *   1. Panel 1 (top-left):   Fixed-function 1-stage 2D color blit (Chromium/ANGLE pattern)
 *   2. Panel 2 (top-center): Fixed-function 2-stage multi-texture + modulate (old 3D games)
 *   3. Panel 3 (top-right):  Programmable ps_2_0 sampling BOTH s0 (color) & s1 (D24S8 dref)
 *   4. Panel 4 (top-far-rt): Fixed-function ps=NULL direct D24S8 shadow compare (t2d_dref)
 *   5. Main 3D Arena:        Playable WASD rover + orbiting sun casting real-time hardware
 *                            D24S8 PCF shadows onto a vivid full-color tiled arena floor,
 *                            plus orbiting 2-stage fixed-function rainbow collectible crystals.
 *
 * Usage:
 *   D3D9ShadowArena.exe                 Interactive 3D mini-game (WASD/Arrows, Space, 1/2, R)
 *   D3D9ShadowArena.exe --verify C:\out Automated 2-angle shadow & color readback -> report.txt + BMPs
 */

#include <stdint.h>

/* ---- Minimal Win32 / D3D9 ABI definitions (32-bit x86 stdcall) ---- */
typedef int            BOOL;
typedef unsigned int   UINT;
typedef unsigned long  DWORD;
typedef long           LONG;
typedef long           HRESULT;
typedef void          *HANDLE;
typedef void          *HWND;
typedef void          *HINSTANCE;
typedef void          *HICON;
typedef void          *HCURSOR;
typedef void          *HBRUSH;
typedef void          *HMENU;
typedef uintptr_t      WPARAM;
typedef intptr_t       LPARAM;
typedef intptr_t       LRESULT;
typedef const char    *LPCSTR;
typedef char          *LPSTR;

#define STDCALL __attribute__((stdcall))
#define WINAPI  STDCALL
#define FALSE   0
#define TRUE    1
#define NULL    ((void *)0)
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr)    ((HRESULT)(hr) < 0)

#define WS_OVERLAPPEDWINDOW 0x00CF0000u
#define WS_VISIBLE          0x10000000u
#define CW_USEDEFAULT       ((int)0x80000000)
#define SW_SHOW             5
#define PM_REMOVE           0x0001u
#define WM_DESTROY          0x0002u
#define WM_QUIT             0x0012u
#define WM_KEYDOWN          0x0100u
#define WM_KEYUP            0x0101u
#define VK_ESCAPE           0x1Bu
#define VK_SPACE            0x20u
#define VK_LEFT             0x25u
#define VK_UP               0x26u
#define VK_RIGHT            0x27u
#define VK_DOWN             0x28u
#define IDC_ARROW           ((LPCSTR)32512)
#define GENERIC_WRITE       0x40000000u
#define CREATE_ALWAYS       2u
#define FILE_ATTRIBUTE_NORMAL 0x80u
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)

typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct { LONG x, y; } POINT;
typedef struct {
    HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt;
} MSG;
typedef LRESULT (WINAPI *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef struct {
    UINT style; WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground;
    LPCSTR lpszMenuName; LPCSTR lpszClassName;
} WNDCLASSA;

/* Imported Win32 functions */
__declspec(dllimport) HINSTANCE WINAPI GetModuleHandleA(LPCSTR);
__declspec(dllimport) LPSTR     WINAPI GetCommandLineA(void);
__declspec(dllimport) DWORD     WINAPI GetTickCount(void);
__declspec(dllimport) void      WINAPI Sleep(DWORD);
__declspec(dllimport) void      WINAPI ExitProcess(UINT);
__declspec(dllimport) HANDLE    WINAPI CreateFileA(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL      WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL      WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL      WINAPI CreateDirectoryA(LPCSTR, void *);
__declspec(dllimport) void      WINAPI OutputDebugStringA(LPCSTR);

__declspec(dllimport) unsigned short WINAPI RegisterClassA(const WNDCLASSA *);
__declspec(dllimport) HWND      WINAPI CreateWindowExA(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
__declspec(dllimport) BOOL      WINAPI ShowWindow(HWND, int);
__declspec(dllimport) BOOL      WINAPI UpdateWindow(HWND);
__declspec(dllimport) BOOL      WINAPI AdjustWindowRect(RECT *, DWORD, BOOL);
__declspec(dllimport) BOOL      WINAPI PeekMessageA(MSG *, HWND, UINT, UINT, UINT);
__declspec(dllimport) BOOL      WINAPI TranslateMessage(const MSG *);
__declspec(dllimport) LRESULT   WINAPI DispatchMessageA(const MSG *);
__declspec(dllimport) LRESULT   WINAPI DefWindowProcA(HWND, UINT, WPARAM, LPARAM);
__declspec(dllimport) void      WINAPI PostQuitMessage(int);
__declspec(dllimport) HCURSOR   WINAPI LoadCursorA(HINSTANCE, LPCSTR);
__declspec(dllimport) BOOL      WINAPI SetWindowTextA(HWND, LPCSTR);

/* ---- Minimal Direct3D 9 definitions ---- */
#define D3D_SDK_VERSION 32u
#define D3DADAPTER_DEFAULT 0u
#define D3DDEVTYPE_HAL 1u
#define D3DCREATE_HARDWARE_VERTEXPROCESSING 0x00000040u
#define D3DCREATE_MIXED_VERTEXPROCESSING    0x00000080u
#define D3DCREATE_SOFTWARE_VERTEXPROCESSING 0x00000020u
#define D3DSWAPEFFECT_DISCARD 1u
#define D3DPRESENT_INTERVAL_IMMEDIATE 0x80000000u

#define D3DFMT_A8R8G8B8 21u
#define D3DFMT_X8R8G8B8 22u
#define D3DFMT_D24S8    75u
#define D3DFMT_D24X8    77u
#define D3DFMT_D16      80u

#define D3DPOOL_DEFAULT   0u
#define D3DPOOL_MANAGED   1u
#define D3DPOOL_SYSTEMMEM 2u

#define D3DUSAGE_RENDERTARGET 0x00000001u
#define D3DUSAGE_DEPTHSTENCIL 0x00000002u

#define D3DCLEAR_TARGET  0x00000001u
#define D3DCLEAR_ZBUFFER 0x00000002u

#define D3DPT_TRIANGLELIST 4u
#define D3DPT_TRIANGLESTRIP 5u

#define D3DTS_VIEW       2u
#define D3DTS_PROJECTION 3u
#define D3DTS_WORLD      256u

#define D3DRS_ZENABLE          7u
#define D3DRS_ZWRITEENABLE     14u
#define D3DRS_ALPHATESTENABLE  15u
#define D3DRS_CULLMODE         22u
#define D3DRS_ZFUNC            23u
#define D3DRS_ALPHABLENDENABLE 27u
#define D3DRS_FOGENABLE        28u
#define D3DRS_SPECULARENABLE   29u
#define D3DRS_FOGCOLOR         34u
#define D3DRS_FOGTABLEMODE     35u
#define D3DRS_FOGSTART         36u
#define D3DRS_FOGEND           37u
#define D3DRS_LIGHTING         137u
#define D3DRS_COLORWRITEENABLE 168u

#define D3DCULL_NONE 1u
#define D3DCULL_CW   2u
#define D3DCULL_CCW  3u
#define D3DCMP_LESSEQUAL 4u
#define D3DFOG_NONE   0u
#define D3DFOG_LINEAR 3u

#define D3DTSS_COLOROP       1u
#define D3DTSS_COLORARG1     2u
#define D3DTSS_COLORARG2     3u
#define D3DTSS_ALPHAOP       4u
#define D3DTSS_ALPHAARG1     5u
#define D3DTSS_ALPHAARG2     6u
#define D3DTSS_TEXCOORDINDEX 11u
#define D3DTSS_TEXTURETRANSFORMFLAGS 24u

#define D3DTOP_DISABLE    1u
#define D3DTOP_SELECTARG1 2u
#define D3DTOP_MODULATE   4u
#define D3DTA_DIFFUSE     0u
#define D3DTA_CURRENT     1u
#define D3DTA_TEXTURE     2u

#define D3DSAMP_ADDRESSU    1u
#define D3DSAMP_ADDRESSV    2u
#define D3DSAMP_BORDERCOLOR 4u
#define D3DSAMP_MAGFILTER   5u
#define D3DSAMP_MINFILTER   6u
#define D3DSAMP_MIPFILTER   7u

#define D3DTADDRESS_WRAP   1u
#define D3DTADDRESS_CLAMP  3u
#define D3DTADDRESS_BORDER 4u
#define D3DTEXF_NONE   0u
#define D3DTEXF_POINT  1u
#define D3DTEXF_LINEAR 2u

#define D3DFVF_XYZ      0x002u
#define D3DFVF_XYZRHW   0x004u
#define D3DFVF_DIFFUSE  0x040u
#define D3DFVF_TEX1     0x100u
#define D3DFVF_TEX2     0x200u
#define D3DFVF_TEXCOORDSIZE3(idx) (1u << ((idx) * 2u + 16u))

#define D3DDECLTYPE_FLOAT2   1u
#define D3DDECLTYPE_FLOAT3   2u
#define D3DDECLTYPE_D3DCOLOR 4u
#define D3DDECLMETHOD_DEFAULT 0u
#define D3DDECLUSAGE_POSITION 0u
#define D3DDECLUSAGE_TEXCOORD 5u
#define D3DDECLUSAGE_COLOR    10u

typedef struct {
    UINT BackBufferWidth, BackBufferHeight;
    DWORD BackBufferFormat;
    UINT BackBufferCount;
    DWORD MultiSampleType, MultiSampleQuality;
    DWORD SwapEffect;
    HWND hDeviceWindow;
    BOOL Windowed;
    BOOL EnableAutoDepthStencil;
    DWORD AutoDepthStencilFormat;
    DWORD Flags;
    UINT FullScreen_RefreshRateInHz;
    UINT PresentationInterval;
} D3DPRESENT_PARAMETERS;

typedef struct { DWORD X, Y, Width, Height; float MinZ, MaxZ; } D3DVIEWPORT9;
typedef struct { int Pitch; void *pBits; } D3DLOCKED_RECT;
typedef struct { uint16_t Stream, Offset; uint8_t Type, Method, Usage, UsageIndex; } D3DVERTEXELEMENT9;
typedef struct { float m[4][4]; } MAT4;

typedef struct { void **vt; } COMObj;
__declspec(dllimport) COMObj * WINAPI Direct3DCreate9(UINT sdkVersion);

/* COM vtable call helpers (verified against vmware_vga_dxvk.c) */
#define VT_CALL(obj, idx, ret, ...) (((ret (STDCALL *)(COMObj *, ##__VA_ARGS__))((obj)->vt[(idx)]))(obj))
#define VT_CALLA(obj, idx, ret, types, ...) (((ret (STDCALL *) types)((obj)->vt[(idx)]))(obj, __VA_ARGS__))

static DWORD com_release(COMObj *o) {
    if (!o) return 0;
    return ((DWORD (STDCALL *)(COMObj *))o->vt[2])(o);
}
#define COM_RELEASE(p) do { if (p) { com_release(p); (p) = NULL; } } while (0)

/* ---- Freestanding helpers (zero CRT imports!) ---- */
int _fltused = 0;

void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = (uint8_t)c;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}

static float my_sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    float g = x > 1.0f ? x * 0.5f : 1.0f;
    for (int i = 0; i < 16; i++) g = 0.5f * (g + x / g);
    return g;
}
#define PI_F 3.14159265358979323846f
static float my_wrap_pi(float x) {
    while (x > PI_F) x -= 2.0f * PI_F;
    while (x < -PI_F) x += 2.0f * PI_F;
    return x;
}
static float my_sinf(float x) {
    x = my_wrap_pi(x);
    if (x > PI_F * 0.5f) x = PI_F - x;
    else if (x < -PI_F * 0.5f) x = -PI_F - x;
    float x2 = x * x;
    return x * (1.0f - x2 * (1.0f/6.0f - x2 * (1.0f/120.0f - x2 * (1.0f/5040.0f - x2 / 362880.0f))));
}
static float my_cosf(float x) { return my_sinf(x + PI_F * 0.5f); }

/* Tiny string builder (no snprintf CRT dependency) */
typedef struct { char *buf; int len, cap; } StrBuf;
static void sb_putc(StrBuf *sb, char c) {
    if (sb->len + 1 < sb->cap) { sb->buf[sb->len++] = c; sb->buf[sb->len] = '\0'; }
}
static void sb_puts(StrBuf *sb, const char *s) { while (*s) sb_putc(sb, *s++); }
static void sb_puti(StrBuf *sb, int v) {
    if (v < 0) { sb_putc(sb, '-'); v = -v; }
    char tmp[16]; int n = 0;
    do { tmp[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n--) sb_putc(sb, tmp[n]);
}
static void sb_putf2(StrBuf *sb, float f) {
    if (f < 0.0f) { sb_putc(sb, '-'); f = -f; }
    int scaled = (int)(f * 100.0f + 0.5f);
    sb_puti(sb, scaled / 100);
    sb_putc(sb, '.');
    int frac = scaled % 100;
    sb_putc(sb, (char)('0' + frac / 10));
    sb_putc(sb, (char)('0' + frac % 10));
}

/* ---- 3D Matrix Math (Left-Handed D3D9 row-major) ---- */
static MAT4 mat_identity(void) {
    MAT4 r; memset(&r, 0, sizeof(r));
    r.m[0][0] = r.m[1][1] = r.m[2][2] = r.m[3][3] = 1.0f;
    return r;
}
static MAT4 mat_mul(MAT4 a, MAT4 b) {
    MAT4 r;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            r.m[i][j] = a.m[i][0]*b.m[0][j] + a.m[i][1]*b.m[1][j] +
                        a.m[i][2]*b.m[2][j] + a.m[i][3]*b.m[3][j];
    return r;
}
static MAT4 mat_transpose(MAT4 a) {
    MAT4 r;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            r.m[i][j] = a.m[j][i];
    return r;
}
static MAT4 mat_translate(float x, float y, float z) {
    MAT4 r = mat_identity();
    r.m[3][0] = x; r.m[3][1] = y; r.m[3][2] = z;
    return r;
}
static MAT4 mat_rot_y(float a) {
    MAT4 r = mat_identity();
    float c = my_cosf(a), s = my_sinf(a);
    r.m[0][0] = c; r.m[0][2] = -s;
    r.m[2][0] = s; r.m[2][2] =  c;
    return r;
}
static MAT4 mat_lookat_lh(float ex, float ey, float ez, float ax, float ay, float az, float ux, float uy, float uz) {
    float zx = ax - ex, zy = ay - ey, zz = az - ez;
    float zl = my_sqrtf(zx*zx + zy*zy + zz*zz);
    zx /= zl; zy /= zl; zz /= zl;
    float xx = uy*zz - uz*zy, xy = uz*zx - ux*zz, xz = ux*zy - uy*zx;
    float xl = my_sqrtf(xx*xx + xy*xy + xz*xz);
    xx /= xl; xy /= xl; xz /= xl;
    float yx = zy*xz - zz*xy, yy = zz*xx - zx*xz, yz = zx*xy - zy*xx;
    MAT4 r = mat_identity();
    r.m[0][0] = xx; r.m[0][1] = yx; r.m[0][2] = zx;
    r.m[1][0] = xy; r.m[1][1] = yy; r.m[1][2] = zy;
    r.m[2][0] = xz; r.m[2][1] = yz; r.m[2][2] = zz;
    r.m[3][0] = -(xx*ex + xy*ey + xz*ez);
    r.m[3][1] = -(yx*ex + yy*ey + yz*ez);
    r.m[3][2] = -(zx*ex + zy*ey + zz*ez);
    return r;
}
static MAT4 mat_persp_lh(float fovY, float aspect, float zn, float zf) {
    float h = my_cosf(fovY * 0.5f) / my_sinf(fovY * 0.5f);
    float w = h / aspect;
    MAT4 r; memset(&r, 0, sizeof(r));
    r.m[0][0] = w;
    r.m[1][1] = h;
    r.m[2][2] = zf / (zf - zn);
    r.m[2][3] = 1.0f;
    r.m[3][2] = (-zn * zf) / (zf - zn);
    return r;
}
static MAT4 mat_ortho_lh(float w, float h, float zn, float zf) {
    MAT4 r; memset(&r, 0, sizeof(r));
    r.m[0][0] = 2.0f / w;
    r.m[1][1] = 2.0f / h;
    r.m[2][2] = 1.0f / (zf - zn);
    r.m[3][2] = -zn / (zf - zn);
    r.m[3][3] = 1.0f;
    return r;
}

/* ---- Pre-assembled SM2.0 Bytecode (100% standard Microsoft D3D9 tokens) ---- */

/* vs_2_0: Shadow-mapped main scene
 *   dcl_position v0; dcl_texcoord0 v1; dcl_color0 v2
 *   oPos = v0 * c0..c3 (WorldViewProj)
 *   oT0  = v1          (albedo UV)
 *   oT1  = v0 * c4..c7 (WorldLightUVZ: u, v, z-bias, 1)
 *   oD0  = v2          (vertex tint)
 */
static const uint32_t kVS_ShadowScene[] = {
    0xFFFE0200u, /* vs_2_0 */
    0x0200001Fu, 0x80000000u, 0x900F0000u, /* dcl_position v0 */
    0x0200001Fu, 0x80000005u, 0x900F0001u, /* dcl_texcoord0 v1 */
    0x0200001Fu, 0x8000000Au, 0x900F0002u, /* dcl_color0 v2 */
    0x03000009u, 0xC0010000u, 0x90E40000u, 0xA0E40000u, /* dp4 oPos.x, v0, c0 */
    0x03000009u, 0xC0020000u, 0x90E40000u, 0xA0E40001u, /* dp4 oPos.y, v0, c1 */
    0x03000009u, 0xC0040000u, 0x90E40000u, 0xA0E40002u, /* dp4 oPos.z, v0, c2 */
    0x03000009u, 0xC0080000u, 0x90E40000u, 0xA0E40003u, /* dp4 oPos.w, v0, c3 */
    0x02000001u, 0xE00F0000u, 0x90E40001u,              /* mov oT0, v1 */
    0x03000009u, 0xE0010001u, 0x90E40000u, 0xA0E40004u, /* dp4 oT1.x, v0, c4 */
    0x03000009u, 0xE0020001u, 0x90E40000u, 0xA0E40005u, /* dp4 oT1.y, v0, c5 */
    0x03000009u, 0xE0040001u, 0x90E40000u, 0xA0E40006u, /* dp4 oT1.z, v0, c6 */
    0x03000009u, 0xE0080001u, 0x90E40000u, 0xA0E40007u, /* dp4 oT1.w, v0, c7 */
    0x02000001u, 0xD00F0000u, 0x90E40002u,              /* mov oD0, v2 */
    0x0000FFFFu, /* end */
};

/* vs_2_0: Shadow depth pass (position only -> light clip space) */
static const uint32_t kVS_DepthOnly[] = {
    0xFFFE0200u, /* vs_2_0 */
    0x0200001Fu, 0x80000000u, 0x900F0000u, /* dcl_position v0 */
    0x03000009u, 0xC0010000u, 0x90E40000u, 0xA0E40000u,
    0x03000009u, 0xC0020000u, 0x90E40000u, 0xA0E40001u,
    0x03000009u, 0xC0040000u, 0x90E40000u, 0xA0E40002u,
    0x03000009u, 0xC0080000u, 0x90E40000u, 0xA0E40003u,
    0x0000FFFFu,
};

/* ps_2_0: Samples BOTH s0 (full-color texture2d) AND s1 (D24S8 depth2d shadow compare!)
 *   c0 = (0.76, 0.24, 0.0, 1.0)
 *   texld r0, t0, s0   -> vivid RGB albedo (must NOT be promoted to depth2d!)
 *   texld r1, t1, s1   -> hardware D24S8 PCF shadow factor (1.0 lit, 0.0 shadow!)
 *   mad r2.xyz, r1.xxxx, c0.xxxx, c0.yyyy
 *   mov r2.w, c0.w
 *   mul r0, r0, v0
 *   mul oC0, r0, r2
 */
static const uint32_t kPS_ShadowMap[] = {
    0xFFFF0200u, /* ps_2_0 */
    0x0200001Fu, 0x80000000u, 0x900F0000u, /* dcl v0 */
    0x0200001Fu, 0x80000000u, 0xB0030000u, /* dcl t0.xy */
    0x0200001Fu, 0x80000000u, 0xB00F0001u, /* dcl t1.xyzw */
    0x0200001Fu, 0x90000000u, 0xA00F0800u, /* dcl_2d s0 */
    0x0200001Fu, 0x90000000u, 0xA00F0801u, /* dcl_2d s1 */
    0x03000042u, 0x800F0000u, 0xB0E40000u, 0xA0E40800u, /* texld r0, t0, s0 */
    0x03000042u, 0x800F0001u, 0xB0E40001u, 0xA0E40801u, /* texld r1, t1, s1 */
    0x04000004u, 0x80070002u, 0x80000001u, 0xA0000000u, 0xA0550000u, /* mad r2.xyz, r1.x, c0.x, c0.y */
    0x02000001u, 0x80080002u, 0xA0FF0000u,              /* mov r2.w, c0.w */
    0x03000005u, 0x800F0000u, 0x80E40000u, 0x90E40000u, /* mul r0, r0, v0 */
    0x03000005u, 0x800F0000u, 0x80E40000u, 0x80E40002u, /* mul r0, r0, r2 */
    0x02000001u, 0x800F0800u, 0x80E40000u,              /* mov oC0, r0 */
    0x0000FFFFu, /* end */
};

/* ps_2_0: Solid constant color for depth-pass dummy RT */
static const uint32_t kPS_SolidConst[] = {
    0xFFFF0200u,
    0x05000051u, 0xA00F0000u, 0x3F800000u, 0x3F800000u, 0x3F800000u, 0x3F800000u, /* def c0, 1,1,1,1 */
    0x02000001u, 0x800F0000u, 0xA0E40000u, /* mov r0, c0 */
    0x02000001u, 0x800F0800u, 0x80E40000u, /* mov oC0, r0 */
    0x0000FFFFu,
};

/* ---- Vertex structs ---- */
typedef struct { float x, y, z; float u, v; uint32_t color; } VtxScene;
typedef struct { float x, y, z, rhw; uint32_t color; float u, v; } VtxQuad1;
typedef struct { float x, y, z, rhw; uint32_t color; float u0, v0, u1, v1; } VtxQuad2;
typedef struct { float x, y, z, rhw; uint32_t color; float u, v, w; } VtxQuad3D;
typedef struct { float x, y, z; uint32_t color; float u0, v0, u1, v1; } VtxCrystal;

/* ---- Global App / Game State ---- */
#define WIN_W 800
#define WIN_H 600
#define SMAP_SIZE 512

static int g_running = 1;
static uint8_t g_keys[256];
static int g_sun_paused = 0;
static float g_sun_angle = 0.0f;
static float g_player_x = 0.0f, g_player_z = -3.4f;
static int g_score = 0;

typedef struct { float x, z; float phase; int alive; } Crystal;
static Crystal g_crystals[6];

static void reset_game(void) {
    g_player_x = 0.0f; g_player_z = -3.4f;
    g_score = 0; g_sun_angle = 0.0f; g_sun_paused = 0;
    for (int i = 0; i < 6; i++) {
        float a = (float)i * (2.0f * PI_F / 6.0f) + 0.35f;
        g_crystals[i].x = my_cosf(a) * 3.8f;
        g_crystals[i].z = my_sinf(a) * 3.8f;
        g_crystals[i].phase = (float)i * 1.1f;
        g_crystals[i].alive = 1;
    }
}

static LRESULT WINAPI wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DESTROY) { g_running = 0; PostQuitMessage(0); return 0; }
    if (msg == WM_KEYDOWN) {
        if (wp < 256) g_keys[wp] = 1;
        if (wp == VK_ESCAPE) { g_running = 0; PostQuitMessage(0); }
        else if (wp == VK_SPACE) g_sun_paused = !g_sun_paused;
        else if (wp == '1') { g_sun_paused = 1; g_sun_angle = 0.0f; }
        else if (wp == '2') { g_sun_paused = 1; g_sun_angle = PI_F; }
        else if (wp == 'R') reset_game();
        return 0;
    }
    if (msg == WM_KEYUP) {
        if (wp < 256) g_keys[wp] = 0;
        return 0;
    }
    return DefWindowProcA(h, msg, wp, lp);
}

/* ---- Procedural Geometry Builders ---- */
static void add_quad(VtxScene *out, int *n,
                     float x0, float y0, float z0, float u0, float v0,
                     float x1, float y1, float z1, float u1, float v1,
                     float x2, float y2, float z2, float u2, float v2,
                     float x3, float y3, float z3, float u3, float v3,
                     uint32_t col) {
    VtxScene a = {x0,y0,z0,u0,v0,col}, b = {x1,y1,z1,u1,v1,col};
    VtxScene c = {x2,y2,z2,u2,v2,col}, d = {x3,y3,z3,u3,v3,col};
    out[(*n)++] = a; out[(*n)++] = b; out[(*n)++] = c;
    out[(*n)++] = a; out[(*n)++] = c; out[(*n)++] = d;
}

static int build_box(VtxScene *out, float hx, float hy, float hz, uint32_t col) {
    int n = 0;
    /* +Y top */
    add_quad(out,&n, -hx,hy,hz,0,0,  hx,hy,hz,1,0,  hx,hy,-hz,1,1, -hx,hy,-hz,0,1, col);
    /* -Y bottom */
    add_quad(out,&n, -hx,-hy,-hz,0,0, hx,-hy,-hz,1,0, hx,-hy,hz,1,1, -hx,-hy,hz,0,1, col);
    /* -Z front */
    add_quad(out,&n, -hx,hy,-hz,0,0, hx,hy,-hz,1,0, hx,-hy,-hz,1,1, -hx,-hy,-hz,0,1, col);
    /* +Z back */
    add_quad(out,&n,  hx,hy,hz,0,0, -hx,hy,hz,1,0, -hx,-hy,hz,1,1,  hx,-hy,hz,0,1, col);
    /* -X left */
    add_quad(out,&n, -hx,hy,hz,0,0, -hx,hy,-hz,1,0, -hx,-hy,-hz,1,1, -hx,-hy,hz,0,1, col);
    /* +X right */
    add_quad(out,&n,  hx,hy,-hz,0,0, hx,hy,hz,1,0,  hx,-hy,hz,1,1,  hx,-hy,-hz,0,1, col);
    return n;
}

static int build_crystal(VtxCrystal *out, float r, float h) {
    int n = 0;
    const float vx[4] = { r, 0, -r, 0 };
    const float vz[4] = { 0, r, 0, -r };
    const uint32_t cols[4] = { 0xFFFFFFFFu, 0xFFCCFFFFu, 0xFFFFFFCCu, 0xFFFFCCFFu };
    for (int i = 0; i < 4; i++) {
        int j = (i + 1) & 3;
        float u0 = (float)i * 0.25f, u1 = (float)(i + 1) * 0.25f;
        /* Upper pyramid face */
        out[n++] = (VtxCrystal){ 0, h, 0, cols[i], (u0+u1)*0.5f, 0.0f, 0.5f, 0.0f };
        out[n++] = (VtxCrystal){ vx[j], 0, vz[j], cols[j], u1, 0.5f, 1.0f, 0.5f };
        out[n++] = (VtxCrystal){ vx[i], 0, vz[i], cols[i], u0, 0.5f, 0.0f, 0.5f };
        /* Lower pyramid face */
        out[n++] = (VtxCrystal){ 0, -h, 0, cols[i], (u0+u1)*0.5f, 1.0f, 0.5f, 1.0f };
        out[n++] = (VtxCrystal){ vx[i], 0, vz[i], cols[i], u0, 0.5f, 0.0f, 0.5f };
        out[n++] = (VtxCrystal){ vx[j], 0, vz[j], cols[j], u1, 0.5f, 1.0f, 0.5f };
    }
    return n;
}

/* ---- Procedural Vivid RGB Textures (D3DPOOL_MANAGED -> works everywhere) ---- */
static COMObj *create_rgba_texture(COMObj *dev, UINT w, UINT h, int mode) {
    COMObj *tex = NULL;
    HRESULT hr = VT_CALLA(dev, 23, HRESULT,
        (COMObj *, UINT, UINT, UINT, DWORD, DWORD, DWORD, COMObj **, HANDLE *),
        w, h, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED, &tex, NULL);
    if (FAILED(hr) || !tex) return NULL;
    D3DLOCKED_RECT lr;
    if (SUCCEEDED(VT_CALLA(tex, 19, HRESULT, (COMObj *, UINT, D3DLOCKED_RECT *, const RECT *, DWORD), 0, &lr, NULL, 0))) {
        for (UINT y = 0; y < h; y++) {
            uint32_t *row = (uint32_t *)((uint8_t *)lr.pBits + y * (UINT)lr.Pitch);
            for (UINT x = 0; x < w; x++) {
                if (mode == 0) {
                    /* Mode 0: Crisp 3-bar vivid RGB verification stripes (Red | Green | Blue) */
                    if (x < w / 3)           row[x] = 0xFFF01818u; /* Pure Vivid Red   */
                    else if (x < (2*w) / 3)  row[x] = 0xFF18E820u; /* Pure Vivid Green */
                    else                     row[x] = 0xFF1850F8u; /* Pure Vivid Blue  */
                } else if (mode == 1) {
                    /* Mode 1: Arena floor vivid 4-color tile checkerboard */
                    int tx = (int)(x / (w / 4)), ty = (int)(y / (h / 4));
                    int border = (x % (w / 4) < 2) || (y % (h / 4) < 2);
                    int idx = ((tx & 1) << 1) | (ty & 1);
                    static const uint32_t kPal[4] = {
                        0xFF2878F0u, /* Cobalt Blue   */
                        0xFF28D860u, /* Emerald Green */
                        0xFFF5C828u, /* Warm Gold     */
                        0xFFE84048u, /* Crimson       */
                    };
                    row[x] = border ? 0xFFE8EEF8u : kPal[idx];
                } else if (mode == 2) {
                    /* Mode 2: Stage-1 modulate shimmer (high brightness white/pastel so RGB bars stay vivid!) */
                    uint32_t v = 210u + (y * 45u) / h;
                    if (v > 255u) v = 255u;
                    row[x] = 0xFF000000u | (v << 16) | (v << 8) | v;
                } else {
                    /* Mode 3: Solid warm white for tinted objects */
                    row[x] = 0xFFFFFFFFu;
                }
            }
        }
        VT_CALLA(tex, 20, HRESULT, (COMObj *, UINT), 0);
    }
    return tex;
}

/* ---- D3D9 Helper Wrappers ---- */
static void set_rs(COMObj *dev, DWORD state, DWORD val) {
    VT_CALLA(dev, 57, HRESULT, (COMObj *, DWORD, DWORD), state, val);
}
static void set_tss(COMObj *dev, DWORD stage, DWORD type, DWORD val) {
    VT_CALLA(dev, 67, HRESULT, (COMObj *, DWORD, DWORD, DWORD), stage, type, val);
}
static void set_samp(COMObj *dev, DWORD samp, DWORD type, DWORD val) {
    VT_CALLA(dev, 69, HRESULT, (COMObj *, DWORD, DWORD, DWORD), samp, type, val);
}
static void set_tex(COMObj *dev, DWORD stage, COMObj *tex) {
    VT_CALLA(dev, 65, HRESULT, (COMObj *, DWORD, COMObj *), stage, tex);
}

/* ---- Save 24-bit BMP from 32-bit X8R8G8B8 system-memory surface ---- */
static void write_file_bytes(const char *path, const void *data, DWORD len) {
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(f, data, len, &written, NULL);
    CloseHandle(f);
}

static void save_bmp(const char *path, const uint8_t *bits, int pitch, int w, int h) {
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    int row_bytes = (w * 3 + 3) & ~3;
    uint32_t img_sz = (uint32_t)(row_bytes * h);
    uint8_t hdr[54];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 'B'; hdr[1] = 'M';
    *(uint32_t *)(hdr + 2)  = 54u + img_sz;
    *(uint32_t *)(hdr + 10) = 54u;
    *(uint32_t *)(hdr + 14) = 40u;
    *(int32_t  *)(hdr + 18) = w;
    *(int32_t  *)(hdr + 22) = h;
    *(uint16_t *)(hdr + 26) = 1u;
    *(uint16_t *)(hdr + 28) = 24u;
    *(uint32_t *)(hdr + 34) = img_sz;
    DWORD wr = 0;
    WriteFile(f, hdr, 54, &wr, NULL);
    static uint8_t rowbuf[WIN_W * 3 + 4];
    for (int y = h - 1; y >= 0; y--) {
        const uint8_t *src = bits + y * pitch;
        for (int x = 0; x < w; x++) {
            rowbuf[x*3 + 0] = src[x*4 + 0]; /* B */
            rowbuf[x*3 + 1] = src[x*4 + 1]; /* G */
            rowbuf[x*3 + 2] = src[x*4 + 2]; /* R */
        }
        WriteFile(f, rowbuf, (DWORD)row_bytes, &wr, NULL);
    }
    CloseHandle(f);
}

typedef struct { int r, g, b, luma; } RGBSample;
static RGBSample sample_rect_avg(const uint8_t *bits, int pitch, int x0, int y0, int x1, int y1) {
    int sr = 0, sg = 0, sb = 0, cnt = 0;
    for (int y = y0; y < y1; y++) {
        const uint8_t *row = bits + y * pitch;
        for (int x = x0; x < x1; x++) {
            sb += row[x*4 + 0];
            sg += row[x*4 + 1];
            sr += row[x*4 + 2];
            cnt++;
        }
    }
    RGBSample out = {0, 0, 0, 0};
    if (cnt > 0) {
        out.r = sr / cnt;
        out.g = sg / cnt;
        out.b = sb / cnt;
        out.luma = (out.r * 299 + out.g * 587 + out.b * 114) / 1000;
    }
    return out;
}

static void sb_put_rgb(StrBuf *sb, const char *label, RGBSample s) {
    sb_puts(sb, label); sb_puts(sb, "=(");
    sb_puti(sb, s.r); sb_putc(sb, ',');
    sb_puti(sb, s.g); sb_putc(sb, ',');
    sb_puti(sb, s.b); sb_puts(sb, ") luma=");
    sb_puti(sb, s.luma); sb_puts(sb, "\r\n");
}

/* ---- Rendering Engine ---- */
typedef struct {
    COMObj *d3d, *dev;
    COMObj *bb_surf, *main_ds;
    COMObj *smap_tex, *smap_surf, *smap_dummy_rt_tex, *smap_dummy_rt;
    DWORD   smap_fmt;
    COMObj *tex_rgb_bars, *tex_floor, *tex_shimmer, *tex_white;
    COMObj *vdecl_scene;
    COMObj *vs_scene, *vs_depth, *ps_shadow, *ps_solid;
    VtxScene floor_v[6];
    VtxScene tower_v[36];
    VtxScene arch_v[36];
    VtxScene player_v[36];
    VtxCrystal crystal_v[24];
} Renderer;

static void render_frame(Renderer *r, float sun_angle, float anim_time) {
    COMObj *dev = r->dev;

    /* Sun orbits horizontally at radius 7.0, height 6.2; z=+0.9 casts shadow right at (-/+2.0, 0, -0.3) */
    float sun_x = -my_cosf(sun_angle) * 7.0f;
    float sun_y = 6.2f;
    float sun_z = -my_sinf(sun_angle) * 3.0f + 0.9f;

    MAT4 light_view = mat_lookat_lh(sun_x, sun_y, sun_z, 0.0f, 0.8f, 0.0f, 0.0f, 1.0f, 0.0f);
    MAT4 light_proj = mat_ortho_lh(13.0f, 13.0f, 1.0f, 22.0f);
    MAT4 light_vp   = mat_mul(light_view, light_proj);

    /* Clip [-1..1]x[-1..1]x[0..1] -> Shadow UVZ [0..1]x[0..1]x[0..1] with small depth bias */
    MAT4 uv_bias = mat_identity();
    uv_bias.m[0][0] =  0.5f;
    uv_bias.m[1][1] = -0.5f;
    uv_bias.m[2][2] =  1.0f;
    uv_bias.m[3][0] =  0.5f + 0.5f / (float)SMAP_SIZE;
    uv_bias.m[3][1] =  0.5f + 0.5f / (float)SMAP_SIZE;
    uv_bias.m[3][2] = -0.0045f; /* depth bias to prevent shadow acne */
    MAT4 light_uvz = mat_mul(light_vp, uv_bias);

    MAT4 cam_view = mat_lookat_lh(0.0f, 8.2f, -10.5f, 0.0f, 0.6f, 0.2f, 0.0f, 1.0f, 0.0f);
    MAT4 cam_proj = mat_persp_lh(0.82f, (float)WIN_W / (float)WIN_H, 0.5f, 50.0f);
    MAT4 cam_vp   = mat_mul(cam_view, cam_proj);

    MAT4 tower_w  = mat_translate(0.0f, 1.75f, 0.0f);
    MAT4 arch_w   = mat_mul(mat_rot_y(anim_time * 0.4f), mat_translate(0.0f, 3.15f, 0.0f));
    MAT4 player_w = mat_translate(g_player_x, 0.45f, g_player_z);

    VT_CALL(dev, 41, HRESULT); /* BeginScene */

    /* ========= PASS 1: Render Shadow Casters into D24S8 Hardware Shadow Map ========= */
    if (r->smap_surf && r->smap_dummy_rt) {
        VT_CALLA(dev, 37, HRESULT, (COMObj *, DWORD, COMObj *), 0, r->smap_dummy_rt);
        VT_CALLA(dev, 39, HRESULT, (COMObj *, COMObj *), r->smap_surf);
        D3DVIEWPORT9 vp = { 0, 0, SMAP_SIZE, SMAP_SIZE, 0.0f, 1.0f };
        VT_CALLA(dev, 47, HRESULT, (COMObj *, const D3DVIEWPORT9 *), &vp);
        VT_CALLA(dev, 43, HRESULT, (COMObj *, DWORD, const RECT *, DWORD, DWORD, float, DWORD),
                 0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0xFFFFFFFFu, 1.0f, 0);

        set_rs(dev, D3DRS_ZENABLE, TRUE);
        set_rs(dev, D3DRS_ZWRITEENABLE, TRUE);
        set_rs(dev, D3DRS_ZFUNC, D3DCMP_LESSEQUAL);
        set_rs(dev, D3DRS_CULLMODE, D3DCULL_NONE);
        set_rs(dev, D3DRS_ALPHABLENDENABLE, FALSE);
        set_rs(dev, D3DRS_FOGENABLE, FALSE);
        set_rs(dev, D3DRS_COLORWRITEENABLE, 0u);
        set_tex(dev, 0, NULL);
        set_tex(dev, 1, NULL);

        VT_CALLA(dev, 87, HRESULT, (COMObj *, COMObj *), r->vdecl_scene);
        VT_CALLA(dev, 92, HRESULT, (COMObj *, COMObj *), r->vs_depth);
        VT_CALLA(dev, 107, HRESULT, (COMObj *, COMObj *), r->ps_solid);

        /* Floor (self-shadowing baseline so raw depth reads CANNOT fake PCF compare!) */
        MAT4 m = mat_transpose(light_vp);
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &m.m[0][0], 4);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 2, r->floor_v, sizeof(VtxScene));
        /* Central tower */
        m = mat_transpose(mat_mul(tower_w, light_vp));
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &m.m[0][0], 4);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 12, r->tower_v, sizeof(VtxScene));
        /* Top crossbar */
        m = mat_transpose(mat_mul(arch_w, light_vp));
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &m.m[0][0], 4);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 12, r->arch_v, sizeof(VtxScene));
        /* Player rover */
        m = mat_transpose(mat_mul(player_w, light_vp));
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &m.m[0][0], 4);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 12, r->player_v, sizeof(VtxScene));
    }

    /* ========= PASS 2: Restore Backbuffer & Draw 3D Shadow-Mapped Arena ========= */
    VT_CALLA(dev, 37, HRESULT, (COMObj *, DWORD, COMObj *), 0, r->bb_surf);
    VT_CALLA(dev, 39, HRESULT, (COMObj *, COMObj *), r->main_ds);
    {
        D3DVIEWPORT9 vp = { 0, 0, WIN_W, WIN_H, 0.0f, 1.0f };
        VT_CALLA(dev, 47, HRESULT, (COMObj *, const D3DVIEWPORT9 *), &vp);
    }
    set_rs(dev, D3DRS_COLORWRITEENABLE, 0xFu);
    VT_CALLA(dev, 43, HRESULT, (COMObj *, DWORD, const RECT *, DWORD, DWORD, float, DWORD),
             0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0xFF141C2Eu, 1.0f, 0);

    set_rs(dev, D3DRS_ZENABLE, TRUE);
    set_rs(dev, D3DRS_ZWRITEENABLE, TRUE);
    set_rs(dev, D3DRS_CULLMODE, D3DCULL_NONE);
    set_rs(dev, D3DRS_FOGENABLE, FALSE);

    /* Programmable SM2.0 shader: s0 = full-color texture2d, s1 = D24S8 hardware shadow compare! */
    VT_CALLA(dev, 87, HRESULT, (COMObj *, COMObj *), r->vdecl_scene);
    VT_CALLA(dev, 92, HRESULT, (COMObj *, COMObj *), r->vs_scene);
    VT_CALLA(dev, 107, HRESULT, (COMObj *, COMObj *), r->ps_shadow);

    static const float kPsLight[4] = { 0.78f, 0.22f, 0.0f, 1.0f };
    VT_CALLA(dev, 109, HRESULT, (COMObj *, UINT, const float *, UINT), 0, kPsLight, 1);

    set_samp(dev, 0, D3DSAMP_ADDRESSU, D3DTADDRESS_WRAP);
    set_samp(dev, 0, D3DSAMP_ADDRESSV, D3DTADDRESS_WRAP);
    set_samp(dev, 0, D3DSAMP_MINFILTER, D3DTEXF_LINEAR);
    set_samp(dev, 0, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR);
    set_samp(dev, 0, D3DSAMP_MIPFILTER, D3DTEXF_NONE);

    set_samp(dev, 1, D3DSAMP_ADDRESSU, D3DTADDRESS_BORDER);
    set_samp(dev, 1, D3DSAMP_ADDRESSV, D3DTADDRESS_BORDER);
    set_samp(dev, 1, D3DSAMP_BORDERCOLOR, 0xFFFFFFFFu);
    set_samp(dev, 1, D3DSAMP_MINFILTER, D3DTEXF_LINEAR);
    set_samp(dev, 1, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR);
    set_samp(dev, 1, D3DSAMP_MIPFILTER, D3DTEXF_NONE);

    set_tex(dev, 1, r->smap_tex);

    /* 2a. Vivid colorful tiled Arena Floor receiving crisp real-time D24S8 shadow */
    set_tex(dev, 0, r->tex_floor);
    {
        MAT4 m0 = mat_transpose(cam_vp);
        MAT4 m1 = mat_transpose(light_uvz);
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &m0.m[0][0], 4);
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 4, &m1.m[0][0], 4);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 2, r->floor_v, sizeof(VtxScene));
    }

    /* 2b. Tower, Arch, and Player Rover */
    set_tex(dev, 0, r->tex_white);
    {
        MAT4 objs[3] = { tower_w, arch_w, player_w };
        const VtxScene *verts[3] = { r->tower_v, r->arch_v, r->player_v };
        for (int i = 0; i < 3; i++) {
            MAT4 m0 = mat_transpose(mat_mul(objs[i], cam_vp));
            MAT4 m1 = mat_transpose(mat_mul(objs[i], light_uvz));
            VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &m0.m[0][0], 4);
            VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 4, &m1.m[0][0], 4);
            VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                     D3DPT_TRIANGLELIST, 12, verts[i], sizeof(VtxScene));
        }
    }

    /* ========= PASS 3: Orbiting Collectible Crystals (2-Stage Fixed-Function + Fog!) ========= */
    VT_CALLA(dev, 92, HRESULT, (COMObj *, COMObj *), NULL);
    VT_CALLA(dev, 107, HRESULT, (COMObj *, COMObj *), NULL);
    VT_CALLA(dev, 89, HRESULT, (COMObj *, DWORD), D3DFVF_XYZ | D3DFVF_DIFFUSE | D3DFVF_TEX2);
    VT_CALLA(dev, 44, HRESULT, (COMObj *, DWORD, const MAT4 *), D3DTS_VIEW, &cam_view);
    VT_CALLA(dev, 44, HRESULT, (COMObj *, DWORD, const MAT4 *), D3DTS_PROJECTION, &cam_proj);

    set_rs(dev, D3DRS_LIGHTING, FALSE);
    set_rs(dev, D3DRS_FOGENABLE, TRUE);
    set_rs(dev, D3DRS_FOGCOLOR, 0xFF141C2Eu);
    set_rs(dev, D3DRS_FOGTABLEMODE, D3DFOG_LINEAR);
    {
        float fstart = 16.0f, fend = 36.0f;
        set_rs(dev, D3DRS_FOGSTART, *(DWORD *)&fstart);
        set_rs(dev, D3DRS_FOGEND,   *(DWORD *)&fend);
    }
    set_tex(dev, 0, r->tex_rgb_bars);
    set_tex(dev, 1, r->tex_shimmer);
    set_tss(dev, 0, D3DTSS_TEXCOORDINDEX, 0);
    set_tss(dev, 0, D3DTSS_COLOROP,   D3DTOP_SELECTARG1);
    set_tss(dev, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    set_tss(dev, 0, D3DTSS_ALPHAOP,   D3DTOP_SELECTARG1);
    set_tss(dev, 0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
    set_tss(dev, 1, D3DTSS_TEXCOORDINDEX, 1);
    set_tss(dev, 1, D3DTSS_COLOROP,   D3DTOP_MODULATE);
    set_tss(dev, 1, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    set_tss(dev, 1, D3DTSS_COLORARG2, D3DTA_CURRENT);
    set_tss(dev, 1, D3DTSS_ALPHAOP,   D3DTOP_DISABLE);
    set_tss(dev, 2, D3DTSS_COLOROP,   D3DTOP_DISABLE);

    for (int i = 0; i < 6; i++) {
        if (!g_crystals[i].alive) continue;
        float bob = 0.85f + 0.25f * my_sinf(anim_time * 2.5f + g_crystals[i].phase);
        MAT4 cw = mat_mul(mat_rot_y(anim_time * 1.8f + g_crystals[i].phase),
                          mat_translate(g_crystals[i].x, bob, g_crystals[i].z));
        VT_CALLA(dev, 44, HRESULT, (COMObj *, DWORD, const MAT4 *), D3DTS_WORLD, &cw);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 8, r->crystal_v, sizeof(VtxCrystal));
    }

    /* ========= PASS 4: Four Top-Row Diagnostic Verification Panels ========= */
    set_rs(dev, D3DRS_ZENABLE, FALSE);
    set_rs(dev, D3DRS_ZWRITEENABLE, FALSE);
    set_rs(dev, D3DRS_FOGENABLE, FALSE);
    set_samp(dev, 0, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP);
    set_samp(dev, 0, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP);
    set_samp(dev, 0, D3DSAMP_MINFILTER, D3DTEXF_POINT);
    set_samp(dev, 0, D3DSAMP_MAGFILTER, D3DTEXF_POINT);
    set_samp(dev, 1, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP);
    set_samp(dev, 1, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP);
    set_samp(dev, 1, D3DSAMP_MINFILTER, D3DTEXF_POINT);
    set_samp(dev, 1, D3DSAMP_MAGFILTER, D3DTEXF_POINT);

    /* Panel 1 (x=16..208, y=16..88): Fixed-Function 1-Stage 2D Color Blit (Supermium/ANGLE pattern) */
    set_tex(dev, 0, r->tex_rgb_bars);
    set_tex(dev, 1, NULL);
    set_tss(dev, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
    set_tss(dev, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    set_tss(dev, 0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1);
    set_tss(dev, 0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
    set_tss(dev, 1, D3DTSS_COLOROP, D3DTOP_DISABLE);
    set_tss(dev, 1, D3DTSS_ALPHAOP, D3DTOP_DISABLE);
    VT_CALLA(dev, 89, HRESULT, (COMObj *, DWORD), D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX1);
    {
        VtxQuad1 q[4] = {
            {  16.0f, 16.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 0.0f, 0.0f },
            { 208.0f, 16.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 1.0f, 0.0f },
            {  16.0f, 88.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 0.0f, 1.0f },
            { 208.0f, 88.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 1.0f, 1.0f },
        };
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLESTRIP, 2, q, sizeof(VtxQuad1));
    }

    /* Panel 2 (x=224..416, y=16..88): Fixed-Function 2-Stage Multi-Texture (bypasses old QEMU single-stage hack!) */
    set_tex(dev, 0, r->tex_rgb_bars);
    set_tex(dev, 1, r->tex_shimmer);
    set_tss(dev, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
    set_tss(dev, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    set_tss(dev, 1, D3DTSS_COLOROP, D3DTOP_MODULATE);
    set_tss(dev, 1, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    set_tss(dev, 1, D3DTSS_COLORARG2, D3DTA_CURRENT);
    set_tss(dev, 1, D3DTSS_ALPHAOP, D3DTOP_DISABLE);
    set_tss(dev, 2, D3DTSS_COLOROP, D3DTOP_DISABLE);
    VT_CALLA(dev, 89, HRESULT, (COMObj *, DWORD), D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX2);
    {
        VtxQuad2 q[4] = {
            { 224.0f, 16.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 0.0f, 0.0f, 0.0f, 0.0f },
            { 416.0f, 16.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 1.0f, 0.0f, 1.0f, 0.0f },
            { 224.0f, 88.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 0.0f, 1.0f, 0.0f, 1.0f },
            { 416.0f, 88.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 1.0f, 1.0f, 1.0f, 1.0f },
        };
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLESTRIP, 2, q, sizeof(VtxQuad2));
    }

    /* Panel 3 (x=432..624, y=16..88): Programmable ps_2_0 sampling BOTH s0 (RGB) & s1 (D24S8) */
    {
        VT_CALLA(dev, 87, HRESULT, (COMObj *, COMObj *), r->vdecl_scene);
        VT_CALLA(dev, 92, HRESULT, (COMObj *, COMObj *), r->vs_scene);
        VT_CALLA(dev, 107, HRESULT, (COMObj *, COMObj *), r->ps_shadow);
        static const float kFullLit[4] = { 0.0f, 1.0f, 0.0f, 1.0f }; /* keep s1 sampled in shader, show pure s0 color */
        VT_CALLA(dev, 109, HRESULT, (COMObj *, UINT, const float *, UINT), 0, kFullLit, 1);
        set_tex(dev, 0, r->tex_rgb_bars);
        set_tex(dev, 1, r->smap_tex);
        MAT4 id = mat_identity();
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 0, &id.m[0][0], 4);
        VT_CALLA(dev, 94, HRESULT, (COMObj *, UINT, const float *, UINT), 4, &id.m[0][0], 4);
        /* NDC coords for x=432..624, y=16..88 on 800x600 */
        float x0 = (432.0f / (float)WIN_W) * 2.0f - 1.0f;
        float x1 = (624.0f / (float)WIN_W) * 2.0f - 1.0f;
        float y0 = 1.0f - (16.0f / (float)WIN_H) * 2.0f;
        float y1 = 1.0f - (88.0f / (float)WIN_H) * 2.0f;
        VtxScene p3[6];
        int pn = 0;
        add_quad(p3, &pn, x0,y0,0.2f,0,0,  x1,y0,0.2f,1,0,  x1,y1,0.2f,1,1,  x0,y1,0.2f,0,1, 0xFFFFFFFFu);
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLELIST, 2, p3, sizeof(VtxScene));
    }

    /* Panel 4 (x=640..784, y=16..88): Fixed-Function ps=NULL direct D24S8 shadow compare (t2d_dref[0])! */
    if (r->smap_tex) {
        VT_CALLA(dev, 92, HRESULT, (COMObj *, COMObj *), NULL);
        VT_CALLA(dev, 107, HRESULT, (COMObj *, COMObj *), NULL);
        set_tex(dev, 0, r->smap_tex);
        set_tex(dev, 1, NULL);
        set_tss(dev, 0, D3DTSS_TEXCOORDINDEX, 0);
        set_tss(dev, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
        set_tss(dev, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        set_tss(dev, 0, D3DTSS_ALPHAOP, D3DTOP_DISABLE);
        set_tss(dev, 1, D3DTSS_COLOROP, D3DTOP_DISABLE);
        set_samp(dev, 0, D3DSAMP_MINFILTER, D3DTEXF_LINEAR);
        set_samp(dev, 0, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR);
        VT_CALLA(dev, 89, HRESULT, (COMObj *, DWORD),
                 D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX1 | D3DFVF_TEXCOORDSIZE3(0));
        VtxQuad3D q4[4] = {
            { 640.0f, 16.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 0.0f, 0.0f, 0.55f },
            { 784.0f, 16.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 1.0f, 0.0f, 0.55f },
            { 640.0f, 88.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 0.0f, 1.0f, 0.55f },
            { 784.0f, 88.0f, 0.5f, 1.0f, 0xFFFFFFFFu, 1.0f, 1.0f, 0.55f },
        };
        VT_CALLA(dev, 83, HRESULT, (COMObj *, DWORD, UINT, const void *, UINT),
                 D3DPT_TRIANGLESTRIP, 2, q4, sizeof(VtxQuad3D));
    }

    VT_CALL(dev, 42, HRESULT); /* EndScene */
    VT_CALLA(dev, 17, HRESULT, (COMObj *, const RECT *, const RECT *, HWND, const void *),
             NULL, NULL, NULL, NULL); /* Present */
}

/* ---- Readback & Automated Self-Verification (--verify <dir>) ---- */
static int run_verify(Renderer *r, const char *out_dir) {
    CreateDirectoryA(out_dir, NULL);

    COMObj *sys_surf = NULL;
    HRESULT hr = VT_CALLA(r->dev, 36, HRESULT,
        (COMObj *, UINT, UINT, DWORD, DWORD, COMObj **, HANDLE *),
        WIN_W, WIN_H, D3DFMT_X8R8G8B8, D3DPOOL_SYSTEMMEM, &sys_surf, NULL);
    if (FAILED(hr) || !sys_surf) return 2;

    static char rpt_buf[8192];
    StrBuf sb = { rpt_buf, 0, sizeof(rpt_buf) };
    rpt_buf[0] = '\0';
    sb_puts(&sb, "=== D3D9 Shadow Arena Self-Verification Report ===\r\n");
    sb_puts(&sb, "ShadowMapFormat="); sb_puti(&sb, (int)r->smap_fmt); sb_puts(&sb, "\r\n");

    int ok_ff1 = 0, ok_ff2 = 0, ok_sm2_color = 0, ok_shadow = 0, ok_ff_dref = 0;
    RGBSample leftA = {0}, rightA = {0}, leftB = {0}, rightB = {0};

    for (int pass = 0; pass < 2; pass++) {
        float ang = (pass == 0) ? 0.0f : PI_F;
        for (int f = 0; f < 4; f++) render_frame(r, ang, 0.0f);

        hr = VT_CALLA(r->dev, 32, HRESULT, (COMObj *, COMObj *, COMObj *), r->bb_surf, sys_surf);
        if (FAILED(hr)) { COM_RELEASE(sys_surf); return 3; }

        D3DLOCKED_RECT lr;
        hr = VT_CALLA(sys_surf, 13, HRESULT, (COMObj *, D3DLOCKED_RECT *, const RECT *, DWORD), &lr, NULL, 0);
        if (FAILED(hr)) { COM_RELEASE(sys_surf); return 4; }

        char path[260];
        StrBuf pb = { path, 0, sizeof(path) };
        sb_puts(&pb, out_dir);
        sb_puts(&pb, pass == 0 ? "\\frame_sun_left.bmp" : "\\frame_sun_right.bmp");
        save_bmp(path, (const uint8_t *)lr.pBits, lr.Pitch, WIN_W, WIN_H);

        const uint8_t *bits = (const uint8_t *)lr.pBits;
        if (pass == 0) {
            /* Panel 1: FF 1-stage (x=16..208 -> 3 bars: 16..80 R, 80..144 G, 144..208 B) */
            RGBSample p1r = sample_rect_avg(bits, lr.Pitch, 32, 32, 64, 72);
            RGBSample p1g = sample_rect_avg(bits, lr.Pitch, 96, 32, 128, 72);
            RGBSample p1b = sample_rect_avg(bits, lr.Pitch, 160, 32, 192, 72);
            sb_put_rgb(&sb, "FF1_Red", p1r);
            sb_put_rgb(&sb, "FF1_Green", p1g);
            sb_put_rgb(&sb, "FF1_Blue", p1b);
            ok_ff1 = (p1r.r - p1r.b > 120) && (p1g.g - p1g.r > 120) && (p1b.b - p1b.r > 120);

            /* Panel 2: FF 2-stage multi-texture (x=224..416 -> 224..288 R, 288..352 G, 352..416 B) */
            RGBSample p2r = sample_rect_avg(bits, lr.Pitch, 240, 32, 272, 72);
            RGBSample p2g = sample_rect_avg(bits, lr.Pitch, 304, 32, 336, 72);
            RGBSample p2b = sample_rect_avg(bits, lr.Pitch, 368, 32, 400, 72);
            sb_put_rgb(&sb, "FF2_MultiTex_Red", p2r);
            sb_put_rgb(&sb, "FF2_MultiTex_Green", p2g);
            sb_put_rgb(&sb, "FF2_MultiTex_Blue", p2b);
            ok_ff2 = (p2r.r - p2r.b > 100) && (p2g.g - p2g.r > 100) && (p2b.b - p2b.r > 100);

            /* Panel 3: SM2.0 s0+s1 color preservation (x=432..624 -> 432..496 R, 496..560 G, 560..624 B) */
            RGBSample p3r = sample_rect_avg(bits, lr.Pitch, 448, 32, 480, 72);
            RGBSample p3g = sample_rect_avg(bits, lr.Pitch, 512, 32, 544, 72);
            RGBSample p3b = sample_rect_avg(bits, lr.Pitch, 576, 32, 608, 72);
            sb_put_rgb(&sb, "SM2_SplitColor_Red", p3r);
            sb_put_rgb(&sb, "SM2_SplitColor_Green", p3g);
            sb_put_rgb(&sb, "SM2_SplitColor_Blue", p3b);
            ok_sm2_color = (p3r.r - p3r.b > 120) && (p3g.g - p3g.r > 120) && (p3b.b - p3b.r > 120);

            /* Panel 4: FF direct D24S8 depth compare silhouette (min/max luma inside x=644..780, y=20..84) */
            int min_l = 255, max_l = 0;
            for (int y = 20; y < 84; y++) {
                const uint8_t *row = bits + y * lr.Pitch;
                for (int x = 644; x < 780; x++) {
                    int l = (row[x*4+2]*299 + row[x*4+1]*587 + row[x*4+0]*114) / 1000;
                    if (l < min_l) min_l = l;
                    if (l > max_l) max_l = l;
                }
            }
            sb_puts(&sb, "FF_Dref_Panel4_MinMax=");
            sb_puti(&sb, min_l); sb_putc(&sb, '/'); sb_puti(&sb, max_l); sb_puts(&sb, "\r\n");
            ok_ff_dref = (min_l < 60 && max_l > 200);

            /* Arena Floor Left vs Right of tower (Sun on Left -> Left lit, Right shadowed!) */
            leftA  = sample_rect_avg(bits, lr.Pitch, 274, 326, 314, 356);
            rightA = sample_rect_avg(bits, lr.Pitch, 486, 326, 526, 356);
            sb_put_rgb(&sb, "Arena_SunLeft_LeftFloor", leftA);
            sb_put_rgb(&sb, "Arena_SunLeft_RightFloor", rightA);
        } else {
            /* Arena Floor Left vs Right of tower (Sun on Right -> Left shadowed, Right lit!) */
            leftB  = sample_rect_avg(bits, lr.Pitch, 274, 326, 314, 356);
            rightB = sample_rect_avg(bits, lr.Pitch, 486, 326, 526, 356);
            sb_put_rgb(&sb, "Arena_SunRight_LeftFloor", leftB);
            sb_put_rgb(&sb, "Arena_SunRight_RightFloor", rightB);
        }

        VT_CALL(sys_surf, 14, HRESULT); /* UnlockRect */
    }

    /* Shadow contrast check: true hardware Dref compare flips 1.0 vs 0.0 (~3.5-4.5x); raw depth read is only ~1.15x! */
    float ratio_left_flip  = (leftB.luma  > 1) ? ((float)leftA.luma  / (float)leftB.luma)  : 0.0f;
    float ratio_right_flip = (rightA.luma > 1) ? ((float)rightB.luma / (float)rightA.luma) : 0.0f;
    ok_shadow = (r->smap_tex != NULL) && (ratio_left_flip >= 2.20f) && (ratio_right_flip >= 2.20f);

    sb_puts(&sb, "ShadowFlipRatio_Left=");  sb_putf2(&sb, ratio_left_flip);  sb_puts(&sb, "\r\n");
    sb_puts(&sb, "ShadowFlipRatio_Right="); sb_putf2(&sb, ratio_right_flip); sb_puts(&sb, "\r\n");
    sb_puts(&sb, "CHECK_FF1_COLOR=");       sb_puts(&sb, ok_ff1 ? "PASS\r\n" : "FAIL\r\n");
    sb_puts(&sb, "CHECK_FF2_MULTITEX=");    sb_puts(&sb, ok_ff2 ? "PASS\r\n" : "FAIL\r\n");
    sb_puts(&sb, "CHECK_SM2_COLOR=");       sb_puts(&sb, ok_sm2_color ? "PASS\r\n" : "FAIL\r\n");
    sb_puts(&sb, "CHECK_SM2_SHADOW_DREF="); sb_puts(&sb, ok_shadow ? "PASS\r\n" : "FAIL\r\n");
    sb_puts(&sb, "CHECK_FF_DREF_PANEL4=");  sb_puts(&sb, ok_ff_dref ? "PASS\r\n" : "FAIL\r\n");

    int all_ok = ok_ff1 && ok_ff2 && ok_sm2_color && ok_shadow && ok_ff_dref;
    sb_puts(&sb, all_ok ? "VERDICT=ALL_PASS\r\n" : "VERDICT=FAIL\r\n");

    char rpt_path[260];
    StrBuf rp = { rpt_path, 0, sizeof(rpt_path) };
    sb_puts(&rp, out_dir);
    sb_puts(&rp, "\\report.txt");
    write_file_bytes(rpt_path, rpt_buf, (DWORD)sb.len);
    OutputDebugStringA(rpt_buf);

    COM_RELEASE(sys_surf);
    return all_ok ? 0 : 1;
}

/* ---- Parse `--verify <dir>` from Win32 command line ---- */
static int parse_verify_arg(char *out_dir, int cap) {
    const char *cmd = GetCommandLineA();
    if (!cmd) return 0;
    const char *p = cmd;
    while (*p) {
        if (p[0]=='-' && p[1]=='-' && p[2]=='v' && p[3]=='e' && p[4]=='r' &&
            p[5]=='i' && p[6]=='f' && p[7]=='y' && (p[8]==' ' || p[8]=='\t')) {
            p += 8;
            while (*p == ' ' || *p == '\t') p++;
            int quoted = (*p == '"');
            if (quoted) p++;
            int n = 0;
            while (*p && n + 1 < cap) {
                if (quoted && *p == '"') break;
                if (!quoted && (*p == ' ' || *p == '\t')) break;
                out_dir[n++] = *p++;
            }
            out_dir[n] = '\0';
            return n > 0;
        }
        p++;
    }
    return 0;
}

/* ---- Entry Point (no CRT needed!) ---- */
void WINAPI WinMainCRTStartup(void) {
    HINSTANCE hInst = GetModuleHandleA(NULL);
    reset_game();

    char verify_dir[260];
    int verify_mode = parse_verify_arg(verify_dir, sizeof(verify_dir));

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = wnd_proc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
    wc.lpszClassName = "D3D9ShadowArenaWnd";
    RegisterClassA(&wc);

    RECT rc = { 0, 0, WIN_W, WIN_H };
    AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowExA(0, "D3D9ShadowArenaWnd",
        "D3D9 Shadow Arena | WASD=Move Space=PauseSun 1/2=FlipSun R=Reset",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        40, 40, rc.right - rc.left, rc.bottom - rc.top,
        NULL, NULL, hInst, NULL);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    Renderer r;
    memset(&r, 0, sizeof(r));
    r.d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!r.d3d) ExitProcess(10);

    D3DPRESENT_PARAMETERS pp;
    memset(&pp, 0, sizeof(pp));
    pp.BackBufferWidth        = WIN_W;
    pp.BackBufferHeight       = WIN_H;
    pp.BackBufferFormat       = D3DFMT_X8R8G8B8;
    pp.BackBufferCount        = 1;
    pp.SwapEffect             = D3DSWAPEFFECT_DISCARD;
    pp.hDeviceWindow          = hwnd;
    pp.Windowed               = TRUE;
    pp.EnableAutoDepthStencil = TRUE;
    pp.AutoDepthStencilFormat = D3DFMT_D24S8;
    pp.PresentationInterval   = D3DPRESENT_INTERVAL_IMMEDIATE;

    HRESULT hr = VT_CALLA(r.d3d, 16, HRESULT,
        (COMObj *, UINT, DWORD, HWND, DWORD, D3DPRESENT_PARAMETERS *, COMObj **),
        D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &r.dev);
    if (FAILED(hr) || !r.dev) {
        hr = VT_CALLA(r.d3d, 16, HRESULT,
            (COMObj *, UINT, DWORD, HWND, DWORD, D3DPRESENT_PARAMETERS *, COMObj **),
            D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &r.dev);
    }
    if (FAILED(hr) || !r.dev) ExitProcess(11);

    VT_CALLA(r.dev, 18, HRESULT, (COMObj *, UINT, UINT, DWORD, COMObj **), 0, 0, 0, &r.bb_surf);
    VT_CALLA(r.dev, 40, HRESULT, (COMObj *, COMObj **), &r.main_ds);

    /* Create Hardware Shadow Map depth texture (D24S8 -> D24X8 -> D16) */
    static const DWORD kShadowFmts[3] = { D3DFMT_D24S8, D3DFMT_D24X8, D3DFMT_D16 };
    for (int i = 0; i < 3; i++) {
        hr = VT_CALLA(r.dev, 23, HRESULT,
            (COMObj *, UINT, UINT, UINT, DWORD, DWORD, DWORD, COMObj **, HANDLE *),
            SMAP_SIZE, SMAP_SIZE, 1, D3DUSAGE_DEPTHSTENCIL, kShadowFmts[i], D3DPOOL_DEFAULT, &r.smap_tex, NULL);
        if (SUCCEEDED(hr) && r.smap_tex) {
            r.smap_fmt = kShadowFmts[i];
            VT_CALLA(r.smap_tex, 18, HRESULT, (COMObj *, UINT, COMObj **), 0, &r.smap_surf);
            break;
        }
    }
    VT_CALLA(r.dev, 23, HRESULT,
        (COMObj *, UINT, UINT, UINT, DWORD, DWORD, DWORD, COMObj **, HANDLE *),
        SMAP_SIZE, SMAP_SIZE, 1, D3DUSAGE_RENDERTARGET, D3DFMT_A8R8G8B8, D3DPOOL_DEFAULT, &r.smap_dummy_rt_tex, NULL);
    if (r.smap_dummy_rt_tex)
        VT_CALLA(r.smap_dummy_rt_tex, 18, HRESULT, (COMObj *, UINT, COMObj **), 0, &r.smap_dummy_rt);

    /* Create Textures */
    r.tex_rgb_bars = create_rgba_texture(r.dev, 192, 64, 0);
    r.tex_floor    = create_rgba_texture(r.dev, 256, 256, 1);
    r.tex_shimmer  = create_rgba_texture(r.dev, 64, 64, 2);
    r.tex_white    = create_rgba_texture(r.dev, 16, 16, 3);

    /* Create Vertex Declaration & SM2.0 Shaders */
    static const D3DVERTEXELEMENT9 kDecl[] = {
        { 0,  0, D3DDECLTYPE_FLOAT3,   D3DDECLMETHOD_DEFAULT, D3DDECLUSAGE_POSITION, 0 },
        { 0, 12, D3DDECLTYPE_FLOAT2,   D3DDECLMETHOD_DEFAULT, D3DDECLUSAGE_TEXCOORD, 0 },
        { 0, 20, D3DDECLTYPE_D3DCOLOR, D3DDECLMETHOD_DEFAULT, D3DDECLUSAGE_COLOR,    0 },
        { 0xFF, 0, 17, 0, 0, 0 }, /* D3DDECL_END() */
    };
    VT_CALLA(r.dev, 86, HRESULT, (COMObj *, const D3DVERTEXELEMENT9 *, COMObj **), kDecl, &r.vdecl_scene);
    VT_CALLA(r.dev, 91, HRESULT, (COMObj *, const DWORD *, COMObj **), (const DWORD *)kVS_ShadowScene, &r.vs_scene);
    VT_CALLA(r.dev, 91, HRESULT, (COMObj *, const DWORD *, COMObj **), (const DWORD *)kVS_DepthOnly, &r.vs_depth);
    VT_CALLA(r.dev, 106, HRESULT, (COMObj *, const DWORD *, COMObj **), (const DWORD *)kPS_ShadowMap, &r.ps_shadow);
    VT_CALLA(r.dev, 106, HRESULT, (COMObj *, const DWORD *, COMObj **), (const DWORD *)kPS_SolidConst, &r.ps_solid);

    if (!r.vdecl_scene || !r.vs_scene || !r.vs_depth || !r.ps_shadow || !r.ps_solid)
        ExitProcess(12);

    /* Build 3D Arena Geometry */
    {
        int fn = 0;
        add_quad(r.floor_v, &fn,
                 -5.5f, 0.0f,  5.5f, 0.0f, 0.0f,
                  5.5f, 0.0f,  5.5f, 2.0f, 0.0f,
                  5.5f, 0.0f, -5.5f, 2.0f, 2.0f,
                 -5.5f, 0.0f, -5.5f, 0.0f, 2.0f,
                 0xFFFFFFFFu);
        build_box(r.tower_v,  0.75f, 1.75f, 0.75f, 0xFFFFB030u); /* Golden central obelisk */
        build_box(r.arch_v,   2.10f, 0.30f, 0.45f, 0xFFE84868u); /* Rotating crimson crossbar */
        build_box(r.player_v, 0.45f, 0.45f, 0.45f, 0xFF38F0FFu); /* Bright cyan player cube */
        build_crystal(r.crystal_v, 0.42f, 0.65f);
    }

    if (verify_mode) {
        int rc_code = run_verify(&r, verify_dir);
        ExitProcess((UINT)rc_code);
    }

    /* Interactive Game Loop */
    DWORD t_prev = GetTickCount(), fps_t0 = t_prev;
    int fps_frames = 0, cur_fps = 0;
    float anim_time = 0.0f;

    while (g_running) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { g_running = 0; break; }
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        if (!g_running) break;

        DWORD t_now = GetTickCount();
        float dt = (float)(t_now - t_prev) * 0.001f;
        if (dt > 0.1f) dt = 0.1f;
        t_prev = t_now;
        anim_time += dt;

        if (!g_sun_paused) g_sun_angle += dt * 0.55f;
        float spd = 4.2f * dt;
        if (g_keys['W'] || g_keys[VK_UP])    g_player_z += spd;
        if (g_keys['S'] || g_keys[VK_DOWN])  g_player_z -= spd;
        if (g_keys['A'] || g_keys[VK_LEFT])  g_player_x -= spd;
        if (g_keys['D'] || g_keys[VK_RIGHT]) g_player_x += spd;
        if (g_player_x < -4.8f) g_player_x = -4.8f;
        if (g_player_x >  4.8f) g_player_x =  4.8f;
        if (g_player_z < -4.8f) g_player_z = -4.8f;
        if (g_player_z >  4.8f) g_player_z =  4.8f;

        int alive_cnt = 0;
        for (int i = 0; i < 6; i++) {
            if (!g_crystals[i].alive) continue;
            float dx = g_player_x - g_crystals[i].x, dz = g_player_z - g_crystals[i].z;
            if (dx*dx + dz*dz < 0.85f) {
                g_crystals[i].alive = 0;
                g_score++;
            } else {
                alive_cnt++;
            }
        }
        if (alive_cnt == 0) {
            for (int i = 0; i < 6; i++) g_crystals[i].alive = 1;
        }

        render_frame(&r, g_sun_angle, anim_time);

        fps_frames++;
        if (t_now - fps_t0 >= 500) {
            cur_fps = (int)((fps_frames * 1000) / (t_now - fps_t0));
            fps_frames = 0; fps_t0 = t_now;
            char title[160];
            StrBuf tb = { title, 0, sizeof(title) };
            sb_puts(&tb, "D3D9 Shadow Arena | Score: "); sb_puti(&tb, g_score);
            sb_puts(&tb, " | FPS: "); sb_puti(&tb, cur_fps);
            sb_puts(&tb, " | ShadowFmt="); sb_puti(&tb, (int)r.smap_fmt);
            sb_puts(&tb, " | WASD Space 1/2 R");
            SetWindowTextA(hwnd, title);
        }
        Sleep(1);
    }

    ExitProcess(0);
}
