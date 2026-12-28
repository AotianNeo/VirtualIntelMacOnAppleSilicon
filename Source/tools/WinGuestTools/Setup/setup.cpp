#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <cfgmgr32.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <sddl.h>
#include <aclapi.h>
#include <setupapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <taskschd.h>
#include <tlhelp32.h>
#include <wincrypt.h>

#ifndef DN_NEED_RESTART
#define DN_NEED_RESTART 0x00000400
#endif
#ifndef CM_PROB_NEED_RESTART
#define CM_PROB_NEED_RESTART 0x0000000E
#endif
#ifndef CM_PROB_FAILED_INSTALL
#define CM_PROB_FAILED_INSTALL 0x0000001C
#endif
#ifndef CM_PROB_DRIVER_BLOCKED
#define CM_PROB_DRIVER_BLOCKED 0x00000030
#endif
#ifndef CM_PROB_UNSIGNED_DRIVER
#define CM_PROB_UNSIGNED_DRIVER 0x00000034
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "driver_verify_logic.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")

namespace {

constexpr int IDI_APPICON = 1;

constexpr UINT WM_APP_LOG_LINE = WM_APP + 10;
constexpr UINT WM_APP_PROGRESS = WM_APP + 11;
constexpr UINT WM_APP_INSTALL_DONE = WM_APP + 12;

constexpr int IDC_BTN_PRIMARY = 1001;
constexpr int IDC_BTN_SECONDARY = 1002;
constexpr int IDC_CHK_TLS = 1010;
constexpr int IDC_CHK_WINSAT = 1011;
constexpr int IDC_CHK_REBOOT = 1012;
constexpr int IDC_LBL_HEADER_TITLE = 1020;
constexpr int IDC_LBL_HEADER_SUB = 1021;
constexpr int IDC_LBL_INTRO = 1030;
constexpr int IDC_LBL_COMPONENTS = 1031;
constexpr int IDC_LBL_TLS_NOTE = 1032;
constexpr int IDC_LBL_WINSAT_NOTE = 1033;
constexpr int IDC_LBL_WINFSP_NOTICE = 1034;
constexpr int IDC_LBL_STEP = 1040;
constexpr int IDC_PROGRESS = 1041;
constexpr int IDC_EDIT_LOG = 1042;
constexpr int IDC_LBL_DONE_TITLE = 1050;
constexpr int IDC_EDIT_SUMMARY = 1051;

// ---------------- String & Encoding Helpers ----------------

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

std::wstring ConsoleBytesToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (n <= 0) {
        cp = GetOEMCP();
        flags = 0;
        n = MultiByteToWideChar(cp, flags, s.data(), (int)s.size(), nullptr, 0);
    }
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(cp, flags, s.data(), (int)s.size(), &w[0], n);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

std::wstring TrimWide(const std::wstring& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

std::string TrimAscii(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

bool ContainsInsensitive(const std::wstring& hay, const wchar_t* needle) {
    if (hay.empty() || !needle || !*needle) return false;
    std::wstring low = hay;
    for (auto& ch : low) ch = (wchar_t)towlower(ch);
    std::wstring n(needle);
    for (auto& ch : n) ch = (wchar_t)towlower(ch);
    return low.find(n) != std::wstring::npos;
}

bool StartsWithInsensitive(const std::wstring& s, const wchar_t* prefix) {
    if (!prefix || !*prefix) return true;
    size_t len = wcslen(prefix);
    if (s.size() < len) return false;
    return _wcsnicmp(s.c_str(), prefix, len) == 0;
}

// ---------------- Bilingual Localization (EN & zh-Hans) ----------------

bool g_isZh = false;

const wchar_t* L(const wchar_t* en, const wchar_t* zh) {
    return g_isZh ? zh : en;
}

// ---------------- COM RAII Helpers (MSVC & MinGW compatible) ----------------

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    ~ComPtr() { Reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    void Reset() {
        if (ptr_) {
            ptr_->Release();
            ptr_ = nullptr;
        }
    }
    T* Get() const { return ptr_; }
    T** Put() {
        Reset();
        return &ptr_;
    }
    T* operator->() const { return ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }
private:
    T* ptr_ = nullptr;
};

class Bstr {
public:
    Bstr() = default;
    explicit Bstr(const wchar_t* s) : b_(s ? SysAllocString(s) : nullptr) {}
    explicit Bstr(const std::wstring& s) : b_(SysAllocStringLen(s.c_str(), (UINT)s.size())) {}
    ~Bstr() { if (b_) SysFreeString(b_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    BSTR Get() const { return b_; }
private:
    BSTR b_ = nullptr;
};

class Var {
public:
    Var() { VariantInit(&v_); }
    explicit Var(const wchar_t* s) {
        VariantInit(&v_);
        if (s) {
            v_.vt = VT_BSTR;
            v_.bstrVal = SysAllocString(s);
        }
    }
    explicit Var(const std::wstring& s) {
        VariantInit(&v_);
        v_.vt = VT_BSTR;
        v_.bstrVal = SysAllocStringLen(s.c_str(), (UINT)s.size());
    }
    ~Var() { VariantClear(&v_); }
    Var(const Var&) = delete;
    Var& operator=(const Var&) = delete;
    void Set(const std::wstring& s) {
        VariantClear(&v_);
        v_.vt = VT_BSTR;
        v_.bstrVal = SysAllocStringLen(s.c_str(), (UINT)s.size());
    }
    VARIANT Get() const { return v_; }
private:
    VARIANT v_;
};

// ---------------- WOW64 / OS / System Helpers ----------------

bool Is64BitOS() {
#if defined(_WIN64)
    return true;
#else
    static int cached = -1;
    if (cached < 0) {
        typedef BOOL(WINAPI* PFN_IsWow64Process)(HANDLE, PBOOL);
        auto fn = reinterpret_cast<PFN_IsWow64Process>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process"));
        BOOL wow64 = FALSE;
        cached = (fn && fn(GetCurrentProcess(), &wow64) && wow64 != FALSE) ? 1 : 0;
    }
    return cached == 1;
#endif
}

REGSAM Native64RegFlag() {
    return Is64BitOS() ? KEY_WOW64_64KEY : 0;
}

std::wstring NativeSystemDir() {
#if !defined(_WIN64)
    if (Is64BitOS()) {
        wchar_t winDir[MAX_PATH] = {};
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
            std::wstring sysnative = std::wstring(winDir) + L"\\Sysnative";
            // Sysnative is a WOW64 virtual alias: probe a known file inside it rather than the alias itself.
            std::wstring probe = sysnative + L"\\cmd.exe";
            DWORD attr = GetFileAttributesW(probe.c_str());
            if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                return sysnative;
            }
        }
    }
#endif
    wchar_t sysDir[MAX_PATH] = {};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) > 0) {
        return std::wstring(sysDir);
    }
    return L"C:\\Windows\\System32";
}

std::wstring NativeSystemExe(const wchar_t* exeName) {
    std::wstring candidate = NativeSystemDir() + L"\\" + exeName;
    if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return candidate;
    }
    wchar_t sysDir[MAX_PATH] = {};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) > 0) {
        return std::wstring(sysDir) + L"\\" + exeName;
    }
    return std::wstring(L"C:\\Windows\\System32\\") + exeName;
}

std::wstring GetSetupApiDevLogPath() {
    wchar_t winDir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
        return std::wstring(winDir) + L"\\inf\\setupapi.dev.log";
    }
    return L"C:\\Windows\\inf\\setupapi.dev.log";
}

std::wstring NativeSystem32DisplayPath(const wchar_t* exeName) {
    // Task Scheduler & services run natively, so they need C:\Windows\System32\..., not Sysnative.
    wchar_t winDir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
        return std::wstring(winDir) + L"\\System32\\" + exeName;
    }
    return std::wstring(L"C:\\Windows\\System32\\") + exeName;
}

std::wstring NativeProgramFiles() {
    wchar_t buf[MAX_PATH] = {};
    if (Is64BitOS()) {
        if (GetEnvironmentVariableW(L"ProgramW6432", buf, MAX_PATH) > 0) {
            return std::wstring(buf);
        }
    }
    if (GetEnvironmentVariableW(L"ProgramFiles", buf, MAX_PATH) > 0) {
        return std::wstring(buf);
    }
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, SHGFP_TYPE_CURRENT, buf))) {
        return std::wstring(buf);
    }
    return L"C:\\Program Files";
}

std::wstring GetProgramDataVagDir() {
    wchar_t buf[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, SHGFP_TYPE_CURRENT, buf))) {
        return std::wstring(buf) + L"\\VirtualAeroGlass";
    }
    if (GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH) > 0) {
        return std::wstring(buf) + L"\\VirtualAeroGlass";
    }
    return L"C:\\ProgramData\\VirtualAeroGlass";
}

struct WindowsNTVersion {
    DWORD major = 0;
    DWORD minor = 0;
    DWORD build = 0;
    BYTE  productType = VER_NT_WORKSTATION;
    std::wstring versionString;
    std::wstring displayNameEn;
    std::wstring displayNameZh;
};

WindowsNTVersion GetWindowsNTVersion() {
    static const WindowsNTVersion cached = []() {
        WindowsNTVersion v;
        OSVERSIONINFOEXW osvx = {};
        osvx.dwOSVersionInfoSize = sizeof(osvx);
        bool got = false;
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (hNt) {
            typedef LONG(WINAPI* PFN_RtlGetVersionEx)(OSVERSIONINFOEXW*);
            auto fn = reinterpret_cast<PFN_RtlGetVersionEx>(GetProcAddress(hNt, "RtlGetVersion"));
            if (fn) {
                if (fn(&osvx) == 0) {
                    got = true;
                } else {
                    osvx.dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);
                    if (fn(&osvx) == 0) {
                        got = true;
                        osvx.wProductType = VER_NT_WORKSTATION;
                    }
                }
            }
        }
        if (!got) {
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
            osvx.dwOSVersionInfoSize = sizeof(osvx);
            if (!GetVersionExW(reinterpret_cast<OSVERSIONINFOW*>(&osvx))) {
                osvx.dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);
                GetVersionExW(reinterpret_cast<OSVERSIONINFOW*>(&osvx));
                osvx.wProductType = VER_NT_WORKSTATION;
            }
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
        }

        v.major = osvx.dwMajorVersion;
        v.minor = osvx.dwMinorVersion;
        v.build = osvx.dwBuildNumber;
        v.productType = osvx.wProductType ? osvx.wProductType : VER_NT_WORKSTATION;
        v.versionString = std::to_wstring(v.major) + L"." + std::to_wstring(v.minor);
        const bool isServer = (v.productType != VER_NT_WORKSTATION);
        if (v.major == 5 && v.minor == 0) {
            v.displayNameEn = isServer ? L"Windows 2000 Server" : L"Windows 2000";
        } else if (v.major == 5 && v.minor == 1) {
            v.displayNameEn = (v.build < 2600) ? L"Windows Whistler Preview" : L"Windows XP";
        } else if (v.major == 5 && v.minor == 2) {
            v.displayNameEn = isServer ? L"Windows Server 2003" : L"Windows XP x64";
        } else if (v.major == 6 && v.minor == 0) {
            if (v.build < 5000) v.displayNameEn = L"Windows Longhorn (Pre-Reset)";
            else if (v.build < 6000) v.displayNameEn = L"Windows Longhorn / Vista Preview";
            else v.displayNameEn = isServer ? L"Windows Server 2008" : L"Windows Vista";
        } else if (v.major == 6 && v.minor == 1) {
            if (v.build < 7600) v.displayNameEn = L"Windows 7 Preview";
            else v.displayNameEn = isServer ? L"Windows Server 2008 R2" : L"Windows 7";
        } else if (v.major == 6 && v.minor == 2) {
            if (v.build < 9200) v.displayNameEn = L"Windows 8 Preview";
            else v.displayNameEn = isServer ? L"Windows Server 2012" : L"Windows 8";
        } else if (v.major == 6 && v.minor == 3) {
            if (v.build < 9600) v.displayNameEn = L"Windows 8.1 Preview";
            else v.displayNameEn = isServer ? L"Windows Server 2012 R2" : L"Windows 8.1";
        } else if (v.major == 6 && v.minor == 4) {
            v.displayNameEn = L"Windows 10 Technical Preview (NT 6.4)";
        } else if (v.major == 10 && v.minor == 0) {
            if (v.build < 10240) {
                v.displayNameEn = L"Windows 10 Technical Preview";
            } else if (isServer) {
                if (v.build >= 26000) v.displayNameEn = L"Windows Server 2025";
                else if (v.build >= 20348) v.displayNameEn = L"Windows Server 2022";
                else if (v.build >= 17763) v.displayNameEn = L"Windows Server 2019";
                else v.displayNameEn = L"Windows Server 2016";
            } else {
                v.displayNameEn = (v.build >= 21996) ? L"Windows 11" : L"Windows 10";
            }
        } else {
            v.displayNameEn = L"Windows NT " + v.versionString + L" (Build " + std::to_wstring(v.build) + L")";
        }
        v.displayNameZh = v.displayNameEn;
        return v;
    }();
    return cached;
}

bool IsPreVistaKernel() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    return nt.major < 6 || (nt.major == 6 && nt.minor == 0 && nt.build < 5219);
}

bool IsWin7OrVista() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    // Vista RTM+ / Server 2008 (6.0 >= 6000) and Win7 / Server 2008 R2 (6.1) require legacy TLS 1.2 opt-in.
    return (nt.major == 6 && nt.minor == 0 && nt.build >= 6000) || (nt.major == 6 && nt.minor == 1);
}

bool FileExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring ResolveDriverInfPath(const std::wstring& isoRoot, const WindowsNTVersion& nt, bool is64) {
    // Continuous NT (major, minor, build) driver routing:
    //   Win7 / Server 2008 R2 (6.1)       -> drivers\viogpu3d{-x86}\viogpu3d.inf (zero regression)
    //   XPDM (5.x or Longhorn pre-reset 6.0 < 5000) -> drivers\xp-{x86,x64}\viogpu_xp.inf (only if present)
    //   WDDM 1.0 (Longhorn post-reset / Vista 6.0 >= 5000) -> drivers\vista-{x86,x64}\viogpu3d.inf (only if present)
    //   WDDM 1.2/1.3 (Win8.0 6.2 / Win8.1 6.3) -> drivers\wddm-win8-{x86,x64}\viogpu3d.inf (only if present)
    //   WDDM 2.0/2.2 (Win10/Win11 >= 10.0) -> drivers\wddm-modern-{x86,x64}\viogpu3d.inf (only if present)
    if (nt.major == 6 && nt.minor == 1) {
        return is64
            ? (isoRoot + L"\\drivers\\viogpu3d\\viogpu3d.inf")
            : (isoRoot + L"\\drivers\\viogpu3d-x86\\viogpu3d.inf");
    }
    if (nt.major < 6 || (nt.major == 6 && nt.minor == 0 && nt.build < 5000)) {
        std::wstring xpInf = isoRoot + (is64 ? L"\\drivers\\xp-x64\\viogpu_xp.inf" : L"\\drivers\\xp-x86\\viogpu_xp.inf");
        return FileExists(xpInf) ? xpInf : L"";
    }
    if (nt.major == 6 && nt.minor == 0) {
        std::wstring vistaInf = isoRoot + (is64 ? L"\\drivers\\vista-x64\\viogpu3d.inf" : L"\\drivers\\vista-x86\\viogpu3d.inf");
        return FileExists(vistaInf) ? vistaInf : L"";
    }
    if (nt.major >= 10) {
        std::wstring modernInf = isoRoot + (is64 ? L"\\drivers\\wddm-modern-x64\\viogpu3d.inf" : L"\\drivers\\wddm-modern-x86\\viogpu3d.inf");
        return FileExists(modernInf) ? modernInf : L"";
    }
    if (nt.major == 6 && nt.minor >= 2) {
        std::wstring win8Inf = isoRoot + (is64 ? L"\\drivers\\wddm-win8-x64\\viogpu3d.inf" : L"\\drivers\\wddm-win8-x86\\viogpu3d.inf");
        return FileExists(win8Inf) ? win8Inf : L"";
    }
    return L"";
}

std::wstring ResolveVioFsInfPath(const std::wstring& isoRoot, const WindowsNTVersion& nt, bool is64) {
    bool supported = (nt.major > 6) ||
                     (nt.major == 6 && nt.minor >= 2) ||
                     (nt.major == 6 && nt.minor == 1 && nt.build >= 7601);
    if (!supported) return L"";
    std::wstring rel;
    if (nt.major == 6 && nt.minor == 1) {
        rel = is64 ? L"\\drivers\\viofs-win7-x64\\viofs.inf" : L"\\drivers\\viofs-win7-x86\\viofs.inf";
    } else {
        rel = is64 ? L"\\drivers\\viofs-modern-x64\\viofs.inf" : L"\\drivers\\viofs-modern-x86\\viofs.inf";
    }
    std::wstring path = isoRoot + rel;
    return FileExists(path) ? path : L"";
}

std::wstring FindWinFspMsiPath(const std::wstring& isoRoot) {
    std::wstring pattern = isoRoot + L"\\redist\\winfsp-*.msi";
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return L"";
    std::wstring found;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            found = isoRoot + L"\\redist\\" + fd.cFileName;
            break;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return found;
}

bool ReadBinaryFile(const std::wstring& path, std::vector<uint8_t>& out, size_t maxBytes = 16 * 1024 * 1024) {
    out.clear();
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0 || (uint64_t)sz.QuadPart > maxBytes) {
        CloseHandle(hf);
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    DWORD readBytes = 0;
    BOOL ok = ReadFile(hf, out.data(), (DWORD)out.size(), &readBytes, nullptr);
    CloseHandle(hf);
    if (!ok || readBytes != out.size()) {
        out.clear();
        return false;
    }
    return true;
}

std::string ReadSmallUtf8File(const std::wstring& path, size_t maxBytes = 65536) {
    std::vector<uint8_t> raw;
    if (!ReadBinaryFile(path, raw, maxBytes)) return "";
    std::string s(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (s.size() >= 3 && (unsigned char)s[0] == 0xEF && (unsigned char)s[1] == 0xBB && (unsigned char)s[2] == 0xBF) {
        s.erase(0, 3);
    }
    return s;
}

bool WriteUtf8FileAtomic(const std::wstring& path, const std::string& content) {
    std::wstring tmpPath = path + L".tmp";
    HANDLE hf = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = (content.empty() ||
               (WriteFile(hf, content.data(), (DWORD)content.size(), &written, nullptr) && written == content.size()));
    CloseHandle(hf);
    if (!ok) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }
    if (!MoveFileExW(tmpPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmpPath.c_str());
        HANDLE hf2 = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf2 == INVALID_HANDLE_VALUE) return false;
        written = 0;
        ok = (content.empty() ||
              (WriteFile(hf2, content.data(), (DWORD)content.size(), &written, nullptr) && written == content.size()));
        CloseHandle(hf2);
        return ok != FALSE;
    }
    return true;
}

// ---------------- Registry, KB, Driver, WinSAT Detection ----------------

bool RegWriteDword(HKEY root, const wchar_t* subKey, const wchar_t* name, DWORD value, REGSAM extraSam = 0) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, subKey, 0, nullptr, 0, KEY_SET_VALUE | extraSam, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegSetValueExW(hk, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

bool RegWriteString(HKEY root, const wchar_t* subKey, const wchar_t* name, const std::wstring& value, REGSAM extraSam = 0) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, subKey, 0, nullptr, 0, KEY_SET_VALUE | extraSam, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegSetValueExW(hk, name, 0, REG_SZ,
                             reinterpret_cast<const BYTE*>(value.c_str()),
                             (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

bool SetTlsRebootPendingVolatile() {
    HKEY hParent = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VirtualAeroGlass", 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_CREATE_SUB_KEY | Native64RegFlag(),
                        nullptr, &hParent, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    HKEY hSession = nullptr;
    LONG rc = RegCreateKeyExW(hParent, L"Session", 0, nullptr,
                              REG_OPTION_VOLATILE, KEY_SET_VALUE | Native64RegFlag(),
                              nullptr, &hSession, nullptr);
    RegCloseKey(hParent);
    if (rc != ERROR_SUCCESS) return false;
    DWORD one = 1;
    rc = RegSetValueExW(hSession, L"TLSRebootPending", 0, REG_DWORD,
                        reinterpret_cast<const BYTE*>(&one), sizeof(one));
    RegCloseKey(hSession);
    return rc == ERROR_SUCCESS;
}

bool IsTls12RegistryEnabled() {
    HKEY hk = nullptr;
    bool schannelOk = false;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
                      0, KEY_READ | Native64RegFlag(), &hk) == ERROR_SUCCESS) {
        DWORD type = 0, enabled = 0, disabledByDef = 0, cb = sizeof(DWORD);
        bool hasEnabled = (RegQueryValueExW(hk, L"Enabled", nullptr, &type,
                                            reinterpret_cast<LPBYTE>(&enabled), &cb) == ERROR_SUCCESS &&
                           type == REG_DWORD);
        cb = sizeof(DWORD);
        bool hasDisabled = (RegQueryValueExW(hk, L"DisabledByDefault", nullptr, &type,
                                             reinterpret_cast<LPBYTE>(&disabledByDef), &cb) == ERROR_SUCCESS &&
                            type == REG_DWORD);
        RegCloseKey(hk);
        schannelOk = hasEnabled && (enabled == 1) && (!hasDisabled || disabledByDef == 0);
    }
    if (!schannelOk) return false;

    bool winHttpOk = false;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp",
                      0, KEY_READ | Native64RegFlag(), &hk) == ERROR_SUCCESS) {
        DWORD type = 0, proto = 0, cb = sizeof(DWORD);
        if (RegQueryValueExW(hk, L"DefaultSecureProtocols", nullptr, &type,
                             reinterpret_cast<LPBYTE>(&proto), &cb) == ERROR_SUCCESS &&
            type == REG_DWORD && (proto & 0x00000800u) != 0) {
            winHttpOk = true;
        }
        RegCloseKey(hk);
    }
    return winHttpOk;
}

bool GetFileQuadVersionAtPath(const std::wstring& path, uint16_t outVer[4]) {
    if (!outVer) return false;
    outVer[0] = outVer[1] = outVer[2] = outVer[3] = 0;
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (sz == 0 || sz > 2 * 1024 * 1024) return false;
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return false;
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &len) || !ffi || len < sizeof(VS_FIXEDFILEINFO)) {
        return false;
    }
    outVer[0] = HIWORD(ffi->dwFileVersionMS);
    outVer[1] = LOWORD(ffi->dwFileVersionMS);
    outVer[2] = HIWORD(ffi->dwFileVersionLS);
    outVer[3] = LOWORD(ffi->dwFileVersionLS);
    return true;
}

bool GetSystemFileQuadVersion(const wchar_t* leaf, uint16_t outVer[4]) {
    return GetFileQuadVersionAtPath(NativeSystemExe(leaf), outVer);
}

bool IsQuadVersionAtLeast(const uint16_t v[4], uint16_t a, uint16_t b, uint16_t c, uint16_t d) {
    const uint16_t target[4] = { a, b, c, d };
    for (int i = 0; i < 4; ++i) {
        if (v[i] < target[i]) return false;
        if (v[i] > target[i]) return true;
    }
    return true;
}

WORD GetWinHttpFileVersionRevision() {
    uint16_t ver[4] = {};
    if (!GetSystemFileQuadVersion(L"winhttp.dll", ver)) return 0;
    return ver[3];
}

// Strict CBS installed check: requires CurrentState == 0x70 (Installed, post-reboot active).
bool HasCbsPackageInstalled(const wchar_t* const* lowerNeedles, size_t count) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages",
                      0, KEY_READ | Native64RegFlag(), &hk) != ERROR_SUCCESS) {
        return false;
    }
    bool found = false;
    wchar_t name[512];
    for (DWORD idx = 0; !found; ++idx) {
        DWORD nameLen = 512;
        LONG rc = RegEnumKeyExW(hk, idx, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        std::wstring low(name, nameLen);
        for (auto& ch : low) ch = (wchar_t)towlower(ch);
        bool matched = false;
        for (size_t i = 0; i < count; ++i) {
            if (low.find(lowerNeedles[i]) != std::wstring::npos) {
                matched = true;
                break;
            }
        }
        if (!matched) continue;
        HKEY hPkg = nullptr;
        if (RegOpenKeyExW(hk, name, 0, KEY_READ | Native64RegFlag(), &hPkg) == ERROR_SUCCESS) {
            DWORD type = 0, state = 0, cb = sizeof(state);
            if (RegQueryValueExW(hPkg, L"CurrentState", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(&state), &cb) == ERROR_SUCCESS &&
                type == REG_DWORD && state == 0x70u) {
                found = true;
            }
            RegCloseKey(hPkg);
        }
    }
    RegCloseKey(hk);
    return found;
}

bool IsKB3140245Present() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (!(nt.major == 6 && nt.minor == 1)) return false;
    static const wchar_t* kNeedles[] = { L"kb3140245", L"kb3125574" };
    return HasCbsPackageInstalled(kNeedles, 2) || (GetWinHttpFileVersionRevision() >= 23375);
}

bool IsKB4019276Present() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (!(nt.major == 6 && nt.minor == 0)) return false;
    static const wchar_t* kNeedles[] = { L"kb4019276" };
    // KB4019276 updates schannel.dll (and ncrypt/bcrypt/crypt32/secur32) to >= 6.0.6002.24088
    // (24216 on client refresh) while leaving winhttp.dll at RTM 6.0.6002.18005.
    uint16_t schVer[4] = {};
    bool schOk = GetSystemFileQuadVersion(L"schannel.dll", schVer) &&
                 IsQuadVersionAtLeast(schVer, 6, 0, 6002, 24088);
    return HasCbsPackageInstalled(kNeedles, 1) || schOk;
}

bool IsKB4474419Present() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (nt.major > 6 || (nt.major == 6 && nt.minor >= 2)) return true;
    if (!(nt.major == 6 && nt.minor == 1 && nt.build == 7601)) return false;
    static const wchar_t* kNeedles[] = { L"kb4474419" };
    if (!HasCbsPackageInstalled(kNeedles, 1)) return false;
    // Official Microsoft KB4474419-v3 (x64 & x86) VS_FIXEDFILEINFO floors:
    // ci.dll = 6.1.7601.24158 (manifest 24384), wintrust.dll = 6.1.7601.24382 (RTM = 17514).
    uint16_t ciVer[4] = {}, wtVer[4] = {};
    return GetSystemFileQuadVersion(L"ci.dll", ciVer) &&
           IsQuadVersionAtLeast(ciVer, 6, 1, 7601, 24158) &&
           GetSystemFileQuadVersion(L"wintrust.dll", wtVer) &&
           IsQuadVersionAtLeast(wtVer, 6, 1, 7601, 24382);
}

using vag_driver_verify::BindingVerdict;
using vag_driver_verify::CompareQuadVersion;
using vag_driver_verify::DecodeInfBytesToWide;
using vag_driver_verify::DeviceEvalResult;
using vag_driver_verify::EvaluateVirtioGpuDevice;
using vag_driver_verify::IsVioGpu3dBoundDevice;
using vag_driver_verify::ParseDriverVersionFromInfText;
using vag_driver_verify::ParseQuadVersion;
using vag_driver_verify::QuadVersion;
using vag_driver_verify::VirtioGpuDeviceInfo;

std::wstring ParseDriverVersionFromInf(const std::wstring& infPath) {
    std::vector<uint8_t> raw;
    if (!ReadBinaryFile(infPath, raw, 2 * 1024 * 1024) || raw.empty()) return L"";
    return ParseDriverVersionFromInfText(DecodeInfBytesToWide(raw));
}

std::wstring ReadRegStringValue(HKEY k, const wchar_t* name) {
    DWORD type = 0, bytes = 0;
    if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t) || bytes > 8192) {
        return L"";
    }
    std::wstring buf(bytes / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(k, name, nullptr, &type, reinterpret_cast<LPBYTE>(&buf[0]), &bytes) != ERROR_SUCCESS) {
        return L"";
    }
    size_t nul = buf.find(L'\0');
    if (nul != std::wstring::npos) buf.resize(nul);
    return buf;
}

std::wstring GetDevRegistryStringProperty(HDEVINFO hDevInfo, SP_DEVINFO_DATA* devData, DWORD prop) {
    DWORD regType = 0, needed = 0;
    SetupDiGetDeviceRegistryPropertyW(hDevInfo, devData, prop, &regType, nullptr, 0, &needed);
    if (needed < sizeof(wchar_t) || needed > 16384) return L"";
    std::vector<BYTE> buf(needed + sizeof(wchar_t), 0);
    if (!SetupDiGetDeviceRegistryPropertyW(hDevInfo, devData, prop, &regType, buf.data(), needed, &needed)) {
        return L"";
    }
    return std::wstring(reinterpret_cast<const wchar_t*>(buf.data()));
}

std::vector<std::wstring> GetDevRegistryMultiSzProperty(HDEVINFO hDevInfo, SP_DEVINFO_DATA* devData, DWORD prop) {
    std::vector<std::wstring> out;
    DWORD regType = 0, needed = 0;
    SetupDiGetDeviceRegistryPropertyW(hDevInfo, devData, prop, &regType, nullptr, 0, &needed);
    if (needed < sizeof(wchar_t) || needed > 65536) return out;
    std::vector<BYTE> buf(needed + 2 * sizeof(wchar_t), 0);
    if (!SetupDiGetDeviceRegistryPropertyW(hDevInfo, devData, prop, &regType, buf.data(), needed, &needed)) {
        return out;
    }
    const wchar_t* p = reinterpret_cast<const wchar_t*>(buf.data());
    while (*p) {
        out.emplace_back(p);
        p += wcslen(p) + 1;
    }
    return out;
}

std::vector<VirtioGpuDeviceInfo> InspectVirtioGpuDevices() {
    std::vector<VirtioGpuDeviceInfo> result;
    HDEVINFO hDevInfo = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (hDevInfo == INVALID_HANDLE_VALUE) {
        return result;
    }
    SP_DEVINFO_DATA devData = {};
    devData.cbSize = sizeof(devData);
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(hDevInfo, idx, &devData); ++idx) {
        wchar_t instBuf[512] = {};
        std::wstring instId;
        if (SetupDiGetDeviceInstanceIdW(hDevInfo, &devData, instBuf, 512, nullptr)) {
            instId = instBuf;
        }
        bool matched = ContainsInsensitive(instId, L"ven_1af4&dev_1050");
        if (!matched) {
            auto hwIds = GetDevRegistryMultiSzProperty(hDevInfo, &devData, SPDRP_HARDWAREID);
            for (const auto& id : hwIds) {
                if (ContainsInsensitive(id, L"ven_1af4&dev_1050")) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) continue;

        VirtioGpuDeviceInfo info;
        info.instanceId = instId;
        info.service = GetDevRegistryStringProperty(hDevInfo, &devData, SPDRP_SERVICE);
        info.driverKey = GetDevRegistryStringProperty(hDevInfo, &devData, SPDRP_DRIVER);

        if ((info.service.empty() || info.driverKey.empty()) && !info.instanceId.empty()) {
            HKEY hEnum = nullptr;
            std::wstring enumPath = L"SYSTEM\\CurrentControlSet\\Enum\\" + info.instanceId;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enumPath.c_str(), 0, KEY_READ | Native64RegFlag(), &hEnum) == ERROR_SUCCESS) {
                if (info.service.empty()) info.service = ReadRegStringValue(hEnum, L"Service");
                if (info.driverKey.empty()) info.driverKey = ReadRegStringValue(hEnum, L"Driver");
                RegCloseKey(hEnum);
            }
        }

        if (!info.driverKey.empty()) {
            HKEY hClass = nullptr;
            std::wstring classPath = L"SYSTEM\\CurrentControlSet\\Control\\Class\\" + info.driverKey;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, classPath.c_str(), 0, KEY_READ | Native64RegFlag(), &hClass) == ERROR_SUCCESS) {
                info.infPath = ReadRegStringValue(hClass, L"InfPath");
                info.infSection = ReadRegStringValue(hClass, L"InfSection");
                info.driverVersion = ReadRegStringValue(hClass, L"DriverVersion");
                info.matchingDeviceId = ReadRegStringValue(hClass, L"MatchingDeviceId");
                RegCloseKey(hClass);
            }
        }

        ULONG status = 0, problem = 0;
        CONFIGRET cr = CM_Get_DevNode_Status(&status, &problem, devData.DevInst, 0);
        info.devNodeStatus = static_cast<uint32_t>(status);
        info.problemNumber = static_cast<uint32_t>(problem);
        info.hasStatus = (cr == CR_SUCCESS);
        result.push_back(std::move(info));
    }
    SetupDiDestroyDeviceInfoList(hDevInfo);
    return result;
}

std::wstring FindStagedVioGpu3dVersion(bool is64, const QuadVersion& minVer) {
    std::wstring repoDir = NativeSystemDir() + L"\\DriverStore\\FileRepository";
    // Win7+ uses viogpu3d.inf_amd64_* / viogpu3d.inf_x86_*; Vista uses viogpu3d.inf_<hash>.
    const wchar_t* patterns[] = {
        is64 ? L"\\viogpu3d.inf_amd64_*" : L"\\viogpu3d.inf_x86_*",
        L"\\viogpu3d.inf_*",
    };
    const wchar_t* oppositeArch = is64 ? L"_x86_" : L"_amd64_";

    QuadVersion bestQuad;
    std::wstring bestStr;
    for (const wchar_t* suffix : patterns) {
        std::wstring pattern = repoDir + suffix;
        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) continue;

        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring dirName(fd.cFileName);
            if (ContainsInsensitive(dirName, oppositeArch)) continue;
            std::wstring pkgDir = repoDir + L"\\" + dirName;
            std::wstring infFile = pkgDir + L"\\viogpu3d.inf";
            std::wstring catFile = pkgDir + L"\\viogpu3d.cat";
            if (!FileExists(infFile) || !FileExists(catFile)) continue;
            std::wstring verStr = ParseDriverVersionFromInf(infFile);
            QuadVersion q = ParseQuadVersion(verStr);
            if (!q.valid) continue;
            if (!bestQuad.valid || CompareQuadVersion(q, bestQuad) > 0) {
                bestQuad = q;
                bestStr = verStr;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    if (!bestQuad.valid) return L"";
    if (minVer.valid && CompareQuadVersion(bestQuad, minVer) < 0) return L"";
    return bestStr;
}

std::wstring ReadInstalledDisplayDriverVersion() {
    auto devices = InspectVirtioGpuDevices();
    for (const auto& d : devices) {
        if (IsVioGpu3dBoundDevice(d)) {
            return d.driverVersion;
        }
    }
    return L"";
}

bool HasExistingWinSatFormalAssessment() {
    wchar_t winDir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) == 0) return false;
    // Windows 7+ writes "*Formal.Assessment*.xml"; Windows Vista writes "*Assessment (Formal)*.xml".
    const wchar_t* patterns[] = {
        L"\\Performance\\WinSAT\\DataStore\\*Formal.Assessment*.xml",
        L"\\Performance\\WinSAT\\DataStore\\*Assessment (Formal)*.xml",
    };
    for (const wchar_t* suffix : patterns) {
        std::wstring pattern = std::wstring(winDir) + suffix;
        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            FindClose(hFind);
            return true;
        }
    }
    return false;
}

bool IsTestSigningActiveThisBoot() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control",
                      0, KEY_READ | Native64RegFlag(), &hk) != ERROR_SUCCESS) {
        return false;
    }
    wchar_t buf[1024] = {};
    DWORD type = 0, cb = sizeof(buf) - sizeof(wchar_t);
    bool active = false;
    if (RegQueryValueExW(hk, L"SystemStartOptions", nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        active = ContainsInsensitive(buf, L"TESTSIGNING");
    }
    RegCloseKey(hk);
    return active;
}

// ---------------- CryptoAPI Certificate Helpers ----------------

bool AddDerOrPemCertToStore(HCERTSTORE hStore, const std::vector<uint8_t>& raw) {
    if (raw.empty()) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    if (CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                         raw.data(), (DWORD)raw.size(),
                                         CERT_STORE_ADD_REPLACE_EXISTING, nullptr)) {
        return true;
    }
    DWORD derErr = GetLastError();
    size_t offset = 0;
    if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        offset = 3;
    }
    const char* pemPtr = reinterpret_cast<const char*>(raw.data() + offset);
    DWORD pemLen = (DWORD)(raw.size() - offset);
    DWORD derSize = 0;
    if (pemLen == 0 ||
        !CryptStringToBinaryA(pemPtr, pemLen, CRYPT_STRING_BASE64HEADER, nullptr, &derSize, nullptr, nullptr) ||
        derSize == 0) {
        SetLastError(derErr);
        return false;
    }
    std::vector<uint8_t> der(derSize);
    if (!CryptStringToBinaryA(pemPtr, pemLen, CRYPT_STRING_BASE64HEADER, der.data(), &derSize, nullptr, nullptr)) {
        return false;
    }
    return CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                            der.data(), derSize,
                                            CERT_STORE_ADD_REPLACE_EXISTING, nullptr) != FALSE;
}

std::vector<std::wstring> CollectCerFilesInDir(const std::wstring& dir) {
    std::vector<std::wstring> files;
    if (!DirExists(dir)) return files;
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((dir + L"\\*.cer").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return files;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        files.push_back(dir + L"\\" + fd.cFileName);
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    std::sort(files.begin(), files.end());
    return files;
}

std::wstring PathFileNameOnly(const std::wstring& path) {
    size_t sl = path.find_last_of(L"\\/");
    return (sl == std::wstring::npos) ? path : path.substr(sl + 1);
}

bool ImportSingleCertToLocalMachineStore(const std::wstring& certPath, const wchar_t* storeName, DWORD& outErr) {
    outErr = ERROR_SUCCESS;
    std::vector<uint8_t> bytes;
    if (!ReadBinaryFile(certPath, bytes)) {
        outErr = GetLastError();
        return false;
    }
    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                      CERT_SYSTEM_STORE_LOCAL_MACHINE, storeName);
    if (!hStore) {
        outErr = GetLastError();
        return false;
    }
    bool ok = AddDerOrPemCertToStore(hStore, bytes);
    if (!ok) outErr = GetLastError();
    CertCloseStore(hStore, 0);
    return ok;
}

bool ImportRootCertsDirectory(const std::wstring& certsDir, int& outImported, int& outFailed, std::wstring& outErr) {
    outImported = 0;
    outFailed = 0;
    if (!DirExists(certsDir)) return true;

    HCERTSTORE hRoot = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
    if (!hRoot) {
        outErr = L"Failed to open LocalMachine\\ROOT certificate store (error " + std::to_wstring(GetLastError()) + L")";
        return false;
    }

    std::wstring sstPath = certsDir + L"\\roots.sst";
    if (FileExists(sstPath)) {
        std::vector<uint8_t> sstBytes;
        if (ReadBinaryFile(sstPath, sstBytes)) {
            CRYPT_DATA_BLOB blob = {};
            blob.cbData = (DWORD)sstBytes.size();
            blob.pbData = sstBytes.data();
            HCERTSTORE hSrc = CertOpenStore(CERT_STORE_PROV_SERIALIZED,
                                            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                            0, CERT_STORE_READONLY_FLAG, &blob);
            if (hSrc) {
                PCCERT_CONTEXT ctx = nullptr;
                while ((ctx = CertEnumCertificatesInStore(hSrc, ctx)) != nullptr) {
                    if (CertAddCertificateContextToStore(hRoot, ctx, CERT_STORE_ADD_REPLACE_EXISTING, nullptr)) {
                        outImported++;
                    } else {
                        outFailed++;
                    }
                }
                CertCloseStore(hSrc, 0);
            } else {
                outFailed++;
            }
        } else {
            outFailed++;
        }
    }

    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((certsDir + L"\\*").c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring name(fd.cFileName);
            size_t dot = name.rfind(L'.');
            if (dot == std::wstring::npos) continue;
            std::wstring ext = name.substr(dot);
            for (auto& ch : ext) ch = (wchar_t)towlower(ch);
            if (ext != L".cer" && ext != L".crt") continue;
            std::vector<uint8_t> bytes;
            if (ReadBinaryFile(certsDir + L"\\" + name, bytes) && AddDerOrPemCertToStore(hRoot, bytes)) {
                outImported++;
            } else {
                outFailed++;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    CertCloseStore(hRoot, 0);
    return true;
}

// ---------------- Process & Service Helpers ----------------

bool RunHiddenCaptureOutput(const std::wstring& cmdLine, DWORD timeoutMs, DWORD& outExitCode, std::wstring& outText) {
    outExitCode = 1;
    outText.clear();

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        return false;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.hStdInput = INVALID_HANDLE_VALUE;

    PROCESS_INFORMATION pi = {};
    std::wstring mutableCmd = cmdLine;
    BOOL created = CreateProcessW(nullptr, &mutableCmd[0], nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hWrite);
    if (!created) {
        CloseHandle(hRead);
        return false;
    }

    std::string rawOut;
    char buf[4096];
    DWORD readBytes = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &readBytes, nullptr) && readBytes > 0) {
        if (rawOut.size() < 262144) {
            rawOut.append(buf, readBytes);
        }
    }
    CloseHandle(hRead);

    DWORD waitRc = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (waitRc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &outExitCode);
    } else {
        TerminateProcess(pi.hProcess, 1);
        outExitCode = WAIT_TIMEOUT;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    outText = ConsoleBytesToWide(rawOut);
    return waitRc == WAIT_OBJECT_0;
}

void TerminateRunningProcessesByName(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    std::vector<HANDLE> procs;
    DWORD selfPid = GetCurrentProcessId();
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID != selfPid && _wcsicmp(pe.szExeFile, exeName) == 0) {
                HANDLE hProc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                if (hProc) {
                    TerminateProcess(hProc, 0);
                    procs.push_back(hProc);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    for (HANDLE h : procs) {
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
    if (!procs.empty()) {
        Sleep(200);
    }
}

bool EnablePrivilegeByName(const wchar_t* privName) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    LUID luid = {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, privName, &luid)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        ok = (GetLastError() == ERROR_SUCCESS);
    }
    CloseHandle(tok);
    return ok;
}

bool TriggerWindowsRestart() {
    EnablePrivilegeByName(SE_SHUTDOWN_NAME);
    if (InitiateSystemShutdownExW(
            nullptr, nullptr, 1, FALSE, TRUE,
            SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_INSTALLATION | SHTDN_REASON_FLAG_PLANNED)) {
        return true;
    }
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    std::wstring cmd = L"\"" + NativeSystemExe(L"shutdown.exe") + L"\" /r /t 1";
    if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }
    return false;
}

// ---------------- Installer State & Metadata ----------------

struct IsoMetadata {
    std::wstring driverPackage;
    std::wstring driverVersion;
    std::wstring agentVersion;
    std::wstring rootCertBundleVersion;
    int rootCertCount = 0;
};

struct InstallOptions {
    bool quiet = false;
    bool noRestart = false;
    bool enableTlsFix = true;
    bool scheduleWinSat = true;
    bool noDriver = false;
    bool enableDevHarness = false;
};

struct InstallOutcome {
    bool succeeded = false;
    bool needsReboot = false;
    bool tlsApplied = false;
    bool tlsSkippedOs = false;
    bool kb3140245Present = false;
    bool kb4019276Present = false;
    bool winSatScheduled = false;
    bool driverSkipped = false;
    bool driverStagedOnly = false;
    bool virtioFsInstalled = false;
    bool virtioFsMissingKb4474419 = false;
    int certsImported = 0;
    int certsFailed = 0;
    std::wstring verifiedDriverVersion;
    std::wstring errorMessage;
    std::wstring logFilePath;
};

enum class WizardPage {
    Welcome,
    Installing,
    Complete,
};

HANDLE g_installerMutex = nullptr;
std::wstring g_isoRoot;
IsoMetadata g_isoMeta;
std::wstring g_installedDriverVer;
bool g_installedAgentPresent = false;
bool g_isUpgrade = false;
bool g_hasWinSatFormal = false;
InstallOptions g_opts;
InstallOutcome g_outcome;

std::mutex g_logMutex;
HANDLE g_logFile = INVALID_HANDLE_VALUE;
HWND g_mainHwnd = nullptr;
WizardPage g_page = WizardPage::Welcome;
int g_dpi = 96;

HFONT g_fontNormal = nullptr;
HFONT g_fontTitle = nullptr;
HFONT g_fontSmall = nullptr;
HFONT g_fontLog = nullptr;
HICON g_iconBig = nullptr;
HICON g_iconSmall = nullptr;
HBRUSH g_whiteBrush = nullptr;

HWND g_lblHeaderTitle = nullptr;
HWND g_lblHeaderSub = nullptr;
HWND g_lblIntro = nullptr;
HWND g_lblComponents = nullptr;
HWND g_chkTls = nullptr;
HWND g_lblTlsNote = nullptr;
HWND g_chkWinSat = nullptr;
HWND g_lblWinSatNote = nullptr;
HWND g_lblWinFspNotice = nullptr;
HWND g_lblStep = nullptr;
HWND g_progress = nullptr;
HWND g_editLog = nullptr;
HWND g_lblDoneTitle = nullptr;
HWND g_editSummary = nullptr;
HWND g_chkReboot = nullptr;
HWND g_btnPrimary = nullptr;
HWND g_btnSecondary = nullptr;

int S(int px) {
    return MulDiv(px, g_dpi, 96);
}

void OpenInstallLog() {
    std::lock_guard<std::mutex> lock(g_logMutex);
    std::wstring dir = GetProgramDataVagDir();
    SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    g_outcome.logFilePath = dir + L"\\install.log";
    if (g_logFile != INVALID_HANDLE_VALUE) {
        CloseHandle(g_logFile);
        g_logFile = INVALID_HANDLE_VALUE;
    }
    g_logFile = CreateFileW(g_outcome.logFilePath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_logFile != INVALID_HANDLE_VALUE) {
        // Write UTF-8 BOM for Notepad compatibility on Windows 7
        const BYTE bom[3] = {0xEF, 0xBB, 0xBF};
        DWORD w = 0;
        WriteFile(g_logFile, bom, 3, &w, nullptr);
    }
}

void CloseInstallLog() {
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (g_logFile != INVALID_HANDLE_VALUE) {
        CloseHandle(g_logFile);
        g_logFile = INVALID_HANDLE_VALUE;
    }
}

void LogLine(const std::wstring& msg) {
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        if (g_logFile != INVALID_HANDLE_VALUE) {
            std::string utf8 = WideToUtf8(msg) + "\r\n";
            DWORD written = 0;
            WriteFile(g_logFile, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
            FlushFileBuffers(g_logFile);
        }
    }
    if (g_mainHwnd) {
        auto* copy = new std::wstring(msg);
        if (!PostMessageW(g_mainHwnd, WM_APP_LOG_LINE, 0, reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    }
}

void LogMultilineOutput(const std::wstring& prefix, const std::wstring& text) {
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find(L'\n', start);
        std::wstring line = (nl == std::wstring::npos) ? text.substr(start) : text.substr(start, nl - start);
        line = TrimWide(line);
        if (!line.empty()) {
            LogLine(prefix + line);
        }
        if (nl == std::wstring::npos) break;
        start = nl + 1;
    }
}

void ReportProgress(int pct, const std::wstring& stepText) {
    LogLine(L"[" + std::to_wstring(pct) + L"%] " + stepText);
    if (g_mainHwnd) {
        auto* copy = new std::wstring(stepText);
        if (!PostMessageW(g_mainHwnd, WM_APP_PROGRESS, (WPARAM)pct, reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    }
}

void LogSetupApiDevLogTail() {
    std::wstring logPath = GetSetupApiDevLogPath();
    HANDLE hf = CreateFileW(logPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        LogLine(L"  [setupapi.dev.log] Unable to open " + logPath);
        return;
    }
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0) {
        CloseHandle(hf);
        return;
    }
    const LONGLONG kMaxTail = 65536;
    if (sz.QuadPart > kMaxTail) {
        LARGE_INTEGER seekPos = {};
        seekPos.QuadPart = sz.QuadPart - kMaxTail;
        SetFilePointerEx(hf, seekPos, nullptr, FILE_BEGIN);
    }
    DWORD toRead = (DWORD)((sz.QuadPart > kMaxTail) ? kMaxTail : sz.QuadPart);
    std::string raw(toRead, '\0');
    DWORD got = 0;
    BOOL ok = ReadFile(hf, &raw[0], toRead, &got, nullptr);
    CloseHandle(hf);
    if (!ok || got == 0) return;
    raw.resize(got);

    int wlen = MultiByteToWideChar(CP_ACP, 0, raw.data(), (int)raw.size(), nullptr, 0);
    if (wlen <= 0) return;
    std::wstring wide((size_t)wlen, L'\0');
    MultiByteToWideChar(CP_ACP, 0, raw.data(), (int)raw.size(), &wide[0], wlen);

    std::vector<std::wstring> lines;
    size_t pos = 0;
    while (pos < wide.size()) {
        size_t nl = wide.find(L'\n', pos);
        std::wstring line = TrimWide(nl == std::wstring::npos ? wide.substr(pos) : wide.substr(pos, nl - pos));
        if (!line.empty()) lines.push_back(std::move(line));
        if (nl == std::wstring::npos) break;
        pos = nl + 1;
    }
    if (lines.empty()) return;

    // Focus on the last 3 SetupAPI sections (pnputil -i -a writes SetupImportDriverPackage + Device Install)
    // within the last ~200 lines to avoid stale historical errors.
    size_t minIdx = (lines.size() > 200) ? (lines.size() - 200) : 0;
    size_t startIdx = minIdx;
    int sectionsFound = 0;
    for (size_t i = lines.size(); i > minIdx; --i) {
        if (StartsWithInsensitive(lines[i - 1], L">>>  [")) {
            startIdx = i - 1;
            if (++sectionsFound >= 3) break;
        }
    }

    LogLine(L"  --- Recent setupapi.dev.log diagnostics (" + logPath + L") ---");
    int emitted = 0;
    for (size_t i = startIdx; i < lines.size() && emitted < 45; ++i) {
        const std::wstring& ln = lines[i];
        bool interesting =
            StartsWithInsensitive(ln, L">>>") ||
            StartsWithInsensitive(ln, L"<<<") ||
            ContainsInsensitive(ln, L"!!!") ||
            ContainsInsensitive(ln, L"0x800") ||
            ContainsInsensitive(ln, L"0xe00") ||
            ContainsInsensitive(ln, L"signer score") ||
            ContainsInsensitive(ln, L"failure(") ||
            ContainsInsensitive(ln, L"verifying") ||
            ContainsInsensitive(ln, L"catalog") ||
            ContainsInsensitive(ln, L"viogpu3d");
        if (interesting) {
            LogLine(L"  [setupapi.dev.log] " + ln);
            ++emitted;
        }
    }
}

void LoadIsoMetadata() {
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0) {
        std::wstring p(exePath);
        size_t sl = p.rfind(L'\\');
        g_isoRoot = (sl == std::wstring::npos) ? L"." : p.substr(0, sl);
    } else {
        g_isoRoot = L".";
    }

    std::wstring drvVerX64;
    std::wstring drvVerX86;
    std::string raw = ReadSmallUtf8File(g_isoRoot + L"\\VERSION.txt", 16384);
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        std::string line = (nl == std::string::npos) ? raw.substr(pos) : raw.substr(pos, nl - pos);
        size_t eq = line.find('=');
        if (eq != std::string::npos) {
            std::string k = TrimAscii(line.substr(0, eq));
            std::string v = TrimAscii(line.substr(eq + 1));
            if (k == "DriverPackage") g_isoMeta.driverPackage = Utf8ToWide(v);
            else if (k == "DriverVer") {
                size_t comma = v.find(',');
                std::string dotted = (comma != std::string::npos) ? TrimAscii(v.substr(comma + 1)) : v;
                drvVerX64 = Utf8ToWide(dotted);
            } else if (k == "DriverVerX86") {
                size_t comma = v.find(',');
                std::string dotted = (comma != std::string::npos) ? TrimAscii(v.substr(comma + 1)) : v;
                drvVerX86 = Utf8ToWide(dotted);
            } else if (k == "AgentVersion") {
                g_isoMeta.agentVersion = Utf8ToWide(v);
            } else if (k == "RootCertBundleVersion") {
                g_isoMeta.rootCertBundleVersion = Utf8ToWide(v);
            } else if (k == "RootCertCount") {
                g_isoMeta.rootCertCount = std::atoi(v.c_str());
            }
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }

    WindowsNTVersion ntMeta = GetWindowsNTVersion();
    std::wstring selectedInf = ResolveDriverInfPath(g_isoRoot, ntMeta, Is64BitOS());
    std::wstring infVer = selectedInf.empty() ? L"" : ParseDriverVersionFromInf(selectedInf);
    if (!infVer.empty()) {
        g_isoMeta.driverVersion = infVer;
    } else if (!selectedInf.empty()) {
        g_isoMeta.driverVersion = (!Is64BitOS() && !drvVerX86.empty()) ? drvVerX86 : drvVerX64;
    } else {
        g_isoMeta.driverVersion.clear();
    }
    if (g_isoMeta.agentVersion.empty()) g_isoMeta.agentVersion = L"1.4";

    g_installedDriverVer = ReadInstalledDisplayDriverVersion();
    g_installedAgentPresent = FileExists(NativeProgramFiles() + L"\\Virtual Aero Glass\\vag-agent.exe");
    g_isUpgrade = !g_installedDriverVer.empty() || g_installedAgentPresent;
    g_hasWinSatFormal = HasExistingWinSatFormalAssessment();
}

// ---------------- Native Task Scheduler 2.0 Registration ----------------

bool ConfigureBatterySafeSettings(ITaskDefinition* td, const wchar_t* execLimit, TASK_INSTANCES_POLICY instancesPolicy) {
    ComPtr<ITaskSettings> settings;
    if (FAILED(td->get_Settings(settings.Put())) || !settings) return false;
    settings->put_Enabled(VARIANT_TRUE);
    settings->put_AllowDemandStart(VARIANT_TRUE);
    settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
    settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
    settings->put_MultipleInstances(instancesPolicy);
    if (execLimit) {
        settings->put_ExecutionTimeLimit(Bstr(execLimit).Get());
    }
    return true;
}

bool AddExecAction(ITaskDefinition* td, const std::wstring& exePath, const std::wstring& args) {
    ComPtr<IActionCollection> actions;
    if (FAILED(td->get_Actions(actions.Put())) || !actions) return false;
    ComPtr<IAction> action;
    if (FAILED(actions->Create(TASK_ACTION_EXEC, action.Put())) || !action) return false;
    ComPtr<IExecAction> execAction;
    if (FAILED(action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(execAction.Put()))) || !execAction) return false;
    if (FAILED(execAction->put_Path(Bstr(exePath).Get()))) return false;
    if (!args.empty()) {
        if (FAILED(execAction->put_Arguments(Bstr(args).Get()))) return false;
    }
    return true;
}

bool AddLogonTrigger(ITaskDefinition* td) {
    ComPtr<ITriggerCollection> triggers;
    if (FAILED(td->get_Triggers(triggers.Put())) || !triggers) return false;
    ComPtr<ITrigger> trigger;
    if (FAILED(triggers->Create(TASK_TRIGGER_LOGON, trigger.Put())) || !trigger) return false;
    ComPtr<ILogonTrigger> logonTrig;
    if (SUCCEEDED(trigger->QueryInterface(IID_ILogonTrigger, reinterpret_cast<void**>(logonTrig.Put()))) && logonTrig) {
        logonTrig->put_Enabled(VARIANT_TRUE);
    } else {
        trigger->put_Enabled(VARIANT_TRUE);
    }
    return true;
}

bool RegisterSystemOnDemandTask(ITaskService* svc, ITaskFolder* rootFolder,
                                const wchar_t* taskName, const std::wstring& exePath,
                                const std::wstring& args, const wchar_t* timeLimit) {
    ComPtr<ITaskDefinition> td;
    if (FAILED(svc->NewTask(0, td.Put())) || !td) return false;

    ComPtr<IRegistrationInfo> regInfo;
    if (SUCCEEDED(td->get_RegistrationInfo(regInfo.Put())) && regInfo) {
        regInfo->put_Author(Bstr(L"Virtual Aero Glass").Get());
    }

    ComPtr<IPrincipal> principal;
    if (FAILED(td->get_Principal(principal.Put())) || !principal) return false;
    principal->put_UserId(Bstr(L"S-1-5-18").Get());
    principal->put_LogonType(TASK_LOGON_SERVICE_ACCOUNT);
    principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);

    if (!ConfigureBatterySafeSettings(td.Get(), timeLimit, TASK_INSTANCES_PARALLEL)) return false;
    if (!AddExecAction(td.Get(), exePath, args)) return false;

    static const wchar_t* kSddl = L"D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)";
    ComPtr<IRegisteredTask> regTask;
    HRESULT hr = rootFolder->RegisterTaskDefinition(
        Bstr(taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
        Var(L"S-1-5-18").Get(), Var().Get(),
        TASK_LOGON_SERVICE_ACCOUNT, Var(kSddl).Get(), regTask.Put());
    if (FAILED(hr)) {
        hr = rootFolder->RegisterTaskDefinition(
            Bstr(taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
            Var(L"S-1-5-18").Get(), Var().Get(),
            TASK_LOGON_SERVICE_ACCOUNT, Var().Get(), regTask.Put());
        if (SUCCEEDED(hr) && regTask) {
            regTask->SetSecurityDescriptor(Bstr(kSddl).Get(), 0);
        }
    }
    return SUCCEEDED(hr);
}

std::wstring CurrentProcessUserSidString() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return L"";
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    std::wstring sidStr;
    if (needed > 0 && needed < 65536) {
        std::vector<uint8_t> buf(needed);
        if (GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
            auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
            LPWSTR rawSid = nullptr;
            if (tu && tu->User.Sid && ConvertSidToStringSidW(tu->User.Sid, &rawSid) && rawSid) {
                sidStr = rawSid;
                LocalFree(rawSid);
            }
        }
    }
    CloseHandle(tok);
    return sidStr;
}

bool RegisterLogonTask(ITaskService* svc, ITaskFolder* rootFolder,
                       const wchar_t* taskName, const std::wstring& exePath,
                       const std::wstring& args, TASK_RUNLEVEL_TYPE runLevel,
                       const wchar_t* timeLimit, bool allInteractiveUsers) {
    ComPtr<ITaskDefinition> td;
    if (FAILED(svc->NewTask(0, td.Put())) || !td) return false;

    ComPtr<IRegistrationInfo> regInfo;
    if (SUCCEEDED(td->get_RegistrationInfo(regInfo.Put())) && regInfo) {
        regInfo->put_Author(Bstr(L"Virtual Aero Glass").Get());
    }

    if (!AddLogonTrigger(td.Get())) return false;
    if (!ConfigureBatterySafeSettings(td.Get(), timeLimit, TASK_INSTANCES_IGNORE_NEW)) return false;
    if (!AddExecAction(td.Get(), exePath, args)) return false;

    ComPtr<IPrincipal> principal;
    if (FAILED(td->get_Principal(principal.Put())) || !principal) return false;
    principal->put_RunLevel(runLevel);

    ComPtr<IRegisteredTask> regTask;
    HRESULT hr = E_FAIL;
    if (allInteractiveUsers) {
        const wchar_t* groupSid = (runLevel == TASK_RUNLEVEL_HIGHEST) ? L"S-1-5-32-544" : L"S-1-5-4";
        principal->put_GroupId(Bstr(groupSid).Get());
        principal->put_LogonType(TASK_LOGON_GROUP);
        hr = rootFolder->RegisterTaskDefinition(
            Bstr(taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
            Var(groupSid).Get(), Var().Get(),
            TASK_LOGON_GROUP, Var().Get(), regTask.Put());
    }
    if (FAILED(hr)) {
        // Fallback or per-user interactive token registration using current user's SID
        std::wstring userSid = CurrentProcessUserSidString();
        principal->put_GroupId(nullptr);
        if (!userSid.empty()) {
            principal->put_UserId(Bstr(userSid).Get());
        }
        principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
        Var userVar;
        if (!userSid.empty()) userVar.Set(userSid);
        hr = rootFolder->RegisterTaskDefinition(
            Bstr(taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
            userVar.Get(), Var().Get(),
            TASK_LOGON_INTERACTIVE_TOKEN, Var().Get(), regTask.Put());
    }
    return SUCCEEDED(hr);
}

bool ConfigureWebClientService() {
    REGSAM view64 = Native64RegFlag();
    RegWriteDword(HKEY_LOCAL_MACHINE,
                  L"SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters",
                  L"BasicAuthLevel", 2, view64);
    RegWriteDword(HKEY_LOCAL_MACHINE,
                  L"SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters",
                  L"FileSizeLimitInBytes", 0xFFFFFFFFu, view64);
    RegWriteDword(HKEY_LOCAL_MACHINE,
                  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                  L"EnableLinkedConnections", 1, view64);

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"WebClient",
                                 SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_START);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                         nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);

    SERVICE_STATUS ss = {};
    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        for (int i = 0; i < 30; ++i) {
            Sleep(200);
            if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) break;
        }
    }
    if (StartServiceW(svc, 0, nullptr)) {
        for (int i = 0; i < 30; ++i) {
            Sleep(200);
            if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_RUNNING) break;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

bool RegisterPreLogonDpiService(const std::wstring& agentExePath) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) return false;
    std::wstring binPath = L"\"" + agentExePath + L"\" --dpi-service";
    const wchar_t* displayName = L"Virtual Aero Glass Pre-Logon DPI Sync";
    SC_HANDLE svc = CreateServiceW(
        scm, L"VAGPreLogonDPI", displayName,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, binPath.c_str(), L"Event Log",
        nullptr, nullptr, nullptr, nullptr);
    bool ok = (svc != nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, L"VAGPreLogonDPI", SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS ss = {};
            ControlService(svc, SERVICE_CONTROL_STOP, &ss);
            ok = ChangeServiceConfigW(
                svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                binPath.c_str(), L"Event Log", nullptr, nullptr, nullptr, nullptr, displayName) != FALSE;
        }
    }
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

void StopServiceIfRunning(const wchar_t* serviceName) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, serviceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS ss = {};
        if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
            ControlService(svc, SERVICE_CONTROL_STOP, &ss);
            for (int i = 0; i < 20; ++i) {
                Sleep(150);
                if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

bool RegisterGuestAgentService(const std::wstring& agentExePath, bool startNow) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) return false;
    std::wstring binPath = L"\"" + agentExePath + L"\" --service";
    const wchar_t* displayName = L"Virtual Aero Glass Guest Agent Service";
    SC_HANDLE svc = CreateServiceW(
        scm, L"VAGGuestAgentService", displayName,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, binPath.c_str(), nullptr,
        nullptr, nullptr, nullptr, nullptr);
    bool ok = (svc != nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, L"VAGGuestAgentService",
                          SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS ss = {};
            if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
                ControlService(svc, SERVICE_CONTROL_STOP, &ss);
                for (int i = 0; i < 20; ++i) {
                    Sleep(150);
                    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) break;
                }
            }
            ok = ChangeServiceConfigW(
                svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, displayName) != FALSE;
        }
    }
    if (ok && svc && startNow) {
        StartServiceW(svc, 0, nullptr);
    }
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool RegisterVirtioFsService(const std::wstring& virtiofsExePath, bool startNow) {
    RegWriteString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VirtIO-FS", L"MountPoint", L"\\\\.\\Z:", Native64RegFlag());
    RegWriteString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VirtIO-FS", L"FileSystemName", L"NTFS", Native64RegFlag());
    RegWriteDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VirtIO-FS", L"CaseInsensitive", 1, Native64RegFlag());

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) return false;
    std::wstring binPath = L"\"" + virtiofsExePath + L"\"";
    const wchar_t* displayName = L"VirtIO-FS Service";
    SC_HANDLE svc = CreateServiceW(
        scm, L"VirtioFsSvc", displayName,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, binPath.c_str(), nullptr,
        nullptr, nullptr, nullptr, nullptr);
    bool ok = (svc != nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, L"VirtioFsSvc",
                          SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS ss = {};
            if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
                ControlService(svc, SERVICE_CONTROL_STOP, &ss);
                for (int i = 0; i < 20; ++i) {
                    Sleep(150);
                    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) break;
                }
            }
            ok = ChangeServiceConfigW(
                svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                binPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, displayName) != FALSE;
        }
    }
    if (ok && svc) {
        DWORD scRc = 0;
        std::wstring scOut;
        std::wstring failCmd = L"\"" + NativeSystemExe(L"sc.exe") +
                               L"\" failure VirtioFsSvc reset= 86400 actions= restart/5000/restart/15000/restart/30000";
        RunHiddenCaptureOutput(failCmd, 8000, scRc, scOut);
        if (startNow) {
            StartServiceW(svc, 0, nullptr);
        }
    }
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool RegisterAgentRunKey(const std::wstring& agentExePath) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                        0, nullptr, 0, KEY_SET_VALUE | Native64RegFlag(), nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    std::wstring value = L"\"" + agentExePath + L"\"";
    LONG rc = RegSetValueExW(hKey, L"VAGGuestAgent", 0, REG_SZ,
                             reinterpret_cast<const BYTE*>(value.c_str()),
                             (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

bool ApplyWellKnownProgramDataAcl(const std::wstring& dirPath) {
    // Well-Known SIDs: SY=Full, BA=Full, BU=Modify (OS-language independent, works on XP SP3 -> Win11)
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
            SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    PACL dacl = nullptr;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) && daclPresent && dacl) {
        DWORD rc = SetNamedSecurityInfoW(
            const_cast<LPWSTR>(dirPath.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr);
        ok = (rc == ERROR_SUCCESS);
    }
    LocalFree(sd);
    return ok;
}

bool InstallLegacyPnPDisplayDriver(const std::wstring& infPath, bool& needsReboot, std::wstring& detailLog) {
    // Dynamic load so Setup.exe maintains minimal XP-compatible imports (5.1.2600).
    typedef BOOL(WINAPI* PFN_SetupCopyOEMInfW)(
        LPCWSTR, LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, PDWORD, LPWSTR*);
    typedef BOOL(WINAPI* PFN_UpdateDriverForPlugAndPlayDevicesW)(
        HWND, LPCWSTR, LPCWSTR, DWORD, PBOOL);

    HMODULE hSetupApi = LoadLibraryW(L"setupapi.dll");
    if (hSetupApi) {
        auto pCopyOemInf = reinterpret_cast<PFN_SetupCopyOEMInfW>(
            GetProcAddress(hSetupApi, "SetupCopyOEMInfW"));
        if (pCopyOemInf) {
            WCHAR oemInf[MAX_PATH] = {};
            if (pCopyOemInf(infPath.c_str(), nullptr, 1 /*SPOST_PATH*/, 0,
                            oemInf, MAX_PATH, nullptr, nullptr)) {
                detailLog += L"SetupCopyOEMInfW -> ";
                detailLog += oemInf;
                detailLog += L"; ";
            }
        }
        FreeLibrary(hSetupApi);
    }

    HMODULE hNewDev = LoadLibraryW(L"newdev.dll");
    if (!hNewDev) {
        detailLog += L"newdev.dll unavailable";
        return false;
    }
    auto pUpdateDrv = reinterpret_cast<PFN_UpdateDriverForPlugAndPlayDevicesW>(
        GetProcAddress(hNewDev, "UpdateDriverForPlugAndPlayDevicesW"));
    if (!pUpdateDrv) {
        FreeLibrary(hNewDev);
        detailLog += L"UpdateDriverForPlugAndPlayDevicesW missing";
        return false;
    }

    // Standard QEMU Bochs VBE (-vga std) and VirtIO GPU hardware IDs.
    static const LPCWSTR kLegacyHwIds[] = {
        L"PCI\\VEN_1234&DEV_1111",
        L"PCI\\VEN_1AF4&DEV_1050",
    };
    const DWORD kInstallFlagForce = 0x00000001;
    const DWORD kErrNoSuchDevInst = 0xE000020B;
    bool anyNoDevInst = false;
    DWORD lastErr = ERROR_SUCCESS;
    for (LPCWSTR hwId : kLegacyHwIds) {
        BOOL rebootReq = FALSE;
        if (pUpdateDrv(nullptr, hwId, infPath.c_str(), kInstallFlagForce, &rebootReq)) {
            FreeLibrary(hNewDev);
            needsReboot = true;
            detailLog += L"UpdateDriverForPlugAndPlayDevicesW bound ";
            detailLog += hwId;
            if (rebootReq) detailLog += L" (reboot requested)";
            return true;
        }
        lastErr = GetLastError();
        if (lastErr == kErrNoSuchDevInst) {
            anyNoDevInst = true;
            continue;
        }
        WCHAR hexBuf[32] = {};
        swprintf(hexBuf, 32, L"0x%08lX", static_cast<unsigned long>(lastErr));
        detailLog += L"UpdateDriverForPlugAndPlayDevicesW(";
        detailLog += hwId;
        detailLog += L") failed err=";
        detailLog += hexBuf;
        detailLog += L"; ";
    }
    FreeLibrary(hNewDev);
    if (anyNoDevInst && lastErr == kErrNoSuchDevInst) {
        detailLog += L"no matching PCI display device present (INF staged)";
        return true;
    }
    return false;
}

bool CopyFileOverwriteWritable(const std::wstring& src, const std::wstring& dst) {
    DWORD attr = GetFileAttributesW(dst.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES &&
        (attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))) {
        SetFileAttributesW(dst.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
        return false;
    }
    // ISO-9660 source files carry FILE_ATTRIBUTE_READONLY; clear it on the installed copy so future upgrades can overwrite.
    SetFileAttributesW(dst.c_str(), FILE_ATTRIBUTE_NORMAL);
    return true;
}

bool InstallVersionGuardedDll(const std::wstring& src, const std::wstring& dst, const wchar_t* label) {
    if (!FileExists(src)) {
        return true;
    }
    uint16_t srcVer[4] = {};
    uint16_t dstVer[4] = {};
    bool hasSrcVer = GetFileQuadVersionAtPath(src, srcVer);
    if (FileExists(dst) && hasSrcVer && GetFileQuadVersionAtPath(dst, dstVer) &&
        IsQuadVersionAtLeast(dstVer, srcVer[0], srcVer[1], srcVer[2], srcVer[3])) {
        LogLine(std::wstring(L"  Keeping newer/equal ") + label + L" at " + dst + L" (v" +
                std::to_wstring(dstVer[0]) + L"." + std::to_wstring(dstVer[1]) + L"." +
                std::to_wstring(dstVer[2]) + L"." + std::to_wstring(dstVer[3]) + L").");
        return true;
    }
    if (CopyFileOverwriteWritable(src, dst)) {
        LogLine(std::wstring(L"  Installed ") + label + L" -> " + dst +
                (hasSrcVer ? (L" (v" + std::to_wstring(srcVer[0]) + L"." + std::to_wstring(srcVer[1]) +
                              L"." + std::to_wstring(srcVer[2]) + L"." + std::to_wstring(srcVer[3]) + L")")
                           : L""));
        return true;
    }
    LogLine(std::wstring(L"  [WARN] Failed to install ") + label + L" -> " + dst +
            L" (error " + std::to_wstring(GetLastError()) + L").");
    return false;
}

void InstallBundledVulkanLoader(const std::wstring& isoRoot, const WindowsNTVersion& nt, bool is64) {
    // Khronos Vulkan Loader requires Windows 7 SP1+ (NT 6.1+).
    if (nt.major < 6 || (nt.major == 6 && nt.minor < 1)) {
        return;
    }
    if (is64) {
        std::wstring src64 = isoRoot + L"\\redist\\vulkan\\x64\\vulkan-1.dll";
        std::wstring dst64 = NativeSystemDir() + L"\\vulkan-1.dll";
        InstallVersionGuardedDll(src64, dst64, L"Vulkan Loader (x64)");

        // Setup.exe is 32-bit; GetSystemDirectoryW resolves to SysWOW64 on 64-bit Windows.
        wchar_t wowDir[MAX_PATH] = {};
        if (GetSystemDirectoryW(wowDir, MAX_PATH) > 0) {
            std::wstring src86 = isoRoot + L"\\redist\\vulkan\\x86\\vulkan-1.dll";
            std::wstring dst86 = std::wstring(wowDir) + L"\\vulkan-1.dll";
            InstallVersionGuardedDll(src86, dst86, L"Vulkan Loader (x86 WoW64)");
        }
    } else {
        std::wstring src86 = isoRoot + L"\\redist\\vulkan\\x86\\vulkan-1.dll";
        std::wstring dst86 = NativeSystemDir() + L"\\vulkan-1.dll";
        InstallVersionGuardedDll(src86, dst86, L"Vulkan Loader (x86)");
    }
}

bool CopyDirectoryFiles(const std::wstring& srcDir, const std::wstring& dstDir) {
    if (!DirExists(srcDir)) return true;
    SHCreateDirectoryExW(nullptr, dstDir.c_str(), nullptr);
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((srcDir + L"\\*").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return true;
    bool allOk = true;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring src = srcDir + L"\\" + fd.cFileName;
        std::wstring dst = dstDir + L"\\" + fd.cFileName;
        if (!CopyFileOverwriteWritable(src, dst)) {
            allOk = false;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return allOk;
}

// ---------------- Core 9-Step Installation Worker ----------------

void RunInstallationWorker() {
    struct ComScope {
        bool initialized = false;
        explicit ComScope(DWORD flags) {
            HRESULT hr = CoInitializeEx(nullptr, flags);
            initialized = (hr == S_OK || hr == S_FALSE);
        }
        ~ComScope() {
            if (initialized) CoUninitialize();
        }
    } comScope(COINIT_MULTITHREADED);
    OpenInstallLog();

    WindowsNTVersion nt = GetWindowsNTVersion();
    bool is64 = Is64BitOS();
    std::wstring arch = is64 ? L"x64" : L"x86";
    LogLine(L"=== Virtual Aero Glass Guest Tools Setup ===");
    LogLine(L"OS: " + nt.displayNameEn + L" (NT " + nt.versionString + L"." + std::to_wstring(nt.build) + L", " + arch + L")");
    LogLine(L"ISO Root: " + g_isoRoot);
    LogLine(L"Mode: " + std::wstring(g_isUpgrade ? L"Upgrade" : L"Install") +
            (g_opts.quiet ? L" (quiet)" : L" (interactive)"));

    bool isPreVista = IsPreVistaKernel();
    bool hasBcdEdit = FileExists(NativeSystemExe(L"bcdedit.exe"));
    bool hasPnpUtil = FileExists(NativeSystemExe(L"pnputil.exe"));
    bool hasIcacls = FileExists(NativeSystemExe(L"icacls.exe"));
    std::wstring drvInf = ResolveDriverInfPath(g_isoRoot, nt, is64);
    std::wstring agentSrc = is64
        ? (g_isoRoot + L"\\agent\\vag-agent.exe")
        : (g_isoRoot + L"\\agent\\vag-agent-x86.exe");
    std::wstring agentDir = NativeProgramFiles() + L"\\Virtual Aero Glass";
    std::wstring agentDst = agentDir + L"\\vag-agent.exe";
    std::wstring dataDir = GetProgramDataVagDir();

    auto failWith = [&](const std::wstring& errEn, const std::wstring& errZh) {
        g_outcome.succeeded = false;
        g_outcome.errorMessage = g_isZh ? errZh : errEn;
        LogLine(L"ERROR: " + errEn);
        CloseInstallLog();
        if (g_mainHwnd) PostMessageW(g_mainHwnd, WM_APP_INSTALL_DONE, 0, 0);
    };

    bool skipDriver = g_opts.noDriver || drvInf.empty();
    g_outcome.driverSkipped = skipDriver;
    if (!skipDriver && !FileExists(drvInf)) {
        failWith(L"Driver INF not found for " + arch + L": " + drvInf,
                 L"未找到适用于 " + arch + L" 的驱动 INF 文件: " + drvInf);
        return;
    }
    if (!FileExists(agentSrc)) {
        failWith(L"Guest Agent binary not found for " + arch + L": " + agentSrc,
                 L"未找到适用于 " + arch + L" 的客户机代理程序: " + agentSrc);
        return;
    }

    // Step 1: Import driver test certificate(s) per ISO cert\ contract:
    //   Mode 2 (cert\root\ or cert\publisher\ exists):
    //     cert\root\*.cer      -> LocalMachine\ROOT ONLY (required >= 1)
    //     cert\ca\*.cer        -> LocalMachine\CA ONLY (optional)
    //     cert\publisher\*.cer -> LocalMachine\TrustedPublisher ONLY (required >= 1)
    //   Mode 1 (otherwise, top-level cert\*.cer):
    //     cert\*.cer           -> LocalMachine\ROOT AND LocalMachine\TrustedPublisher
    ReportProgress(10, L(L"Step 1/9: Installing driver test certificate...",
                         L"步骤 1/9：正在安装驱动测试证书..."));
    if (skipDriver) {
        LogLine(L"  Skipped driver certificate step (" +
                std::wstring(g_opts.noDriver ? L"/nodriver" : (L"no OS-specific driver INF present for " + nt.displayNameEn)) + L").");
    } else {
        std::wstring certDir = g_isoRoot + L"\\cert";
        std::wstring certRootDir = certDir + L"\\root";
        std::wstring certCaDir = certDir + L"\\ca";
        std::wstring certPubDir = certDir + L"\\publisher";

        auto importCertList = [&](const std::vector<std::wstring>& files, const wchar_t* storeName,
                                  const wchar_t* labelEn, const wchar_t* labelZh) -> bool {
            for (const auto& path : files) {
                DWORD err = 0;
                if (!ImportSingleCertToLocalMachineStore(path, storeName, err)) {
                    std::wstring fname = PathFileNameOnly(path);
                    failWith(L"Failed to import driver certificate " + fname + L" into " + labelEn +
                                 L" store (error " + std::to_wstring(err) + L").",
                             L"无法将驱动证书 " + fname + L" 导入" + labelZh +
                                 L"存储 (错误 " + std::to_wstring(err) + L")。");
                    return false;
                }
                LogLine(L"  Imported " + PathFileNameOnly(path) + L" into LocalMachine\\" + storeName + L".");
            }
            return true;
        };

        if (DirExists(certRootDir) || DirExists(certPubDir) || DirExists(certCaDir)) {
            auto rootCers = CollectCerFilesInDir(certRootDir);
            auto caCers = CollectCerFilesInDir(certCaDir);
            auto pubCers = CollectCerFilesInDir(certPubDir);
            if (rootCers.empty()) {
                failWith(L"Driver certificate chain directory cert\\root contains no .cer files.",
                         L"驱动证书链目录 cert\\root 中未找到 .cer 证书文件。");
                return;
            }
            if (pubCers.empty()) {
                failWith(L"Driver certificate chain directory cert\\publisher contains no .cer files.",
                         L"驱动证书链目录 cert\\publisher 中未找到 .cer 证书文件。");
                return;
            }
            if (!importCertList(rootCers, L"ROOT", L"Trusted Root", L"受信任的根证书")) return;
            if (!importCertList(caCers, L"CA", L"Intermediate CA", L"中级证书颁发机构")) return;
            if (!importCertList(pubCers, L"TrustedPublisher", L"Trusted Publishers", L"受信任的发布者")) return;
        } else {
            auto topCers = CollectCerFilesInDir(certDir);
            if (!topCers.empty()) {
                if (!importCertList(topCers, L"ROOT", L"Trusted Root", L"受信任的根证书")) return;
                if (!importCertList(topCers, L"TrustedPublisher", L"Trusted Publishers", L"受信任的发布者")) return;
            } else {
                LogLine(L"  [WARN] No driver certificate files found under cert\\; proceeding without test certificate import.");
            }
        }
    }

    // Step 2: Enable testsigning in BCD (capability-probed: requires bcdedit.exe)
    ReportProgress(20, L(L"Step 2/9: Enabling Windows test-signing mode...",
                         L"步骤 2/9：正在启用 Windows 测试签名模式..."));
    bool testSigningActive = IsTestSigningActiveThisBoot();
    if (skipDriver || !hasBcdEdit) {
        LogLine(L"  Skipped BCD test-signing (" +
                std::wstring(!hasBcdEdit ? L"bcdedit.exe not present on this OS" : L"driver step skipped") + L").");
    } else {
        DWORD rc = 1;
        std::wstring out;
        std::wstring cmd = L"\"" + NativeSystemExe(L"bcdedit.exe") + L"\" /set testsigning on";
        if (!RunHiddenCaptureOutput(cmd, 30000, rc, out) || rc != 0) {
            LogMultilineOutput(L"  [bcdedit] ", out);
            failWith(L"bcdedit /set testsigning on failed (exit code " + std::to_wstring(rc) + L").",
                     L"bcdedit /set testsigning on 执行失败 (退出码 " + std::to_wstring(rc) + L")。");
            return;
        }
        LogMultilineOutput(L"  [bcdedit] ", out);
        if (testSigningActive) {
            LogLine(L"  Test-signing is already active for this boot.");
        } else {
            g_outcome.needsReboot = true;
            LogLine(L"  Test-signing enabled in BCD (reboot required before WDDM driver loads).");
        }
    }

    // Step 3: Install display driver (capability-probed: legacy PnP on XP vs pnputil + binding verification on Vista+)
    ReportProgress(35, L(L"Step 3/9: Installing display driver...",
                         L"步骤 3/9：正在安装显卡驱动..."));
    if (skipDriver) {
        LogLine(L"  Skipped display driver installation (" +
                std::wstring(g_opts.noDriver ? L"/nodriver" : (L"no OS-specific driver INF present for " + nt.displayNameEn)) + L").");
    } else if (!hasPnpUtil) {
        bool legacyReboot = false;
        std::wstring legacyDetail;
        if (InstallLegacyPnPDisplayDriver(drvInf, legacyReboot, legacyDetail)) {
            LogLine(L"  [legacy-pnp] " + legacyDetail);
            if (legacyReboot) g_outcome.needsReboot = true;
        } else {
            LogLine(L"  [legacy-pnp] fallback to InstallHinfSection (" + legacyDetail + L")");
            DWORD rc = 1;
            std::wstring out;
            std::wstring cmd = L"\"" + NativeSystemExe(L"rundll32.exe") +
                               L"\" setupapi.dll,InstallHinfSection DefaultInstall 132 \"" + drvInf + L"\"";
            bool ran = RunHiddenCaptureOutput(cmd, 180000, rc, out);
            LogMultilineOutput(L"  [setupapi] ", out);
            if (!ran || (rc != 0 && rc != 3010)) {
                failWith(L"Legacy display driver install failed (exit code " + std::to_wstring(rc) + L").",
                         L"传统显卡驱动安装失败 (退出码 " + std::to_wstring(rc) + L")。");
                return;
            }
            g_outcome.needsReboot = true;
            LogLine(L"  Legacy display driver INF installed (reboot recommended).");
        }
    } else {
        std::wstring targetVerStr = ParseDriverVersionFromInf(drvInf);
        if (targetVerStr.empty()) targetVerStr = g_isoMeta.driverVersion;
        QuadVersion targetQuad = ParseQuadVersion(targetVerStr);
        LogLine(L"  Target driver INF: " + drvInf +
                (targetVerStr.empty() ? L"" : (L" (DriverVer " + targetVerStr + L")")));

        DWORD rc = 1;
        std::wstring out;
        std::wstring cmd = L"\"" + NativeSystemExe(L"pnputil.exe") + L"\" -i -a \"" + drvInf + L"\"";
        bool ran = RunHiddenCaptureOutput(cmd, 180000, rc, out);
        LogMultilineOutput(L"  [pnputil] ", out);
        LogLine(L"  pnputil exit code: " + std::to_wstring(rc));

        std::wstring setupApiLog = GetSetupApiDevLogPath();
        // Vista pnputil.exe (6.0.6002) maps ERROR_NO_MORE_ITEMS (0x103, already up-to-date) to exit code 1.
        // Allow rc=1 into strict binding/DriverStore verification on NT 6.0 (still fails closed if unbound/older).
        const bool isVistaPnputilAlreadyInstalled = (nt.major == 6 && nt.minor == 0 && rc == 1);
        if (!ran || (rc != 0 && rc != 3010 && rc != 259 && !isVistaPnputilAlreadyInstalled)) {
            LogSetupApiDevLogTail();
            failWith(L"pnputil failed while installing display driver (exit code " + std::to_wstring(rc) +
                         L"). See " + setupApiLog + L" for SetupAPI details.",
                     L"显卡驱动安装失败 (pnputil 退出码 " + std::to_wstring(rc) +
                         L")。请查看 " + setupApiLog + L" 获取 SetupAPI 详细日志。");
            return;
        }
        if (rc == 3010) {
            g_outcome.needsReboot = true;
            LogLine(L"  pnputil requested a reboot (exit code 3010).");
        }

        // Locale-independent verification: never blindly accept exit code 259 (or 0).
        auto devices = InspectVirtioGpuDevices();
        if (!devices.empty()) {
            std::wstring boundSummaryVer;
            for (const auto& d : devices) {
                std::wstring svcDisp = d.service.empty() ? L"<none>" : d.service;
                std::wstring infDisp = d.infPath.empty() ? L"<none>" : d.infPath;
                std::wstring secDisp = d.infSection.empty() ? L"<none>" : d.infSection;
                std::wstring verDisp = d.driverVersion.empty() ? L"<none>" : d.driverVersion;
                LogLine(L"  Present VirtIO GPU: " + d.instanceId +
                        L" | Service=" + svcDisp +
                        L" | InfPath=" + infDisp +
                        L" | InfSection=" + secDisp +
                        L" | DriverVersion=" + verDisp +
                        (d.hasStatus
                             ? (L" | Status=0x" + [&]() {
                                    wchar_t hb[16];
                                    swprintf(hb, 16, L"%lx", (unsigned long)d.devNodeStatus);
                                    return std::wstring(hb);
                                }() + L" Problem=" + std::to_wstring(d.problemNumber))
                             : L" | Status=<unavailable>"));

                DeviceEvalResult eval = EvaluateVirtioGpuDevice(d, targetQuad, testSigningActive);
                if (eval.verdict == BindingVerdict::NotBound) {
                    LogSetupApiDevLogTail();
                    failWith(L"Display driver viogpu3d did not bind to " + d.instanceId +
                                 L" (currently Service=" + svcDisp + L", InfPath=" + infDisp +
                                 L"; pnputil exit code " + std::to_wstring(rc) +
                                 L"). This usually indicates a catalog/certificate signature failure. See " +
                                 setupApiLog + L" for details.",
                             L"显卡驱动 viogpu3d 未绑定到设备 " + d.instanceId +
                                 L"（当前 Service=" + svcDisp + L", InfPath=" + infDisp +
                                 L"，pnputil 退出码 " + std::to_wstring(rc) +
                                 L"）。这通常表示驱动目录或证书签名校验失败，请查看 " +
                                 setupApiLog + L" 获取详情。");
                    return;
                }
                if (eval.verdict == BindingVerdict::VersionTooOld) {
                    LogSetupApiDevLogTail();
                    failWith(L"Display driver update did not apply to " + d.instanceId +
                                 L": bound VioGpu3D version " + d.driverVersion +
                                 L" is older than package version " + targetVerStr +
                                 L" (pnputil exit code " + std::to_wstring(rc) +
                                 L"). See " + setupApiLog + L" for details.",
                             L"显卡驱动未能更新到设备 " + d.instanceId +
                                 L"：当前绑定的 VioGpu3D 版本 " + d.driverVersion +
                                 L" 低于安装包版本 " + targetVerStr +
                                 L"（pnputil 退出码 " + std::to_wstring(rc) +
                                 L"）。请查看 " + setupApiLog + L" 获取详情。");
                    return;
                }
                if (eval.verdict == BindingVerdict::UnsignedDriverInTestMode) {
                    LogSetupApiDevLogTail();
                    failWith(L"VioGpu3D bound to " + d.instanceId +
                                 L" but Windows rejected its signature (Code 52) even though Test Mode is active. See " +
                                 setupApiLog + L" for details.",
                             L"VioGpu3D 已绑定到 " + d.instanceId +
                                 L"，但即使测试模式已启用，Windows 仍拒绝加载其签名（错误代码 52）。请查看 " +
                                 setupApiLog + L" 获取详情。");
                    return;
                }
                if (eval.verdict == BindingVerdict::FatalProblemCode) {
                    LogSetupApiDevLogTail();
                    failWith(L"VioGpu3D device " + d.instanceId +
                                 L" reported fatal configuration error (Code " +
                                 std::to_wstring(eval.problemNumber) + L"). See " + setupApiLog + L" for details.",
                             L"VioGpu3D 设备 " + d.instanceId +
                                 L" 报告严重设备错误（错误代码 " +
                                 std::to_wstring(eval.problemNumber) + L"）。请查看 " + setupApiLog + L" 获取详情。");
                    return;
                }
                if (eval.verdict == BindingVerdict::NeedsReboot) {
                    g_outcome.needsReboot = true;
                    if (eval.problemNumber == CM_PROB_UNSIGNED_DRIVER) {
                        LogLine(L"  Device reported Code 52 before reboot (expected until Test Mode activates after restart).");
                    } else {
                        LogLine(L"  Device requires a reboot to activate VioGpu3D.");
                    }
                }

                if (boundSummaryVer.empty()) boundSummaryVer = d.driverVersion;
            }
            g_outcome.verifiedDriverVersion = boundSummaryVer;
            g_outcome.driverStagedOnly = false;
            LogLine(L"  Verified VioGpu3D v" + boundSummaryVer + L" bound to " +
                    std::to_wstring(devices.size()) + L" present PCI\\VEN_1AF4&DEV_1050 device(s).");
        } else {
            std::wstring stagedVer = FindStagedVioGpu3dVersion(is64, targetQuad);
            if (stagedVer.empty()) {
                LogSetupApiDevLogTail();
                failWith(L"No PCI\\VEN_1AF4&DEV_1050 device is present and viogpu3d" +
                             (targetVerStr.empty() ? L"" : (L" v" + targetVerStr)) +
                             L" was not staged in the Windows Driver Store (pnputil exit code " +
                             std::to_wstring(rc) + L"). See " + setupApiLog + L" for details.",
                         L"未检测到 PCI\\VEN_1AF4&DEV_1050 显卡设备，且驱动包 viogpu3d" +
                             (targetVerStr.empty() ? L"" : (L" v" + targetVerStr)) +
                             L" 未成功导入 Windows 驱动存储（pnputil 退出码 " +
                             std::to_wstring(rc) + L"）。请查看 " + setupApiLog + L" 获取详情。");
                return;
            }
            g_outcome.verifiedDriverVersion = stagedVer;
            g_outcome.driverStagedOnly = true;
            LogLine(L"  [WARN] No PCI\\VEN_1AF4&DEV_1050 device is currently attached; verified viogpu3d v" +
                    stagedVer + L" is staged in the Windows Driver Store.");
        }

        // Install VirtIO-FS kernel driver (viofs.sys) on Win7 SP1+ when bundled on ISO.
        std::wstring viofsInf = ResolveVioFsInfPath(g_isoRoot, nt, is64);
        if (!viofsInf.empty()) {
            DWORD vrc = 1;
            std::wstring vout;
            std::wstring vcmd = L"\"" + NativeSystemExe(L"pnputil.exe") + L"\" -i -a \"" + viofsInf + L"\"";
            bool vran = RunHiddenCaptureOutput(vcmd, 120000, vrc, vout);
            LogMultilineOutput(L"  [pnputil-viofs] ", vout);
            if (vran && (vrc == 0 || vrc == 3010 || vrc == 259)) {
                if (vrc == 3010) g_outcome.needsReboot = true;
                LogLine(L"  Installed VirtIO-FS kernel driver (viofs.sys, pnputil exit code " + std::to_wstring(vrc) + L").");
            } else {
                LogLine(L"  [WARN] VirtIO-FS driver pnputil returned exit code " + std::to_wstring(vrc) +
                        L" (WebDAV fallback remains available).");
            }
        }

        // Install Khronos Vulkan Loader (vulkan-1.dll x64 + x86) with version guard on Win7+.
        InstallBundledVulkanLoader(g_isoRoot, nt, is64);
    }

    // Step 4: Configure WebClient for Shared Folders
    ReportProgress(45, L(L"Step 4/9: Configuring WebClient for Shared Folders...",
                         L"步骤 4/9：正在配置共享文件夹 WebClient 服务..."));
    if (ConfigureWebClientService()) {
        LogLine(L"  WebClient configured (BasicAuthLevel=2, EnableLinkedConnections=1, Auto-start).");
    } else {
        LogLine(L"  [WARN] WebClient service could not be started (non-fatal).");
    }

    // Step 5: Install Guest Agent binary, certs, fallback scripts, and ProgramData ACL
    ReportProgress(55, L(L"Step 5/9: Installing Virtual Aero Glass Guest Agent...",
                         L"步骤 5/9：正在安装 Virtual Aero Glass 客户机代理..."));
    SHCreateDirectoryExW(nullptr, agentDir.c_str(), nullptr);
    StopServiceIfRunning(L"VAGPreLogonDPI");
    StopServiceIfRunning(L"VAGGuestAgentService");
    TerminateRunningProcessesByName(L"vag-agent.exe");
    bool copiedAgent = false;
    for (int attempt = 0; attempt < 6; ++attempt) {
        if (CopyFileOverwriteWritable(agentSrc, agentDst)) {
            copiedAgent = true;
            break;
        }
        Sleep(250);
    }
    if (!copiedAgent) {
        DWORD err = GetLastError();
        failWith(L"Failed to copy vag-agent.exe to " + agentDst + L" (error " + std::to_wstring(err) + L").",
                 L"无法复制 vag-agent.exe 至 " + agentDst + L" (错误 " + std::to_wstring(err) + L")。");
        return;
    }
    LogLine(L"  Installed " + agentDst);

    // Copy certs/ directory (including BUNDLE_VERSION.txt, roots.sst, *.cer, *.crt)
    std::wstring isoCertsDir = g_isoRoot + L"\\certs";
    if (DirExists(isoCertsDir)) {
        CopyDirectoryFiles(isoCertsDir, agentDir + L"\\certs");
        LogLine(L"  Copied Root CA bundle to " + agentDir + L"\\certs");
    }

    // Copy fallback InstallTLSFix.bat from tools\ (or legacy root)
    std::wstring tlsBatSrc = g_isoRoot + L"\\tools\\InstallTLSFix.bat";
    if (!FileExists(tlsBatSrc)) tlsBatSrc = g_isoRoot + L"\\InstallTLSFix.bat";
    if (FileExists(tlsBatSrc)) {
        CopyFileOverwriteWritable(tlsBatSrc, agentDir + L"\\InstallTLSFix.bat");
    }

    // Ensure %ProgramData%\VirtualAeroGlass exists with Well-Known SID Users Modify ACL (Win2k/XP -> Win11+)
    SHCreateDirectoryExW(nullptr, dataDir.c_str(), nullptr);
    if (!ApplyWellKnownProgramDataAcl(dataDir) && hasIcacls) {
        DWORD rc = 0;
        std::wstring out;
        std::wstring cmd = L"\"" + NativeSystemExe(L"icacls.exe") + L"\" \"" + dataDir +
                           L"\" /grant *S-1-5-32-545:(OI)(CI)M /T";
        RunHiddenCaptureOutput(cmd, 15000, rc, out);
    }

    // Step 6: Register scheduled tasks via runtime COM probe (falls back to HKLM Run on XP / Longhorn pre-reset)
    ReportProgress(70, L(L"Step 6/9: Registering Guest Agent & elevated helper tasks...",
                         L"步骤 6/9：正在注册计划任务与启动项..."));
    ComPtr<ITaskService> taskSvc;
    ComPtr<ITaskFolder> rootFolder;
    bool taskSchedulerReady = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_ITaskService, reinterpret_cast<void**>(taskSvc.Put()))) && taskSvc) {
        if (SUCCEEDED(taskSvc->Connect(Var().Get(), Var().Get(), Var().Get(), Var().Get())) &&
            SUCCEEDED(taskSvc->GetFolder(Bstr(L"\\").Get(), rootFolder.Put())) && rootFolder) {
            taskSchedulerReady = true;
        }
    }
    if (!taskSchedulerReady) {
        if (!RegisterAgentRunKey(agentDst)) {
            failWith(L"Failed to register HKLM Run startup entry for VAGGuestAgent.",
                     L"无法注册 VAGGuestAgent 开机启动项 (HKLM Run)。");
            return;
        }
        LogLine(L"  Registered HKLM\\...\\Run startup entry for VAGGuestAgent (Task Scheduler 2.0 unavailable).");
    } else {
        if (!RegisterLogonTask(taskSvc.Get(), rootFolder.Get(), L"VAGGuestAgent",
                               agentDst, L"", TASK_RUNLEVEL_LUA, L"PT0S", true)) {
            failWith(L"Failed to register VAGGuestAgent logon task.",
                     L"注册 VAGGuestAgent 登录任务失败。");
            return;
        }
        LogLine(L"  Registered logon task VAGGuestAgent (battery-safe, LUA).");

        if (RegisterSystemOnDemandTask(taskSvc.Get(), rootFolder.Get(), L"VAGClockSync",
                                       agentDst, L"--apply-clock-file", L"PT1M")) {
            LogLine(L"  Registered on-demand SYSTEM task VAGClockSync.");
        } else {
            LogLine(L"  [WARN] Could not register VAGClockSync task.");
        }

        if (RegisterSystemOnDemandTask(taskSvc.Get(), rootFolder.Get(), L"VAGApplyTLSFix",
                                       agentDst, L"--apply-tls-fix", L"PT5M")) {
            LogLine(L"  Registered on-demand SYSTEM task VAGApplyTLSFix.");
        } else {
            LogLine(L"  [WARN] Could not register VAGApplyTLSFix task.");
        }

        if (RegisterSystemOnDemandTask(taskSvc.Get(), rootFolder.Get(), L"VAGInstallUpdates",
                                       agentDst, L"--install-updates", L"PT30M")) {
            LogLine(L"  Registered on-demand SYSTEM task VAGInstallUpdates.");
        } else {
            LogLine(L"  [WARN] Could not register VAGInstallUpdates task.");
        }

        if (g_opts.scheduleWinSat) {
            std::wstring cmdExe = NativeSystem32DisplayPath(L"cmd.exe");
            std::wstring winSatArgs = L"/c schtasks /Delete /F /TN VAGWinSATOnce & winsat formal";
            if (RegisterLogonTask(taskSvc.Get(), rootFolder.Get(), L"VAGWinSATOnce",
                                  cmdExe, winSatArgs, TASK_RUNLEVEL_HIGHEST, L"PT30M", false)) {
                g_outcome.winSatScheduled = true;
                LogLine(L"  Registered one-time logon task VAGWinSATOnce (battery-safe).");
            } else {
                LogLine(L"  [WARN] Could not register VAGWinSATOnce task.");
            }
        }
    }

    // Step 7: Register VAGPreLogonDPI early-boot service & optional Dev Harness LocalSystem SCM service
    ReportProgress(78, L(L"Step 7/9: Registering Guest Agent system services...",
                         L"步骤 7/9：正在注册客户机系统服务..."));
    if (RegisterPreLogonDpiService(agentDst)) {
        LogLine(L"  Registered early-boot service VAGPreLogonDPI.");
    } else {
        LogLine(L"  [WARN] Could not register VAGPreLogonDPI service (non-fatal).");
    }
    if (g_opts.enableDevHarness) {
        RegWriteDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VirtualAeroGlass\\DevHarness",
                      L"EnableDevRpc", 1, Native64RegFlag());
        WriteUtf8FileAtomic(dataDir + L"\\dev_harness.enabled", "enabled=1\n");
        if (RegisterGuestAgentService(agentDst, false)) {
            LogLine(L"  Enabled Dev Harness RPC gate & registered VAGGuestAgentService (starts in Step 9).");
        } else {
            LogLine(L"  [WARN] Failed to register VAGGuestAgentService.");
        }
    }

    // Install unmodified official WinFsp Core runtime + resident VirtIO-FS service on Win7 SP1+.
    bool supportsVirtioFsOs = (nt.major > 6) ||
                              (nt.major == 6 && nt.minor >= 2) ||
                              (nt.major == 6 && nt.minor == 1 && nt.build >= 7601);
    std::wstring winfspMsi = supportsVirtioFsOs ? FindWinFspMsiPath(g_isoRoot) : L"";
    std::wstring virtiofsSrc = g_isoRoot + (is64 ? L"\\tools\\virtiofs-x64\\virtiofs.exe"
                                                 : L"\\tools\\virtiofs-x86\\virtiofs.exe");
    if (supportsVirtioFsOs && !winfspMsi.empty() && FileExists(virtiofsSrc)) {
        if (nt.major == 6 && nt.minor == 1 && !IsKB4474419Present()) {
            g_outcome.virtioFsMissingKb4474419 = true;
            LogLine(L"  [NOTE] Skipping WinFsp / VirtIO-FS service on Windows 7 SP1: KB4474419 (SHA-2) is not active yet (WebDAV fallback active).");
        } else {
            LogLine(L"  Installing WinFsp Core runtime (unmodified official MSI)...");
            DWORD msiRc = 1;
            std::wstring msiOut;
            std::wstring msiCmd = L"\"" + NativeSystemExe(L"msiexec.exe") + L"\" /i \"" + winfspMsi + L"\" /qn /norestart";
            bool msiRan = RunHiddenCaptureOutput(msiCmd, 240000, msiRc, msiOut);
            if (!msiOut.empty()) LogMultilineOutput(L"  [msiexec] ", msiOut);
            if (msiRan && (msiRc == 0 || msiRc == 3010 || msiRc == 1641 || msiRc == 1638)) {
                if (msiRc == 3010 || msiRc == 1641) g_outcome.needsReboot = true;
                LogLine(L"  WinFsp Core runtime ready (msiexec exit code " + std::to_wstring(msiRc) + L").");
                StopServiceIfRunning(L"VirtioFsSvc");
                TerminateRunningProcessesByName(L"virtiofs.exe");
                std::wstring virtiofsDst = agentDir + L"\\virtiofs.exe";
                bool copiedVfs = false;
                for (int attempt = 0; attempt < 6; ++attempt) {
                    if (CopyFileOverwriteWritable(virtiofsSrc, virtiofsDst)) {
                        copiedVfs = true;
                        break;
                    }
                    Sleep(250);
                }
                if (copiedVfs && RegisterVirtioFsService(virtiofsDst, true)) {
                    g_outcome.virtioFsInstalled = true;
                    LogLine(L"  Installed and started VirtIO-FS Service (VirtioFsSvc).");
                } else {
                    LogLine(L"  [WARN] Could not install/start VirtioFsSvc (WebDAV fallback remains available).");
                }
            } else {
                LogLine(L"  [WARN] WinFsp MSI installation returned exit code " + std::to_wstring(msiRc) +
                        L" (WebDAV fallback remains available).");
            }
        }
    }

    // Step 8: Modern HTTPS (TLS 1.2 + Root CA bundle)
    ReportProgress(88, L(L"Step 8/9: Configuring Modern HTTPS (TLS 1.2 & Root CAs)...",
                         L"步骤 8/9：正在配置现代 HTTPS (TLS 1.2 与根证书)..."));
    if (g_opts.enableTlsFix && IsWin7OrVista()) {
        bool wasEnabled = IsTls12RegistryEnabled();
        REGSAM view64 = Native64RegFlag();
        bool regOk = true;
        regOk &= RegWriteDword(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client",
            L"DisabledByDefault", 0, view64);
        regOk &= RegWriteDword(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client",
            L"Enabled", 1, view64);
        regOk &= RegWriteDword(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
            L"DisabledByDefault", 0, view64);
        regOk &= RegWriteDword(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
            L"Enabled", 1, view64);
        regOk &= RegWriteDword(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp",
            L"DefaultSecureProtocols", 0x00000A80u, view64);
        regOk &= RegWriteDword(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            L"SecureProtocols", 0x00000A80u, view64);
        if (is64) {
            RegWriteDword(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp",
                L"DefaultSecureProtocols", 0x00000A80u, KEY_WOW64_32KEY);
            RegWriteDword(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                L"SecureProtocols", 0x00000A80u, KEY_WOW64_32KEY);
        }
        RegWriteDword(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            L"SecureProtocols", 0x00000A80u);

        if (regOk && !wasEnabled) {
            SetTlsRebootPendingVolatile();
            g_outcome.needsReboot = true;
            LogLine(L"  Enabled TLS 1.1/1.2 in Schannel & WinHTTP (reboot required to activate system-wide).");
        } else if (regOk) {
            LogLine(L"  TLS 1.2 registry settings verified.");
        } else {
            LogLine(L"  [WARN] Some TLS 1.2 registry writes returned an error.");
        }

        std::wstring certErr;
        if (ImportRootCertsDirectory(agentDir + L"\\certs", g_outcome.certsImported, g_outcome.certsFailed, certErr)) {
            LogLine(L"  Imported " + std::to_wstring(g_outcome.certsImported) +
                    L" Root CA certificates (failed: " + std::to_wstring(g_outcome.certsFailed) + L").");
        } else {
            LogLine(L"  [WARN] " + certErr);
        }

        std::wstring bundleVerPath = agentDir + L"\\certs\\BUNDLE_VERSION.txt";
        if (g_outcome.certsImported > 0 && FileExists(bundleVerPath)) {
            std::string ver = TrimAscii(ReadSmallUtf8File(bundleVerPath, 512));
            if (!ver.empty()) {
                WriteUtf8FileAtomic(dataDir + L"\\root_certs.version", ver + "\n");
                LogLine(L"  Recorded Root CA bundle version: " + Utf8ToWide(ver));
            }
        }

        g_outcome.tlsApplied = regOk && IsTls12RegistryEnabled();
        g_outcome.kb3140245Present = IsKB3140245Present();
        g_outcome.kb4019276Present = IsKB4019276Present();
        if (nt.major == 6 && nt.minor == 1) {
            LogLine(g_outcome.kb3140245Present
                        ? L"  [OK] Windows 7 TLS 1.2 update KB3140245 (or superseding rollup) detected."
                        : L"  [NOTE] Windows 7 update KB3140245 was not detected (required for WinHTTP default TLS 1.2).");
        } else if (nt.major == 6 && nt.minor == 0) {
            LogLine(g_outcome.kb4019276Present
                        ? L"  [OK] Windows Vista TLS 1.2 update KB4019276 detected."
                        : L"  [NOTE] Windows Vista update KB4019276 was not detected (required for native Schannel TLS 1.2).");
        }
    } else if (isPreVista || (nt.major == 6 && nt.minor == 0 && nt.build < 6000)) {
        g_outcome.tlsSkippedOs = true;
        LogLine(L"  Skipped Modern HTTPS registry writes: Schannel TLS 1.2 is not supported on " + nt.displayNameEn + L".");
    } else if (!IsWin7OrVista()) {
        g_outcome.tlsSkippedOs = true;
        LogLine(L"  Skipped Modern HTTPS registry writes: native TLS 1.2 is built into " + nt.displayNameEn + L".");
    } else {
        LogLine(L"  Skipped Modern HTTPS configuration (deselected).");
    }

    // Step 9 (LAST): Start Guest Agent (and VAGGuestAgentService if Dev Harness enabled)
    ReportProgress(100, L(L"Step 9/9: Starting Virtual Aero Glass Guest Agent...",
                          L"步骤 9/9：正在启动 Virtual Aero Glass 客户机代理..."));
    if (g_opts.enableDevHarness) {
        if (RegisterGuestAgentService(agentDst, true)) {
            LogLine(L"  Started VAGGuestAgentService.");
        } else {
            LogLine(L"  [WARN] Could not start VAGGuestAgentService (service remains registered).");
        }
    }
    bool agentStarted = false;
    if (rootFolder) {
        ComPtr<IRegisteredTask> regTask;
        if (SUCCEEDED(rootFolder->GetTask(Bstr(L"VAGGuestAgent").Get(), regTask.Put())) && regTask) {
            ComPtr<IRunningTask> running;
            if (SUCCEEDED(regTask->Run(Var().Get(), running.Put()))) {
                agentStarted = true;
                LogLine(L"  Launched VAGGuestAgent via Task Scheduler.");
            }
        }
    }
    if (!agentStarted && taskSchedulerReady) {
        DWORD rc = 1;
        std::wstring out;
        std::wstring cmd = L"\"" + NativeSystemExe(L"schtasks.exe") + L"\" /Run /TN \"VAGGuestAgent\"";
        if (RunHiddenCaptureOutput(cmd, 8000, rc, out) && rc == 0) {
            agentStarted = true;
            LogLine(L"  Launched VAGGuestAgent via schtasks.");
        }
    }
    if (!agentStarted) {
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};
        std::wstring cmd = L"\"" + agentDst + L"\"";
        if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, agentDir.c_str(), &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            agentStarted = true;
            LogLine(L"  Launched vag-agent.exe directly.");
        } else {
            LogLine(L"  [WARN] Could not start vag-agent.exe immediately; it will start on next logon.");
        }
    }

    g_outcome.succeeded = true;
    LogLine(L"=== Setup completed successfully (needsReboot=" + std::wstring(g_outcome.needsReboot ? L"true" : L"false") + L") ===");
    CloseInstallLog();
    if (g_mainHwnd) {
        PostMessageW(g_mainHwnd, WM_APP_INSTALL_DONE, 1, 0);
    }
}

// ---------------- Native Win32 Aero Wizard UI ----------------

void UpdatePrimaryButtonForCompletePage() {
    if (!g_btnPrimary || !g_chkReboot) return;
    if (g_outcome.succeeded && SendMessageW(g_chkReboot, BM_GETCHECK, 0, 0) == BST_CHECKED) {
        SetWindowTextW(g_btnPrimary, L(L"Restart Now", L"立即重启"));
    } else {
        SetWindowTextW(g_btnPrimary, L(L"Finish", L"完成"));
    }
}

std::wstring BuildCompletionSummary() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    std::wstring s;
    if (!g_outcome.succeeded) {
        s += L(L"Setup encountered an error and could not complete:\r\n",
               L"安装过程中发生错误，未能完成：\r\n");
        s += g_outcome.errorMessage + L"\r\n\r\n";
        s += L(L"Log file: ", L"日志文件：") + g_outcome.logFilePath;
        return s;
    }

    const wchar_t* drvLabelEn = L"Display Driver (WDDM 1.1): ";
    const wchar_t* drvLabelZh = L"显卡驱动 (WDDM 1.1)：";
    if (nt.major < 6 || (nt.major == 6 && nt.minor == 0 && nt.build < 5000)) {
        drvLabelEn = L"Display Driver (XDDM 2D): ";
        drvLabelZh = L"显卡驱动 (XDDM 2D)：";
    } else if (nt.major == 6 && nt.minor == 0) {
        drvLabelEn = L"Display Driver (WDDM 1.0): ";
        drvLabelZh = L"显卡驱动 (WDDM 1.0)：";
    } else if (nt.major >= 10) {
        drvLabelEn = L"Display Driver (WDDM 2.x): ";
        drvLabelZh = L"显卡驱动 (WDDM 2.x)：";
    } else if (nt.major == 6 && nt.minor >= 2) {
        drvLabelEn = L"Display Driver (WDDM 1.2/1.3): ";
        drvLabelZh = L"显卡驱动 (WDDM 1.2/1.3)：";
    }
    s += std::wstring(L(drvLabelEn, drvLabelZh));
    if (g_outcome.driverSkipped) {
        s += std::wstring(L(L"Skipped", L"已跳过")) + L"\r\n";
    } else {
        std::wstring drvVer = !g_outcome.verifiedDriverVersion.empty()
            ? g_outcome.verifiedDriverVersion
            : ReadInstalledDisplayDriverVersion();
        if (g_outcome.driverStagedOnly) {
            s += std::wstring(L(L"Staged in Driver Store (", L"已暂存至驱动存储（")) +
                 (drvVer.empty() ? L(L"ready", L"就绪") : drvVer) +
                 L(L")", L"）") + L"\r\n";
        } else {
            s += (drvVer.empty() ? L(L"Installed", L"已安装") : drvVer) + L"\r\n";
        }
    }
    s += std::wstring(L(L"Guest Agent: v", L"客户机代理：v")) + g_isoMeta.agentVersion + L"\r\n";

    if (g_outcome.virtioFsInstalled) {
        s += L(L"Shared Folders: VirtIO-FS + WinFsp active (Z:)\r\n",
               L"共享文件夹：VirtIO-FS + WinFsp 已就绪 (Z:)\r\n");
    } else if (g_outcome.virtioFsMissingKb4474419) {
        s += L(L"Shared Folders: WebDAV fallback (install Windows 7 KB4474419 SHA-2 update to enable VirtIO-FS)\r\n",
               L"共享文件夹：WebDAV 回退模式（安装 Windows 7 KB4474419 SHA-2 更新后可启用 VirtIO-FS）\r\n");
    }

    if (g_outcome.tlsSkippedOs) {
        if (IsPreVistaKernel() || (nt.major == 6 && nt.minor == 0 && nt.build < 6000)) {
            s += L(L"Modern HTTPS (TLS 1.2): Not supported on ", L"现代 HTTPS (TLS 1.2)：当前系统不支持 ") +
                 (g_isZh ? nt.displayNameZh : nt.displayNameEn) + L"\r\n";
        } else {
            s += L(L"Modern HTTPS (TLS 1.2): Built into ", L"现代 HTTPS (TLS 1.2)：已内置于 ") +
                 (g_isZh ? nt.displayNameZh : nt.displayNameEn) + L"\r\n";
        }
    } else if (g_outcome.tlsApplied) {
        s += L(L"Modern HTTPS (TLS 1.2): Enabled", L"现代 HTTPS (TLS 1.2)：已启用");
        if (g_outcome.certsImported > 0) {
            s += g_isZh
                ? (L"（已导入 " + std::to_wstring(g_outcome.certsImported) + L" 个根证书）")
                : (L" (" + std::to_wstring(g_outcome.certsImported) + L" Root CAs imported)");
        }
        s += L"\r\n";
        if (nt.major == 6 && nt.minor == 1 && !g_outcome.kb3140245Present) {
            s += L(L"Note: Windows 7 update KB3140245 was not detected. Install KB3140245 from Microsoft Update Catalog for WinHTTP default TLS 1.2.\r\n",
                   L"提示：未检测到 Windows 7 更新 KB3140245。如需 WinHTTP 默认启用 TLS 1.2，请从 Microsoft Update Catalog 安装 KB3140245。\r\n");
        } else if (nt.major == 6 && nt.minor == 0 && !g_outcome.kb4019276Present) {
            s += L(L"Note: Windows Vista update KB4019276 was not detected. Install KB4019276 for native Schannel TLS 1.2 support.\r\n",
                   L"提示：未检测到 Windows Vista 更新 KB4019276。如需原生 Schannel TLS 1.2 支持，请安装 KB4019276。\r\n");
        }
    } else if (IsWin7OrVista()) {
        s += L(L"Modern HTTPS (TLS 1.2): Not changed\r\n", L"现代 HTTPS (TLS 1.2)：未更改\r\n");
    }

    if (g_outcome.winSatScheduled) {
        s += L(L"Aero Assessment: Scheduled one-time winsat formal at next logon\r\n",
               L"Aero 性能评估：已安排在下次登录后运行一次 winsat formal\r\n");
    }

    if (g_outcome.needsReboot) {
        s += L(L"\r\nA restart is required for Windows to activate all changes.\r\n",
               L"\r\n需要重启 Windows 以使全部更改生效。\r\n");
    }
    s += L"\r\nWinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos\r\n";
    s += L"https://github.com/winfsp/winfsp\r\n";
    s += L(L"\r\nInstall log: ", L"\r\n安装日志：") + g_outcome.logFilePath;
    return s;
}

void ShowWizardPage(WizardPage page) {
    g_page = page;
    auto show = [](HWND h, bool vis) {
        if (h) ShowWindow(h, vis ? SW_SHOW : SW_HIDE);
    };

    bool p1 = (page == WizardPage::Welcome);
    bool p2 = (page == WizardPage::Installing);
    bool p3 = (page == WizardPage::Complete);

    show(g_lblIntro, p1);
    show(g_lblComponents, p1);
    show(g_chkTls, p1);
    show(g_lblTlsNote, p1);
    show(g_chkWinSat, p1);
    show(g_lblWinSatNote, p1);
    show(g_lblWinFspNotice, p1);

    show(g_lblStep, p2);
    show(g_progress, p2);
    show(g_editLog, p2);

    show(g_lblDoneTitle, p3);
    show(g_editSummary, p3);
    show(g_chkReboot, p3 && g_outcome.succeeded);

    HMENU sysMenu = GetSystemMenu(g_mainHwnd, FALSE);
    if (sysMenu) {
        EnableMenuItem(sysMenu, SC_CLOSE, MF_BYCOMMAND | (p2 ? MF_GRAYED : MF_ENABLED));
    }

    if (p1) {
        SetWindowTextW(g_btnPrimary, g_isUpgrade ? L(L"Upgrade", L"更新") : L(L"Install", L"安装"));
        EnableWindow(g_btnPrimary, TRUE);
        SetWindowTextW(g_btnSecondary, L(L"Cancel", L"取消"));
        ShowWindow(g_btnSecondary, SW_SHOW);
        EnableWindow(g_btnSecondary, TRUE);
        SetFocus(g_btnPrimary);
    } else if (p2) {
        SetWindowTextW(g_btnPrimary, L(L"Installing...", L"正在安装..."));
        EnableWindow(g_btnPrimary, FALSE);
        ShowWindow(g_btnSecondary, SW_HIDE);
    } else if (p3) {
        if (g_outcome.succeeded) {
            SetWindowTextW(g_lblDoneTitle, g_isUpgrade
                ? L(L"Guest Tools Upgrade Complete", L"客户机工具更新完成")
                : L(L"Guest Tools Installation Complete", L"客户机工具安装完成"));
            SendMessageW(g_chkReboot, BM_SETCHECK,
                         (g_outcome.needsReboot && !g_opts.noRestart) ? BST_CHECKED : BST_UNCHECKED, 0);
        } else {
            SetWindowTextW(g_lblDoneTitle, L(L"Installation Failed", L"安装失败"));
        }
        SetWindowTextW(g_editSummary, BuildCompletionSummary().c_str());
        EnableWindow(g_btnPrimary, TRUE);
        ShowWindow(g_btnSecondary, SW_HIDE);
        UpdatePrimaryButtonForCompletePage();
        SetFocus(g_btnPrimary);
    }
    InvalidateRect(g_mainHwnd, nullptr, TRUE);
}

void CreateWizardFonts() {
    NONCLIENTMETRICSW ncm = {};
    ncm.cbSize = sizeof(ncm);
    LOGFONTW lf = {};
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        lf = ncm.lfMessageFont;
    } else {
        lf.lfHeight = -MulDiv(9, g_dpi, 72);
        wcscpy(lf.lfFaceName, g_isZh ? L"Microsoft YaHei UI" : L"Segoe UI");
    }
    lf.lfQuality = CLEARTYPE_QUALITY;
    g_fontNormal = CreateFontIndirectW(&lf);

    LOGFONTW lfTitle = lf;
    int baseH = (lf.lfHeight < 0) ? -lf.lfHeight : lf.lfHeight;
    if (baseH < 10) baseH = MulDiv(9, g_dpi, 72);
    lfTitle.lfHeight = -MulDiv(baseH, 138, 100);
    lfTitle.lfWeight = FW_SEMIBOLD;
    g_fontTitle = CreateFontIndirectW(&lfTitle);

    LOGFONTW lfSmall = lf;
    lfSmall.lfHeight = -MulDiv(baseH, 92, 100);
    g_fontSmall = CreateFontIndirectW(&lfSmall);

    LOGFONTW lfMono = {};
    lfMono.lfHeight = -MulDiv(85, g_dpi, 720);
    lfMono.lfWeight = FW_NORMAL;
    lfMono.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
    lfMono.lfQuality = CLEARTYPE_QUALITY;
    wcscpy(lfMono.lfFaceName, L"Consolas");
    g_fontLog = CreateFontIndirectW(&lfMono);
}

std::wstring BuildHeaderSubtitle() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    std::wstring osPart = (g_isZh ? nt.displayNameZh : nt.displayNameEn) +
                          (Is64BitOS() ? L(L" (64-bit)", L" (64 位)") : L(L" (32-bit)", L" (32 位)"));
    std::wstring verPart;
    if (g_isUpgrade) {
        if (!g_installedDriverVer.empty() && !g_isoMeta.driverVersion.empty() &&
            g_installedDriverVer != g_isoMeta.driverVersion) {
            verPart = L(L"Upgrade ", L"升级 ") + g_installedDriverVer + L" -> " + g_isoMeta.driverVersion;
        } else if (!g_isoMeta.driverVersion.empty()) {
            verPart = L(L"Upgrade / Repair · v", L"更新 / 修复 · v") + g_isoMeta.agentVersion +
                      L" (" + g_isoMeta.driverVersion + L")";
        } else {
            verPart = L(L"Upgrade · Agent v", L"更新 · 代理 v") + g_isoMeta.agentVersion;
        }
    } else {
        if (!g_isoMeta.driverVersion.empty()) {
            verPart = L(L"Install · v", L"安装 · v") + g_isoMeta.agentVersion +
                      L" (" + g_isoMeta.driverVersion + L")";
        } else {
            verPart = L(L"Install · Agent v", L"安装 · 代理 v") + g_isoMeta.agentVersion;
        }
    }
    return osPart + L"  ·  " + verPart;
}

void CreateWizardControls(HWND hwnd, HINSTANCE hInst) {
    auto setFont = [](HWND h, HFONT f) {
        if (h && f) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
    };

    // Header strip controls (white background, icon drawn via WM_PAINT at (16, 12) size 48x48)
    g_lblHeaderTitle = CreateWindowExW(0, L"STATIC",
        L(L"Virtual Aero Glass Guest Tools", L"Virtual Aero Glass 客户机工具"),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
        S(76), S(14), S(428), S(26), hwnd, reinterpret_cast<HMENU>(IDC_LBL_HEADER_TITLE), hInst, nullptr);
    setFont(g_lblHeaderTitle, g_fontTitle);

    std::wstring sub = BuildHeaderSubtitle();
    g_lblHeaderSub = CreateWindowExW(0, L"STATIC", sub.c_str(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
        S(76), S(42), S(428), S(20), hwnd, reinterpret_cast<HMENU>(IDC_LBL_HEADER_SUB), hInst, nullptr);
    setFont(g_lblHeaderSub, g_fontSmall);

    // Page 1: Welcome / Options
    g_lblIntro = CreateWindowExW(0, L"STATIC",
        g_isUpgrade
            ? L(L"This wizard will update Virtual Aero Glass Guest Tools on this Windows virtual machine:",
                L"此向导将更新此 Windows 虚拟机上的 Virtual Aero Glass 客户机工具：")
            : L(L"This wizard will install Virtual Aero Glass Guest Tools on this Windows virtual machine:",
                L"此向导将在此 Windows 虚拟机上安装 Virtual Aero Glass 客户机工具："),
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(20), S(88), S(480), S(32), hwnd, reinterpret_cast<HMENU>(IDC_LBL_INTRO), hInst, nullptr);
    setFont(g_lblIntro, g_fontNormal);

    WindowsNTVersion ntComp = GetWindowsNTVersion();
    const wchar_t* compEn =
        L"• WDDM 1.1 Aero Glass Display Driver (Direct3D 9Ex / 10.1 / 11)\r\n"
        L"• Guest Agent (Clipboard, Shared Folders Z:, Drag & Drop, DPI & Clock Sync)";
    const wchar_t* compZh =
        L"• WDDM 1.1 Aero Glass 显卡驱动 (Direct3D 9Ex / 10.1 / 11)\r\n"
        L"• 客户机代理（剪贴板、共享文件夹 Z:、文件拖放、DPI 与时钟同步）";
    if (ntComp.major < 6 || (ntComp.major == 6 && ntComp.minor == 0 && ntComp.build < 5000)) {
        compEn =
            L"• XDDM 2D Display Driver (Bochs VBE High-Resolution Support)\r\n"
            L"• Guest Agent (Clipboard, Shared Folders Z:, Drag & Drop, DPI & Clock Sync)";
        compZh =
            L"• XDDM 2D 显卡驱动（Bochs VBE 高分辨率支持）\r\n"
            L"• 客户机代理（剪贴板、共享文件夹 Z:、文件拖放、DPI 与时钟同步）";
    } else if (ntComp.major == 6 && ntComp.minor == 0) {
        compEn =
            L"• WDDM 1.0 Aero Glass Display Driver (Direct3D 9Ex / 10 / 10.1 / 11)\r\n"
            L"• Guest Agent (Clipboard, Shared Folders Z:, Drag & Drop, DPI & Clock Sync)";
        compZh =
            L"• WDDM 1.0 Aero Glass 显卡驱动 (Direct3D 9Ex / 10 / 10.1 / 11)\r\n"
            L"• 客户机代理（剪贴板、共享文件夹 Z:、文件拖放、DPI 与时钟同步）";
    } else if (ntComp.major >= 10) {
        compEn =
            L"• WDDM 2.x 3D Display Driver (Direct3D 9Ex / 10.1 / 11)\r\n"
            L"• Guest Agent (Clipboard, Shared Folders Z:, Drag & Drop, DPI & Clock Sync)";
        compZh =
            L"• WDDM 2.x 3D 显卡驱动 (Direct3D 9Ex / 10.1 / 11)\r\n"
            L"• 客户机代理（剪贴板、共享文件夹 Z:、文件拖放、DPI 与时钟同步）";
    } else if (ntComp.major == 6 && ntComp.minor >= 2) {
        compEn =
            L"• WDDM 1.2/1.3 3D Display Driver (Direct3D 9Ex / 10.1 / 11)\r\n"
            L"• Guest Agent (Clipboard, Shared Folders Z:, Drag & Drop, DPI & Clock Sync)";
        compZh =
            L"• WDDM 1.2/1.3 3D 显卡驱动 (Direct3D 9Ex / 10.1 / 11)\r\n"
            L"• 客户机代理（剪贴板、共享文件夹 Z:、文件拖放、DPI 与时钟同步）";
    }
    g_lblComponents = CreateWindowExW(0, L"STATIC",
        L(compEn, compZh),
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(28), S(124), S(468), S(42), hwnd, reinterpret_cast<HMENU>(IDC_LBL_COMPONENTS), hInst, nullptr);
    setFont(g_lblComponents, g_fontNormal);

    g_chkTls = CreateWindowExW(0, L"BUTTON",
        L(L"Enable Modern HTTPS (TLS 1.2 && updated Root CAs)",
          L"启用现代 HTTPS（TLS 1.2 与最新根证书）"),
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        S(20), S(182), S(480), S(22), hwnd, reinterpret_cast<HMENU>(IDC_CHK_TLS), hInst, nullptr);
    setFont(g_chkTls, g_fontNormal);

    bool tlsSupported = IsWin7OrVista();
    bool preVistaTls = IsPreVistaKernel() || (ntComp.major == 6 && ntComp.minor == 0 && ntComp.build < 6000);
    if (tlsSupported) {
        SendMessageW(g_chkTls, BM_SETCHECK, g_opts.enableTlsFix ? BST_CHECKED : BST_UNCHECKED, 0);
    } else {
        SendMessageW(g_chkTls, BM_SETCHECK, BST_UNCHECKED, 0);
        EnableWindow(g_chkTls, FALSE);
    }

    g_lblTlsNote = CreateWindowExW(0, L"STATIC",
        tlsSupported
            ? L(L"Enables TLS 1.2 in Schannel/WinHTTP and installs modern Root CA certificates.",
                L"在 Schannel/WinHTTP 中启用 TLS 1.2 并导入最新根证书机构列表。")
            : (preVistaTls
                   ? L(L"Schannel TLS 1.2 is not supported on this version of Windows.",
                       L"此版本 Windows 不支持原生 Schannel TLS 1.2。")
                   : L(L"Already built into this version of Windows — no registry changes needed.",
                       L"此版本 Windows 已内置现代 TLS 1.2，无需修改注册表。")),
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(38), S(206), S(462), S(32), hwnd, reinterpret_cast<HMENU>(IDC_LBL_TLS_NOTE), hInst, nullptr);
    setFont(g_lblTlsNote, g_fontSmall);

    g_chkWinSat = CreateWindowExW(0, L"BUTTON",
        L(L"Schedule one-time Aero performance assessment (winsat formal) at next logon",
          L"在下次登录后运行一次 Aero 性能评估 (winsat formal)"),
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        S(20), S(246), S(480), S(22), hwnd, reinterpret_cast<HMENU>(IDC_CHK_WINSAT), hInst, nullptr);
    setFont(g_chkWinSat, g_fontNormal);
    SendMessageW(g_chkWinSat, BM_SETCHECK, g_opts.scheduleWinSat ? BST_CHECKED : BST_UNCHECKED, 0);

    g_lblWinSatNote = CreateWindowExW(0, L"STATIC",
        g_hasWinSatFormal
            ? L(L"An Aero performance rating already exists on this VM (unchecked by default on upgrade).",
                L"此虚拟机已完成过 Aero 性能评估（更新时默认不勾选）。")
            : L(L"Activates Windows 7 / Vista Aero Glass transparency automatically after reboot.",
                L"重启后自动激活 Windows 7 / Vista Aero Glass 毛玻璃特效。"),
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(38), S(270), S(462), S(28), hwnd, reinterpret_cast<HMENU>(IDC_LBL_WINSAT_NOTE), hInst, nullptr);
    setFont(g_lblWinSatNote, g_fontSmall);

    g_lblWinFspNotice = CreateWindowExW(0, L"STATIC",
        L(L"Includes WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp).",
          L"包含 WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)。"),
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(20), S(302), S(480), S(30), hwnd, reinterpret_cast<HMENU>(IDC_LBL_WINFSP_NOTICE), hInst, nullptr);
    setFont(g_lblWinFspNotice, g_fontSmall);

    // Page 2: Installing
    g_lblStep = CreateWindowExW(0, L"STATIC",
        L(L"Preparing installation...", L"正在准备安装..."),
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(20), S(88), S(480), S(22), hwnd, reinterpret_cast<HMENU>(IDC_LBL_STEP), hInst, nullptr);
    setFont(g_lblStep, g_fontNormal);

    g_progress = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
        WS_CHILD | PBS_SMOOTH,
        S(20), S(114), S(480), S(18), hwnd, reinterpret_cast<HMENU>(IDC_PROGRESS), hInst, nullptr);
    SendMessageW(g_progress, PBM_SETRANGE32, 0, 100);
    SendMessageW(g_progress, PBM_SETPOS, 0, 0);

    g_editLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VSCROLL | ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        S(20), S(142), S(480), S(182), hwnd, reinterpret_cast<HMENU>(IDC_EDIT_LOG), hInst, nullptr);
    setFont(g_editLog, g_fontLog);

    // Page 3: Complete / Error
    g_lblDoneTitle = CreateWindowExW(0, L"STATIC", L"",
        WS_CHILD | SS_LEFT | SS_NOPREFIX,
        S(20), S(88), S(480), S(26), hwnd, reinterpret_cast<HMENU>(IDC_LBL_DONE_TITLE), hInst, nullptr);
    setFont(g_lblDoneTitle, g_fontTitle);

    g_editSummary = CreateWindowExW(0, L"EDIT", L"",
        WS_CHILD | WS_VSCROLL | ES_LEFT | ES_MULTILINE | ES_READONLY,
        S(20), S(122), S(480), S(164), hwnd, reinterpret_cast<HMENU>(IDC_EDIT_SUMMARY), hInst, nullptr);
    setFont(g_editSummary, g_fontNormal);

    g_chkReboot = CreateWindowExW(0, L"BUTTON",
        L(L"Restart Windows now", L"立即重启 Windows"),
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        S(20), S(296), S(480), S(24), hwnd, reinterpret_cast<HMENU>(IDC_CHK_REBOOT), hInst, nullptr);
    setFont(g_chkReboot, g_fontNormal);

    // Bottom button bar
    g_btnPrimary = CreateWindowExW(0, L"BUTTON", L(L"Install", L"安装"),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        S(304), S(350), S(96), S(26), hwnd, reinterpret_cast<HMENU>(IDC_BTN_PRIMARY), hInst, nullptr);
    setFont(g_btnPrimary, g_fontNormal);

    g_btnSecondary = CreateWindowExW(0, L"BUTTON", L(L"Cancel", L"取消"),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        S(408), S(350), S(92), S(26), hwnd, reinterpret_cast<HMENU>(IDC_BTN_SECONDARY), hInst, nullptr);
    setFont(g_btnSecondary, g_fontNormal);
}

void AppendLogToEditControl(const std::wstring& line) {
    if (!g_editLog) return;
    int len = GetWindowTextLengthW(g_editLog);
    SendMessageW(g_editLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    std::wstring chunk = (len > 0 ? L"\r\n" : L"") + line;
    SendMessageW(g_editLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(chunk.c_str()));
    SendMessageW(g_editLog, EM_SCROLLCARET, 0, 0);
}

void ReleaseInstallerMutex() {
    if (g_installerMutex) {
        ReleaseMutex(g_installerMutex);
        CloseHandle(g_installerMutex);
        g_installerMutex = nullptr;
    }
}

LRESULT CALLBACK SetupWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            CreateWizardControls(hwnd, cs->hInstance);
            ShowWizardPage(WizardPage::Welcome);
            return 0;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps = {};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rcClient = {};
            GetClientRect(hwnd, &rcClient);

            // Top white header strip
            RECT rcHeader = { 0, 0, rcClient.right, S(72) };
            FillRect(hdc, &rcHeader, g_whiteBrush);

            // 48x48 crisp app icon
            if (g_iconBig) {
                DrawIconEx(hdc, S(16), S(12), g_iconBig, S(48), S(48), 0, nullptr, DI_NORMAL);
            }

            // Subtle header & footer divider lines
            HPEN pen = CreatePen(PS_SOLID, 1, RGB(217, 217, 217));
            HPEN oldPen = static_cast<HPEN>(SelectObject(hdc, pen));
            MoveToEx(hdc, 0, S(72), nullptr);
            LineTo(hdc, rcClient.right, S(72));
            MoveToEx(hdc, 0, S(338), nullptr);
            LineTo(hdc, rcClient.right, S(338));
            SelectObject(hdc, oldPen);
            DeleteObject(pen);

            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            if (ctrl == g_lblHeaderTitle || ctrl == g_lblHeaderSub) {
                SetBkColor(hdc, RGB(255, 255, 255));
                SetTextColor(hdc, (ctrl == g_lblHeaderSub) ? RGB(90, 90, 90) : RGB(20, 20, 20));
                return reinterpret_cast<LRESULT>(g_whiteBrush);
            }
            if (ctrl == g_lblTlsNote || ctrl == g_lblWinSatNote || ctrl == g_lblWinFspNotice) {
                SetTextColor(hdc, RGB(96, 96, 96));
            } else {
                SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
            }
            if (ctrl == g_editLog) {
                SetBkColor(hdc, GetSysColor(COLOR_WINDOW));
                return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
            }
            SetBkColor(hdc, GetSysColor(COLOR_BTNFACE));
            return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_BTNFACE));
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == IDC_CHK_REBOOT && code == BN_CLICKED && g_page == WizardPage::Complete) {
                UpdatePrimaryButtonForCompletePage();
                return 0;
            }
            if ((id == IDC_BTN_SECONDARY || id == IDCANCEL) && code == BN_CLICKED) {
                if (g_page != WizardPage::Installing) {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            if ((id == IDC_BTN_PRIMARY || id == IDOK) && code == BN_CLICKED) {
                if (g_page == WizardPage::Installing) return 0;
                if (g_page == WizardPage::Welcome) {
                    g_opts.enableTlsFix = IsWin7OrVista() &&
                        (SendMessageW(g_chkTls, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    g_opts.scheduleWinSat =
                        (SendMessageW(g_chkWinSat, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    ShowWizardPage(WizardPage::Installing);
                    std::thread(RunInstallationWorker).detach();
                } else if (g_page == WizardPage::Complete) {
                    bool doReboot = g_outcome.succeeded &&
                        (SendMessageW(g_chkReboot, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    ReleaseInstallerMutex();
                    if (doReboot) {
                        TriggerWindowsRestart();
                    }
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            break;
        }
        case WM_APP_LOG_LINE: {
            auto* line = reinterpret_cast<std::wstring*>(lParam);
            if (line) {
                AppendLogToEditControl(*line);
                delete line;
            }
            return 0;
        }
        case WM_APP_PROGRESS: {
            int pct = (int)wParam;
            auto* text = reinterpret_cast<std::wstring*>(lParam);
            if (g_progress) SendMessageW(g_progress, PBM_SETPOS, (WPARAM)pct, 0);
            if (text) {
                if (g_lblStep) SetWindowTextW(g_lblStep, text->c_str());
                delete text;
            }
            return 0;
        }
        case WM_APP_INSTALL_DONE: {
            ShowWizardPage(WizardPage::Complete);
            return 0;
        }
        case WM_CLOSE: {
            if (g_page == WizardPage::Installing) {
                MessageBeep(MB_OK);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_DESTROY: {
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

HANDLE AcquireInstallerMutex(bool& outAlreadyExists) {
    outAlreadyExists = false;
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    // Allow SYSTEM, Administrators full access, and Everyone SYNCHRONIZE so non-elevated vag-agent can detect it.
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;WD)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.lpSecurityDescriptor = sd;
    }
    HANDLE h = CreateMutexW(sd ? &sa : nullptr, TRUE, L"Global\\VAGGuestToolsInstaller");
    DWORD err = GetLastError();
    if (sd) LocalFree(sd);
    if (h && err == ERROR_ALREADY_EXISTS) {
        outAlreadyExists = true;
        CloseHandle(h);
        return nullptr;
    }
    return h;
}

void ParseCommandLine() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return;
    bool explicitNoTls = false;
    bool explicitNoWinSat = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        for (auto& ch : arg) ch = (wchar_t)towlower(ch);
        if (arg == L"/quiet" || arg == L"-quiet" || arg == L"/q" || arg == L"/s") {
            g_opts.quiet = true;
        } else if (arg == L"/norestart" || arg == L"-norestart") {
            g_opts.noRestart = true;
        } else if (arg == L"/notlsfix" || arg == L"-notlsfix") {
            explicitNoTls = true;
        } else if (arg == L"/nowinsat" || arg == L"-nowinsat") {
            explicitNoWinSat = true;
        } else if (arg == L"/nodriver" || arg == L"-nodriver") {
            g_opts.noDriver = true;
        } else if (arg == L"/enable-dev-harness" || arg == L"-enable-dev-harness") {
            g_opts.enableDevHarness = true;
        }
    }
    LocalFree(argv);

    g_opts.enableTlsFix = IsWin7OrVista() && !explicitNoTls;
    g_opts.scheduleWinSat = IsWin7OrVista() && !g_hasWinSatFormal && !explicitNoWinSat;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    // Enable DPI awareness dynamically (Vista+)
    if (HMODULE hUser = GetModuleHandleW(L"user32.dll")) {
        typedef BOOL(WINAPI* PFN_SetProcessDPIAware)(void);
        auto fn = reinterpret_cast<PFN_SetProcessDPIAware>(GetProcAddress(hUser, "SetProcessDPIAware"));
        if (fn) fn();
    }

    g_isZh = (PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE);

    LoadIsoMetadata();
    ParseCommandLine();

    bool alreadyRunning = false;
    g_installerMutex = AcquireInstallerMutex(alreadyRunning);
    if (alreadyRunning) {
        if (!g_opts.quiet) {
            MessageBoxW(nullptr,
                        L(L"Virtual Aero Glass Guest Tools Setup is already running.",
                          L"Virtual Aero Glass 客户机工具安装程序已在运行中。"),
                        L(L"Virtual Aero Glass Guest Tools", L"Virtual Aero Glass 客户机工具"),
                        MB_OK | MB_ICONINFORMATION);
        }
        return 1;
    }

    if (g_opts.quiet) {
        RunInstallationWorker();
        ReleaseInstallerMutex();
        if (!g_outcome.succeeded) return 1;
        return g_outcome.needsReboot ? ERROR_SUCCESS_REBOOT_REQUIRED : 0;
    }

    INITCOMMONCONTROLSEX icc = {};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icc);

    HDC hdc = GetDC(nullptr);
    if (hdc) {
        g_dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        if (g_dpi < 72 || g_dpi > 480) g_dpi = 96;
        ReleaseDC(nullptr, hdc);
    }

    CreateWizardFonts();
    g_whiteBrush = CreateSolidBrush(RGB(255, 255, 255));
    g_iconBig = static_cast<HICON>(LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON),
                                              IMAGE_ICON, S(48), S(48), LR_DEFAULTCOLOR));
    g_iconSmall = static_cast<HICON>(LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON),
                                                IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                                GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));

    const wchar_t* kClassName = L"VAGGuestToolsSetupWizard";
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = SetupWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = g_iconBig;
    wc.hIconSm = g_iconSmall;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT rc = { 0, 0, S(520), S(390) };
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    int winW = rc.right - rc.left;
    int winH = rc.bottom - rc.top;

    RECT work = {};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int x = work.left + ((work.right - work.left) - winW) / 2;
    int y = work.top + ((work.bottom - work.top) - winH) / 2;

    g_mainHwnd = CreateWindowExW(
        0, kClassName,
        L(L"Virtual Aero Glass Guest Tools Setup", L"Virtual Aero Glass 客户机工具安装程序"),
        style, x, y, winW, winH, nullptr, nullptr, hInstance, nullptr);

    if (!g_mainHwnd) {
        ReleaseInstallerMutex();
        return 1;
    }

    if (g_iconBig) SendMessageW(g_mainHwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(g_iconBig));
    if (g_iconSmall) SendMessageW(g_mainHwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(g_iconSmall));

    ShowWindow(g_mainHwnd, nCmdShow ? nCmdShow : SW_SHOW);
    UpdateWindow(g_mainHwnd);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_mainHwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    ReleaseInstallerMutex();
    if (g_fontNormal) DeleteObject(g_fontNormal);
    if (g_fontTitle) DeleteObject(g_fontTitle);
    if (g_fontSmall) DeleteObject(g_fontSmall);
    if (g_fontLog) DeleteObject(g_fontLog);
    if (g_whiteBrush) DeleteObject(g_whiteBrush);
    if (g_iconBig) DestroyIcon(g_iconBig);
    if (g_iconSmall) DestroyIcon(g_iconSmall);

    if (g_page == WizardPage::Complete) {
        if (!g_outcome.succeeded) return 1;
        return g_outcome.needsReboot ? ERROR_SUCCESS_REBOOT_REQUIRED : 0;
    }
    return 0;
}
