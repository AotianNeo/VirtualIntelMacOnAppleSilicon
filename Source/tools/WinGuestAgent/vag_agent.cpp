#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <gdiplus.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <winhttp.h>
#include <winnetwk.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <sddl.h>
#include <aclapi.h>
#include <tlhelp32.h>
#include <ntsecapi.h>
#include <taskschd.h>

#include "../WinGuestTools/Setup/driver_verify_logic.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "mpr.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")

namespace {

constexpr UINT WM_APP_APPLY_CLIPBOARD = WM_APP + 1;
constexpr UINT WM_APP_QUIT_AGENT = WM_APP + 2;
constexpr size_t kMaxClipTextBytes = 1024 * 1024;
constexpr size_t kMaxClipImageBytes = 4 * 1024 * 1024;
constexpr size_t kMaxIncomingLineBytes = 12 * 1024 * 1024;

// ---------------- UTF-8 / UTF-16 helpers ----------------

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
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

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

// ---------------- Base64 ----------------

std::string Base64Encode(const uint8_t* data, size_t len) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < len) v |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)data[i + 2];
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kTbl[v & 0x3F] : '=');
    }
    return out;
}

bool Base64Decode(const std::string& in, std::vector<uint8_t>& out) {
    static int kRev[256];
    static bool init = false;
    if (!init) {
        std::fill(std::begin(kRev), std::end(kRev), -1);
        const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < 64; ++i) kRev[(unsigned char)tbl[i]] = i;
        init = true;
    }
    out.clear();
    out.reserve((in.size() / 4) * 3);
    uint32_t val = 0;
    int bits = -8;
    for (unsigned char c : in) {
        if (c == '=' || c == ' ' || c == '\r' || c == '\n' || c == '\t') continue;
        int d = kRev[c];
        if (d < 0) return false;
        val = (val << 6) | (uint32_t)d;
        bits += 6;
        if (bits >= 0) {
            out.push_back((uint8_t)((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return true;
}

// ---------------- Minimal RFC 8259 JSON parser ----------------

struct JsonValue {
    enum Type { JNull, JBool, JNumber, JString, JArray, JObject };
    Type type = JNull;
    bool boolVal = false;
    double numVal = 0.0;
    int64_t intVal = 0;
    std::string strVal;
    std::vector<JsonValue> arrVal;
    std::map<std::string, JsonValue> objVal;

    const JsonValue* Get(const char* key) const {
        if (type != JObject) return nullptr;
        auto it = objVal.find(key);
        return it == objVal.end() ? nullptr : &it->second;
    }
    std::string Str(const char* key, const std::string& def = "") const {
        const JsonValue* v = Get(key);
        return (v && v->type == JString) ? v->strVal : def;
    }
    bool Bool(const char* key, bool def = false) const {
        const JsonValue* v = Get(key);
        return (v && v->type == JBool) ? v->boolVal : def;
    }
    int64_t Int(const char* key, int64_t def = 0) const {
        const JsonValue* v = Get(key);
        return (v && v->type == JNumber) ? v->intVal : def;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& src) : s_(src) {}
    bool Parse(JsonValue& out) {
        SkipWs();
        if (!ParseValue(out)) return false;
        SkipWs();
        return pos_ == s_.size();
    }
private:
    const std::string& s_;
    size_t pos_ = 0;

    void SkipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n'))
            ++pos_;
    }
    bool Consume(char c) {
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == c) { ++pos_; return true; }
        return false;
    }
    static void AppendCodePoint(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back((char)cp);
        } else if (cp <= 0x7FF) {
            out.push_back((char)(0xC0 | (cp >> 6)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back((char)(0xE0 | (cp >> 12)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            out.push_back((char)(0xF0 | (cp >> 18)));
            out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        }
    }
    bool ParseHex4(uint32_t& val) {
        if (pos_ + 4 > s_.size()) return false;
        val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f') val |= (uint32_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= (uint32_t)(c - 'A' + 10);
            else return false;
        }
        return true;
    }
    bool ParseString(std::string& out) {
        SkipWs();
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if ((unsigned char)c < 0x20) return false;
            if (c != '\\') { out.push_back(c); continue; }
            if (pos_ >= s_.size()) return false;
            char esc = s_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!ParseHex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        uint32_t lo = 0;
                        if (!ParseHex4(lo)) return false;
                        if (lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                        } else {
                            AppendCodePoint(out, cp);
                            cp = lo;
                        }
                    }
                    AppendCodePoint(out, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }
    bool ParseNumber(JsonValue& out) {
        SkipWs();
        size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit((unsigned char)s_[pos_])) return false;
        while (pos_ < s_.size() && std::isdigit((unsigned char)s_[pos_])) ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (pos_ >= s_.size() || !std::isdigit((unsigned char)s_[pos_])) return false;
            while (pos_ < s_.size() && std::isdigit((unsigned char)s_[pos_])) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !std::isdigit((unsigned char)s_[pos_])) return false;
            while (pos_ < s_.size() && std::isdigit((unsigned char)s_[pos_])) ++pos_;
        }
        std::string sub = s_.substr(start, pos_ - start);
        out.type = JsonValue::JNumber;
        out.numVal = std::strtod(sub.c_str(), nullptr);
        out.intVal = std::strtoll(sub.c_str(), nullptr, 10);
        return true;
    }
    bool ParseValue(JsonValue& out) {
        SkipWs();
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '"') {
            out.type = JsonValue::JString;
            return ParseString(out.strVal);
        }
        if (c == '{') {
            ++pos_;
            out.type = JsonValue::JObject;
            out.objVal.clear();
            if (Consume('}')) return true;
            while (true) {
                std::string key;
                if (!ParseString(key)) return false;
                if (!Consume(':')) return false;
                JsonValue val;
                if (!ParseValue(val)) return false;
                out.objVal[std::move(key)] = std::move(val);
                if (Consume('}')) return true;
                if (!Consume(',')) return false;
            }
        }
        if (c == '[') {
            ++pos_;
            out.type = JsonValue::JArray;
            out.arrVal.clear();
            if (Consume(']')) return true;
            while (true) {
                JsonValue val;
                if (!ParseValue(val)) return false;
                out.arrVal.push_back(std::move(val));
                if (Consume(']')) return true;
                if (!Consume(',')) return false;
            }
        }
        if (s_.compare(pos_, 4, "true") == 0) { pos_ += 4; out.type = JsonValue::JBool; out.boolVal = true; return true; }
        if (s_.compare(pos_, 5, "false") == 0) { pos_ += 5; out.type = JsonValue::JBool; out.boolVal = false; return true; }
        if (s_.compare(pos_, 4, "null") == 0) { pos_ += 4; out.type = JsonValue::JNull; return true; }
        return ParseNumber(out);
    }
};

// ---------------- Global agent state ----------------

struct ClipboardApplyPayload {
    bool isImage = false;
    std::wstring text;
    std::vector<uint8_t> pngData;
};

struct InlineDropState {
    std::string dropId;
    std::wstring destDir;
    std::wstring topLevelPath;
    std::wstring targetPath;
    std::string displayName;
    uint64_t totalBytes = 0;
    uint64_t bytesWritten = 0;
    uint64_t lastReportBytes = 0;
    ULONGLONG lastReportTick = 0;
    HANDLE file = INVALID_HANDLE_VALUE;
    bool active = false;
};

struct ActiveWebDavDrop {
    std::atomic<bool> cancelled{false};
};

std::mutex g_sendMutex;
std::deque<std::string> g_sendQueue;
HANDLE g_sendEvent = nullptr;
HANDLE g_stopEvent = nullptr;
std::atomic<bool> g_stopping{false};
std::atomic<bool> g_comConnected{false};
std::atomic<bool> g_hostSeenOnCom2{false};
std::atomic<bool> g_gdiplusReady{false};
std::atomic<bool> g_serviceMode{false};
std::atomic<bool> g_devRpcCliFlag{false};
bool g_usingClipboardViewer = false;
bool g_clipViewerReady = false;
HWND g_nextClipboardViewer = nullptr;
HWND g_hwnd = nullptr;

UINT g_pngFormat = 0;
DWORD g_lastAppliedSeq = 0;
std::atomic<bool> g_applyingClipboard{false};
std::atomic<uint64_t> g_clipSeq{0};

std::mutex g_statusSigMutex;
std::string g_lastStatusSignature;

void ResetStatusSignature() {
    std::lock_guard<std::mutex> lock(g_statusSigMutex);
    g_lastStatusSignature.clear();
}
std::mutex g_inlineDropMutex;
InlineDropState g_inlineDrop;
std::mutex g_activeDropsMutex;
std::map<std::string, std::shared_ptr<ActiveWebDavDrop>> g_activeWebDavDrops;
std::deque<std::string> g_cancelledDropIds;

void EnqueueMessage(const std::string& jsonLine) {
    if (!g_comConnected.load()) return;
    {
        std::lock_guard<std::mutex> lock(g_sendMutex);
        if (g_sendQueue.size() >= 256) {
            // Avoid unbounded memory growth if host stops reading.
            g_sendQueue.pop_front();
        }
        g_sendQueue.push_back(jsonLine + "\n");
    }
    if (g_sendEvent) SetEvent(g_sendEvent);
}

void EnqueueProgressMessage(const std::string& jsonLine) {
    if (!g_comConnected.load()) return;
    {
        std::lock_guard<std::mutex> lock(g_sendMutex);
        if (g_sendQueue.size() >= 32) {
            return;
        }
        g_sendQueue.push_back(jsonLine + "\n");
    }
    if (g_sendEvent) SetEvent(g_sendEvent);
}

// ---------------- System status & IP enumeration ----------------

std::vector<std::string> CollectGuestIPv4s() {
    std::vector<std::string> result;
    ULONG size = 16384;
    std::vector<uint8_t> buf(size);
    PIP_ADAPTER_ADDRESSES addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    DWORD rc = GetAdaptersAddresses(AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, addrs, &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        rc = GetAdaptersAddresses(AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, addrs, &size);
    }
    if (rc != NO_ERROR) return result;
    for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            wchar_t ipBuf[64] = {};
            if (!InetNtopW(AF_INET, &sin->sin_addr, ipBuf, 64)) continue;
            std::string ip = WideToUtf8(ipBuf);
            if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0 || ip == "0.0.0.0") continue;
            if (std::find(result.begin(), result.end(), ip) == result.end()) result.push_back(ip);
        }
    }
    return result;
}

std::string CurrentWebDavDrive() {
    wchar_t remote[1024] = {};
    DWORD len = 1024;
    DWORD rc = WNetGetConnectionW(L"Z:", remote, &len);
    if (rc == NO_ERROR || rc == ERROR_CONNECTION_UNAVAIL) return "Z:";
    if (GetDriveTypeW(L"Z:\\") == DRIVE_REMOTE) return "Z:";
    return "";
}

std::string CurrentMountedDrive() {
    return CurrentWebDavDrive();
}

static constexpr const char* kAgentVersion = "2.2";

// ---------------- DPI (U14), Mouse Accel & TLS 1.2 (U15) helpers ----------------

int ClampDpiForCurrentOs(int dpi);
bool HasVistaKernelCurrentOs();

void EnableProcessDpiAwareness() {
    HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
    if (!hUser32) hUser32 = LoadLibraryW(L"user32.dll");
    if (hUser32) {
        typedef BOOL(WINAPI* PFN_SetProcessDpiAwarenessContext)(HANDLE);
        auto fnCtx = reinterpret_cast<PFN_SetProcessDpiAwarenessContext>(
            GetProcAddress(hUser32, "SetProcessDpiAwarenessContext"));
        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4 (Win10 1703+)
        if (fnCtx && fnCtx(reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4)))) {
            return;
        }
    }
    HMODULE hShcore = LoadLibraryW(L"shcore.dll");
    if (hShcore) {
        typedef HRESULT(WINAPI* PFN_SetProcessDpiAwareness)(int);
        auto fnSh = reinterpret_cast<PFN_SetProcessDpiAwareness>(
            GetProcAddress(hShcore, "SetProcessDpiAwareness"));
        // PROCESS_PER_MONITOR_DPI_AWARE = 2 (Win8.1+)
        bool ok = (fnSh && SUCCEEDED(fnSh(2)));
        FreeLibrary(hShcore);
        if (ok) return;
    }
    if (hUser32) {
        typedef BOOL(WINAPI* PFN_SetProcessDPIAware)(void);
        auto fn = reinterpret_cast<PFN_SetProcessDPIAware>(GetProcAddress(hUser32, "SetProcessDPIAware"));
        if (fn) fn();
    }
}

int ReadActiveSessionDpi() {
    // Prefer Win8.1+ per-monitor effective DPI (tracks live Settings changes on Win8.1/10/11).
    HMODULE hShcore = LoadLibraryW(L"shcore.dll");
    if (hShcore) {
        typedef HRESULT(WINAPI* PFN_GetDpiForMonitor)(HMONITOR, int, UINT*, UINT*);
        auto fnMon = reinterpret_cast<PFN_GetDpiForMonitor>(GetProcAddress(hShcore, "GetDpiForMonitor"));
        if (fnMon) {
            POINT origin = {0, 0};
            HMONITOR hMon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
            UINT dpiX = 0, dpiY = 0;
            if (hMon && SUCCEEDED(fnMon(hMon, 0 /* MDT_EFFECTIVE_DPI */, &dpiX, &dpiY)) &&
                dpiX >= 72 && dpiX <= 480) {
                FreeLibrary(hShcore);
                return (int)dpiX;
            }
        }
        FreeLibrary(hShcore);
    }
    HDC hdc = GetDC(nullptr);
    if (!hdc) return 96;
    int dpi = GetDeviceCaps(hdc, LOGPIXELSX);
    ReleaseDC(nullptr, hdc);
    return (dpi >= 72 && dpi <= 480) ? dpi : 96;
}

int ReadGuestDpi() {
    HKEY hk = nullptr;
    DWORD dpi = 96;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD type = 0, val = 0, cb = sizeof(val);
        if (RegQueryValueExW(hk, L"LogPixels", nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
            type == REG_DWORD && val >= 72 && val <= 480) {
            dpi = val;
        }
        RegCloseKey(hk);
    }
    return (int)dpi;
}

bool ReadSmbiosOemStringValue(const char* prefix, std::string& outVal) {
    outVal.clear();
    if (!prefix || !*prefix) return false;
    size_t prefixLen = strlen(prefix);
    typedef UINT(WINAPI* PFN_GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD);
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    auto pGetFirmwareTable = hKernel32
        ? reinterpret_cast<PFN_GetSystemFirmwareTable>(GetProcAddress(hKernel32, "GetSystemFirmwareTable"))
        : nullptr;
    if (!pGetFirmwareTable) return false; // Not exported on Windows XP x86 (5.1.2600) / Win2000
    static constexpr DWORD kRsmbSignature = 0x52534D42u; // 'RSMB'
    UINT needed = pGetFirmwareTable(kRsmbSignature, 0, nullptr, 0);
    if (needed < 12 || needed > 4 * 1024 * 1024) return false;
    std::vector<BYTE> buf(needed);
    UINT got = pGetFirmwareTable(kRsmbSignature, 0, buf.data(), needed);
    if (got < 12 || got > needed) return false;

    DWORD tableLen = 0;
    memcpy(&tableLen, buf.data() + 4, sizeof(tableLen));
    size_t tableOff = 8;
    size_t tableEnd = std::min<size_t>(got, tableOff + (size_t)tableLen);
    size_t pos = tableOff;
    while (pos + 4 <= tableEnd) {
        BYTE type = buf[pos];
        BYTE len = buf[pos + 1];
        if (len < 4 || pos + len > tableEnd) break;
        size_t strPos = pos + len;
        if (type == 11) {
            while (strPos < tableEnd) {
                if (buf[strPos] == 0) {
                    strPos++;
                    break;
                }
                size_t sStart = strPos;
                while (strPos < tableEnd && buf[strPos] != 0) strPos++;
                std::string s(reinterpret_cast<const char*>(buf.data() + sStart), strPos - sStart);
                if (s.size() > prefixLen && s.compare(0, prefixLen, prefix) == 0) {
                    outVal = s.substr(prefixLen);
                    return true;
                }
                if (strPos < tableEnd && buf[strPos] == 0) strPos++;
            }
        } else {
            while (strPos + 1 < tableEnd) {
                if (buf[strPos] == 0 && buf[strPos + 1] == 0) {
                    strPos += 2;
                    break;
                }
                strPos++;
            }
            if (strPos >= tableEnd) break;
        }
        // Advance past double-NUL terminator for type 11 as well
        if (type == 11) {
            if (strPos < tableEnd && buf[strPos] == 0) strPos++;
        }
        pos = strPos;
        if (type == 127) break; // End-of-Table
    }
    return false;
}

int ReadSmbiosDesiredDpi() {
    std::string valStr;
    if (!ReadSmbiosOemStringValue("VAG_DPI=", valStr)) return 0;
    int val = atoi(valStr.c_str());
    if (val == 96 || val == 120 || val == 144 || val == 192) return val;
    return 0;
}

// Returns -1 when absent, 0 to disable Windows "Enhance pointer precision", 1 to enable.
int ReadSmbiosDesiredMouseAccel() {
    std::string valStr;
    if (!ReadSmbiosOemStringValue("VAG_MOUSE_ACCEL=", valStr)) return -1;
    if (valStr == "0") return 0;
    if (valStr == "1") return 1;
    return -1;
}

bool ApplyGuestMouseAccel(bool enableAccel) {
    // Windows SPI_SETMOUSE {threshold1, threshold2, accel}: {0,0,0} = OFF, {6,10,1} = standard ON.
    int params[3] = { enableAccel ? 6 : 0, enableAccel ? 10 : 0, enableAccel ? 1 : 0 };
    return SystemParametersInfoW(SPI_SETMOUSE, 0, params, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE) != FALSE;
}

bool EnablePrivilegeByName(const wchar_t* privName) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid = {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, privName, &luid)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        ok = (GetLastError() == ERROR_SUCCESS);
    }
    CloseHandle(token);
    return ok;
}

bool WriteDpiToUserHive(HKEY hUserRoot, int dpi, bool& outChanged) {
    outChanged = false;
    HKEY hk = nullptr;
    if (RegCreateKeyExW(hUserRoot, L"Control Panel\\Desktop", 0, nullptr, 0,
                        KEY_READ | KEY_SET_VALUE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    DWORD existing = 0, type = 0, cb = sizeof(existing);
    bool hasExisting = (RegQueryValueExW(hk, L"LogPixels", nullptr, &type,
                                         reinterpret_cast<LPBYTE>(&existing), &cb) == ERROR_SUCCESS &&
                        type == REG_DWORD);
    DWORD existingWin8 = 0, w8Type = 0, w8Cb = sizeof(existingWin8);
    bool hasWin8 = (RegQueryValueExW(hk, L"Win8DpiScaling", nullptr, &w8Type,
                                     reinterpret_cast<LPBYTE>(&existingWin8), &w8Cb) == ERROR_SUCCESS &&
                    w8Type == REG_DWORD);
    DWORD dwDpi = (DWORD)dpi;
    DWORD dwWin8 = (dpi != 96) ? 1u : 0u;
    bool ok = true;
    if (!hasExisting || existing != dwDpi || !hasWin8 || existingWin8 != dwWin8) {
        LONG w1 = RegSetValueExW(hk, L"LogPixels", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwDpi), sizeof(dwDpi));
        RegSetValueExW(hk, L"Win8DpiScaling", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwWin8), sizeof(dwWin8));
        ok = (w1 == ERROR_SUCCESS);
        if (ok) outChanged = true;
    }
    RegCloseKey(hk);
    if (ok && outChanged) {
        HKEY hkMetrics = nullptr;
        if (RegCreateKeyExW(hUserRoot, L"Control Panel\\Desktop\\WindowMetrics", 0, nullptr, 0,
                            KEY_SET_VALUE, nullptr, &hkMetrics, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(hkMetrics, L"AppliedDPI", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwDpi), sizeof(dwDpi));
            RegCloseKey(hkMetrics);
        }
    }
    return ok;
}

std::wstring GetProgramDataVagDir();

bool ApplyPreLogonDpiFromSmbios() {
    if (!HasVistaKernelCurrentOs()) {
        return true;
    }
    int desiredDpi = ReadSmbiosDesiredDpi();
    if (desiredDpi != 96 && desiredDpi != 120 && desiredDpi != 144 && desiredDpi != 192) {
        return true;
    }
    desiredDpi = ClampDpiForCurrentOs(desiredDpi);
    EnablePrivilegeByName(SE_BACKUP_NAME);
    EnablePrivilegeByName(SE_RESTORE_NAME);

    HKEY hProfiles = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                      0, KEY_READ, &hProfiles) != ERROR_SUCCESS) {
        return false;
    }

    int loadedUpdates = 0, offlineUpdates = 0, skipped = 0, errors = 0;
    for (DWORD idx = 0; ; ++idx) {
        wchar_t sidName[256] = {};
        DWORD sidLen = 256;
        LONG rc = RegEnumKeyExW(hProfiles, idx, sidName, &sidLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (wcsncmp(sidName, L"S-1-5-21-", 9) != 0) continue;

        HKEY hLiveUser = nullptr;
        if (RegOpenKeyExW(HKEY_USERS, sidName, 0, KEY_READ | KEY_WRITE, &hLiveUser) == ERROR_SUCCESS) {
            bool changed = false;
            if (WriteDpiToUserHive(hLiveUser, desiredDpi, changed)) {
                if (changed) loadedUpdates++;
                else skipped++;
            } else {
                errors++;
            }
            RegCloseKey(hLiveUser);
            continue;
        }

        HKEY hProfile = nullptr;
        if (RegOpenKeyExW(hProfiles, sidName, 0, KEY_READ, &hProfile) != ERROR_SUCCESS) continue;
        wchar_t rawPath[MAX_PATH] = {};
        DWORD pType = 0, pBytes = sizeof(rawPath) - sizeof(wchar_t);
        LONG prc = RegQueryValueExW(hProfile, L"ProfileImagePath", nullptr, &pType,
                                    reinterpret_cast<LPBYTE>(rawPath), &pBytes);
        RegCloseKey(hProfile);
        if (prc != ERROR_SUCCESS || (pType != REG_SZ && pType != REG_EXPAND_SZ)) continue;

        wchar_t expanded[MAX_PATH] = {};
        if (ExpandEnvironmentStringsW(rawPath, expanded, MAX_PATH) == 0) continue;
        std::wstring ntuser = std::wstring(expanded) + L"\\NTUSER.DAT";
        if (GetFileAttributesW(ntuser.c_str()) == INVALID_FILE_ATTRIBUTES) continue;

        static const wchar_t* kTmpMount = L"VAG_PRELOGON_DPI";
        RegUnLoadKeyW(HKEY_USERS, kTmpMount);
        LONG lrc = RegLoadKeyW(HKEY_USERS, kTmpMount, ntuser.c_str());
        if (lrc != ERROR_SUCCESS) {
            errors++;
            continue;
        }
        HKEY hTmp = nullptr;
        if (RegOpenKeyExW(HKEY_USERS, kTmpMount, 0, KEY_READ | KEY_WRITE, &hTmp) == ERROR_SUCCESS) {
            bool changed = false;
            if (WriteDpiToUserHive(hTmp, desiredDpi, changed)) {
                if (changed) {
                    RegFlushKey(hTmp);
                    offlineUpdates++;
                } else {
                    skipped++;
                }
            } else {
                errors++;
            }
            RegCloseKey(hTmp);
        } else {
            errors++;
        }
        RegUnLoadKeyW(HKEY_USERS, kTmpMount);
    }
    RegCloseKey(hProfiles);

    // Best-effort diagnostic breadcrumb in %ProgramData%\VirtualAeroGlass\prelogon_dpi.log
    std::wstring dataDir = GetProgramDataVagDir();
    CreateDirectoryW(dataDir.c_str(), nullptr);
    std::wstring logPath = dataDir + L"\\prelogon_dpi.log";
    HANDLE hf = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        std::string line = "desiredDpi=" + std::to_string(desiredDpi) +
                           " offlineUpdates=" + std::to_string(offlineUpdates) +
                           " loadedUpdates=" + std::to_string(loadedUpdates) +
                           " skipped=" + std::to_string(skipped) +
                           " errors=" + std::to_string(errors) + "\r\n";
        DWORD written = 0;
        WriteFile(hf, line.data(), (DWORD)line.size(), &written, nullptr);
        CloseHandle(hf);
    }
    return errors == 0;
}

static SERVICE_STATUS_HANDLE g_dpiServiceStatusHandle = nullptr;

VOID WINAPI DpiServiceCtrlHandler(DWORD ctrlCode) {
    if (ctrlCode == SERVICE_CONTROL_STOP && g_dpiServiceStatusHandle) {
        SERVICE_STATUS st = {};
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        st.dwCurrentState = SERVICE_STOPPED;
        SetServiceStatus(g_dpiServiceStatusHandle, &st);
    }
}

VOID WINAPI DpiServiceMain(DWORD, LPWSTR*) {
    g_dpiServiceStatusHandle = RegisterServiceCtrlHandlerW(L"VAGPreLogonDPI", DpiServiceCtrlHandler);
    if (!g_dpiServiceStatusHandle) return;
    SERVICE_STATUS st = {};
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    st.dwCurrentState = SERVICE_RUNNING;
    st.dwControlsAccepted = SERVICE_ACCEPT_STOP;
    SetServiceStatus(g_dpiServiceStatusHandle, &st);

    ApplyPreLogonDpiFromSmbios();

    st.dwCurrentState = SERVICE_STOPPED;
    st.dwControlsAccepted = 0;
    st.dwWin32ExitCode = NO_ERROR;
    SetServiceStatus(g_dpiServiceStatusHandle, &st);
}

bool RunPreLogonDpiService() {
    wchar_t svcName[] = L"VAGPreLogonDPI";
    SERVICE_TABLE_ENTRYW table[] = {
        {svcName, DpiServiceMain},
        {nullptr, nullptr}
    };
    return StartServiceCtrlDispatcherW(table) != FALSE;
}

bool ApplyWellKnownProgramDataAcl(const std::wstring& dirPath) {
    // Well-Known SIDs (OS-language independent, works on XP SP3 -> Win10 22H2):
    // SY = LocalSystem (Full), BA = Builtin Administrators (Full), BU = Builtin Users (Modify: 0x1301bf)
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

static SERVICE_STATUS_HANDLE g_agentServiceStatusHandle = nullptr;
static const wchar_t* const kGlobalInteractiveMutexName = L"Global\\VAGGuestAgentInteractiveMutex";
static const wchar_t* const kGlobalYieldEventName = L"Global\\VAGGuestAgentYieldToInteractive";
static const wchar_t* const kGlobalExpressProgressEventName = L"Global\\VAGExpressProgressEvent";
static HANDLE g_interactiveMutex = nullptr;
static HANDLE g_yieldToInteractiveEvent = nullptr;
static bool g_ownsInteractiveMutex = false;
static std::atomic<uint64_t> g_stageTmpSeq{0};

PSECURITY_DESCRIPTOR CreateCrossSessionSyncSd(const wchar_t* daclSddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    std::wstring withMic = std::wstring(daclSddl) + L"S:(ML;;NW;;;ME)";
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(withMic.c_str(), SDDL_REVISION_1, &sd, nullptr) && sd) {
        return sd;
    }
    sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(daclSddl, SDDL_REVISION_1, &sd, nullptr) && sd) {
        return sd;
    }
    return nullptr;
}

HANDLE CreateOrOpenGlobalInteractiveMutex(bool createIfMissing) {
    HANDLE h = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kGlobalInteractiveMutexName);
    if (h || !createIfMissing) return h;
    PSECURITY_DESCRIPTOR sd = CreateCrossSessionSyncSd(L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100001;;;AU)");
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    h = CreateMutexW(sd ? &sa : nullptr, FALSE, kGlobalInteractiveMutexName);
    if (sd) LocalFree(sd);
    return h;
}

HANDLE CreateOrOpenGlobalYieldEvent(bool createIfMissing) {
    HANDLE h = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, kGlobalYieldEventName);
    if (h || !createIfMissing) return h;
    PSECURITY_DESCRIPTOR sd = CreateCrossSessionSyncSd(L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;AU)");
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    h = CreateEventW(sd ? &sa : nullptr, TRUE, FALSE, kGlobalYieldEventName);
    if (sd) LocalFree(sd);
    return h;
}

HANDLE CreateOrOpenGlobalExpressProgressEvent(bool createIfMissing) {
    HANDLE h = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, kGlobalExpressProgressEventName);
    if (!h && !createIfMissing) {
        // Medium-IL interactive listeners only need SYNCHRONIZE to wait on the auto-reset event.
        h = OpenEventW(SYNCHRONIZE, FALSE, kGlobalExpressProgressEventName);
    }
    if (h || !createIfMissing) return h;
    PSECURITY_DESCRIPTOR sd = CreateCrossSessionSyncSd(L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;AU)");
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    h = CreateEventW(sd ? &sa : nullptr, FALSE, FALSE, kGlobalExpressProgressEventName);
    if (sd) LocalFree(sd);
    return h;
}

// Called exclusively on the interactive agent's Com2TransportLoop thread (Win32 mutex thread affinity).
void AcquireInteractiveCom2Priority() {
    if (!g_interactiveMutex) {
        g_interactiveMutex = CreateOrOpenGlobalInteractiveMutex(true);
    }
    if (g_interactiveMutex && !g_ownsInteractiveMutex) {
        DWORD w = WaitForSingleObject(g_interactiveMutex, 100);
        if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) {
            g_ownsInteractiveMutex = true;
        }
    }
    if (!g_yieldToInteractiveEvent) {
        g_yieldToInteractiveEvent = CreateOrOpenGlobalYieldEvent(true);
    }
    if (g_ownsInteractiveMutex && g_yieldToInteractiveEvent) {
        SetEvent(g_yieldToInteractiveEvent);
    }
}

// Called exclusively on the interactive agent's Com2TransportLoop thread AFTER closing COM2.
void ReleaseInteractiveCom2Priority() {
    if (g_yieldToInteractiveEvent) {
        if (g_ownsInteractiveMutex) ResetEvent(g_yieldToInteractiveEvent);
        CloseHandle(g_yieldToInteractiveEvent);
        g_yieldToInteractiveEvent = nullptr;
    }
    if (g_interactiveMutex) {
        if (g_ownsInteractiveMutex) {
            ReleaseMutex(g_interactiveMutex);
            g_ownsInteractiveMutex = false;
        }
        CloseHandle(g_interactiveMutex);
        g_interactiveMutex = nullptr;
    }
}

void Com2TransportLoop();
bool IsDevRpcEnabled();
void DevExecServicePipeLoop();

DWORD WINAPI AgentServiceCtrlHandlerEx(DWORD ctrlCode, DWORD eventType, LPVOID, LPVOID) {
    if (ctrlCode == SERVICE_CONTROL_STOP || ctrlCode == SERVICE_CONTROL_SHUTDOWN) {
        if (g_agentServiceStatusHandle) {
            SERVICE_STATUS st = {};
            st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            st.dwCurrentState = SERVICE_STOP_PENDING;
            st.dwWaitHint = 5000;
            SetServiceStatus(g_agentServiceStatusHandle, &st);
        }
        g_stopping.store(true);
        if (g_stopEvent) SetEvent(g_stopEvent);
        return NO_ERROR;
    }
    if (ctrlCode == SERVICE_CONTROL_POWEREVENT) {
        if (eventType == PBT_APMRESUMEAUTOMATIC || eventType == PBT_APMRESUMESUSPEND) {
            g_hostSeenOnCom2.store(false);
        }
        return NO_ERROR;
    }
    if (ctrlCode == SERVICE_CONTROL_INTERROGATE) {
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

VOID WINAPI AgentServiceMain(DWORD, LPWSTR*) {
    g_agentServiceStatusHandle = RegisterServiceCtrlHandlerExW(
        L"VAGGuestAgentService", AgentServiceCtrlHandlerEx, nullptr);
    if (!g_agentServiceStatusHandle) return;

    SERVICE_STATUS st = {};
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    st.dwCurrentState = SERVICE_START_PENDING;
    st.dwWaitHint = 5000;
    SetServiceStatus(g_agentServiceStatusHandle, &st);

    g_serviceMode.store(true);
    std::wstring dataDir = GetProgramDataVagDir();
    SHCreateDirectoryExW(nullptr, dataDir.c_str(), nullptr);
    ApplyWellKnownProgramDataAcl(dataDir);
    ApplyPreLogonDpiFromSmbios();

    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    g_sendEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_interactiveMutex = CreateOrOpenGlobalInteractiveMutex(true);
    g_yieldToInteractiveEvent = CreateOrOpenGlobalYieldEvent(true);
    g_stopping.store(false);

    st.dwCurrentState = SERVICE_RUNNING;
    st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT;
    st.dwWaitHint = 0;
    SetServiceStatus(g_agentServiceStatusHandle, &st);

    std::thread devPipeThread;
    if (IsDevRpcEnabled()) {
        devPipeThread = std::thread(DevExecServicePipeLoop);
    }

    Com2TransportLoop();

    if (devPipeThread.joinable()) devPipeThread.join();

    if (g_yieldToInteractiveEvent) { CloseHandle(g_yieldToInteractiveEvent); g_yieldToInteractiveEvent = nullptr; }
    if (g_interactiveMutex) { CloseHandle(g_interactiveMutex); g_interactiveMutex = nullptr; }
    if (g_sendEvent) { CloseHandle(g_sendEvent); g_sendEvent = nullptr; }
    if (g_stopEvent) { CloseHandle(g_stopEvent); g_stopEvent = nullptr; }
    WSACleanup();
    CoUninitialize();

    st.dwCurrentState = SERVICE_STOPPED;
    st.dwControlsAccepted = 0;
    st.dwWin32ExitCode = NO_ERROR;
    SetServiceStatus(g_agentServiceStatusHandle, &st);
}

bool RunAgentService() {
    wchar_t svcName[] = L"VAGGuestAgentService";
    SERVICE_TABLE_ENTRYW table[] = {
        {svcName, AgentServiceMain},
        {nullptr, nullptr}
    };
    return StartServiceCtrlDispatcherW(table) != FALSE;
}

bool Is64BitWindows() {
#if defined(_WIN64)
    return true;
#else
    typedef BOOL(WINAPI* PFN_IsWow64Process)(HANDLE, PBOOL);
    auto fn = reinterpret_cast<PFN_IsWow64Process>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process"));
    BOOL wow64 = FALSE;
    return fn && fn(GetCurrentProcess(), &wow64) && wow64 != FALSE;
#endif
}

REGSAM Native64RegFlag() {
    return Is64BitWindows() ? KEY_WOW64_64KEY : 0;
}

struct WindowsNTVersion {
    DWORD major = 0;
    DWORD minor = 0;
    DWORD build = 0;
    WORD  servicePackMajor = 0;
    BYTE  productType = VER_NT_WORKSTATION;
    std::string versionString;
};

bool HasVistaKernel(const WindowsNTVersion& nt) {
    // Longhorn pre-reset (6.0.3683..4093) uses XPDM / pre-Vista kernel; post-reset >= 5219 introduces Vista+ subsystems.
    return nt.major > 6 || (nt.major == 6 && (nt.minor > 0 || nt.build >= 5219));
}

bool IsLegacyTlsOs(const WindowsNTVersion& nt) {
    // Vista RTM+ / Server 2008 (6.0 >= 6000) and Win7 / Server 2008 R2 (6.1) need Schannel/WinHTTP TLS 1.2 opt-in.
    return (nt.major == 6 && nt.minor == 0 && nt.build >= 6000) || (nt.major == 6 && nt.minor == 1);
}

WindowsNTVersion GetWindowsNTVersion() {
    static const WindowsNTVersion cached = []() {
        WindowsNTVersion v;
        OSVERSIONINFOEXW osvx = {};
        osvx.dwOSVersionInfoSize = sizeof(osvx);
        bool got = false;
        HMODULE hNtDll = GetModuleHandleW(L"ntdll.dll");
        if (hNtDll) {
            typedef LONG(WINAPI* PFN_RtlGetVersionEx)(OSVERSIONINFOEXW*);
            auto fn = reinterpret_cast<PFN_RtlGetVersionEx>(GetProcAddress(hNtDll, "RtlGetVersion"));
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
        v.servicePackMajor = osvx.wServicePackMajor;
        v.productType = osvx.wProductType ? osvx.wProductType : VER_NT_WORKSTATION;
        v.versionString = std::to_string(v.major) + "." + std::to_string(v.minor);
        return v;
    }();
    return cached;
}

bool HasVistaKernelCurrentOs() {
    return HasVistaKernel(GetWindowsNTVersion());
}

// Mirror canonical Windows DPI capability milestones (VIMWindowsProfiles.h):
//   - Pre-WDDM (< 6000: XP / Win2k): 96 DPI (100%)
//   - WDDM 1.0..1.2 (6000..9599: Vista / Win7 / Win8.0): cap at 144 DPI (150%)
//   - WDDM 1.3+ HiDPI (>= 9600: Win8.1 / Win10 / Win11+): full 192 DPI (200%)
int ClampDpiForCurrentOs(int dpi) {
    WindowsNTVersion nt = GetWindowsNTVersion();
    bool isWddm = (nt.major > 6) || (nt.major == 6 && (nt.minor > 0 || nt.build >= 6000));
    if (!isWddm) return 96;
    bool supports200 = (nt.major >= 10) || (nt.major == 6 && (nt.minor > 3 || (nt.minor == 3 && nt.build >= 9600)));
    int maxDpi = supports200 ? 192 : 144;
    if (dpi > maxDpi) return maxDpi;
    if (dpi != 96 && dpi != 120 && dpi != 144 && dpi != 192) return 96;
    return dpi;
}

std::wstring GetNativeSystem32Path(const wchar_t* leaf) {
#if !defined(_WIN64)
    if (Is64BitWindows()) {
        wchar_t winDir[MAX_PATH] = {};
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
            std::wstring candidate = std::wstring(winDir) + L"\\Sysnative\\" + leaf;
            if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
                return candidate;
            }
        }
    }
#endif
    wchar_t sysDir[MAX_PATH] = {};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) > 0) {
        return std::wstring(sysDir) + L"\\" + leaf;
    }
    return std::wstring(L"C:\\Windows\\System32\\") + leaf;
}

bool GetSystemFileQuadVersion(const wchar_t* leaf, uint16_t outVer[4]) {
    if (!outVer) return false;
    outVer[0] = outVer[1] = outVer[2] = outVer[3] = 0;
    std::wstring path = GetNativeSystem32Path(leaf);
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

// Strict CBS installed check: requires CurrentState == 0x70 (Installed, post-reboot active)
// to prevent false positives on pre-reboot InstallPending (0x40) / Staged (0x60) packages.
bool HasCbsPackageInstalled(const wchar_t* const* lowerNeedles, size_t needleCount) {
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
        for (size_t i = 0; i < needleCount; ++i) {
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

struct KbStatusCache {
    bool kb3140245 = false;
    bool kb4019276 = false;
    bool kb4474419 = false;
    bool kb4490628 = false;
    ULONGLONG lastCheckTick = 0;
    bool initialized = false;
};
std::mutex g_kbCacheMutex;
KbStatusCache g_kbCache;

void QueryAllKbStatus(bool forceRefresh, bool& outKb3140245, bool& outKb4019276,
                      bool& outKb4474419, bool& outKb4490628) {
    std::lock_guard<std::mutex> lock(g_kbCacheMutex);
    ULONGLONG now = GetTickCount64();
    if (!forceRefresh && g_kbCache.initialized && (now - g_kbCache.lastCheckTick) < 30000ULL) {
        outKb3140245 = g_kbCache.kb3140245;
        outKb4019276 = g_kbCache.kb4019276;
        outKb4474419 = g_kbCache.kb4474419;
        outKb4490628 = g_kbCache.kb4490628;
        return;
    }
    WindowsNTVersion nt = GetWindowsNTVersion();
    bool kb7 = false;
    bool kbVista = false;
    bool kbSha2 = false;
    bool kbSsu = false;
    if (nt.major > 6 || (nt.major == 6 && nt.minor >= 2)) {
        // Win8.0+ / Win10+ natively support SHA-2 kernel code signing, servicing stack, and TLS 1.2.
        kb7 = true;
        kbSha2 = true;
        kbSsu = true;
    } else if (nt.major == 6 && nt.minor == 1) {
        static const wchar_t* kWin7TlsNeedles[] = { L"kb3140245", L"kb3125574" };
        kb7 = HasCbsPackageInstalled(kWin7TlsNeedles, 2) || (GetWinHttpFileVersionRevision() >= 23375);
        if (nt.build == 7601) {
            static const wchar_t* kWin7SsuNeedles[] = { L"kb4490628", L"kb4536952", L"kb4575903" };
            static const wchar_t* kWin7Sha2Needles[] = { L"kb4474419" };
            kbSsu = HasCbsPackageInstalled(kWin7SsuNeedles, 3);
            // Official Microsoft KB4474419-v3 (x64 & x86) VS_FIXEDFILEINFO floors:
            // ci.dll = 6.1.7601.24158 (manifest 24384), wintrust.dll = 6.1.7601.24382 (RTM = 17514).
            uint16_t ciVer[4] = {}, wtVer[4] = {};
            bool ciOk = GetSystemFileQuadVersion(L"ci.dll", ciVer) && IsQuadVersionAtLeast(ciVer, 6, 1, 7601, 24158);
            bool wtOk = GetSystemFileQuadVersion(L"wintrust.dll", wtVer) && IsQuadVersionAtLeast(wtVer, 6, 1, 7601, 24382);
            kbSha2 = HasCbsPackageInstalled(kWin7Sha2Needles, 1) && ciOk && wtOk;
        }
    } else if (nt.major == 6 && nt.minor == 0) {
        static const wchar_t* kVistaNeedles[] = { L"kb4019276" };
        // KB4019276 updates schannel.dll (and ncrypt/bcrypt/crypt32/secur32) to >= 6.0.6002.24088
        // (24216 on client refresh) while leaving winhttp.dll at RTM 6.0.6002.18005.
        uint16_t schVer[4] = {};
        bool schOk = GetSystemFileQuadVersion(L"schannel.dll", schVer) &&
                     IsQuadVersionAtLeast(schVer, 6, 0, 6002, 24088);
        kbVista = HasCbsPackageInstalled(kVistaNeedles, 1) || schOk;
    }
    g_kbCache.kb3140245 = kb7;
    g_kbCache.kb4019276 = kbVista;
    g_kbCache.kb4474419 = kbSha2;
    g_kbCache.kb4490628 = kbSsu;
    g_kbCache.lastCheckTick = now;
    g_kbCache.initialized = true;
    outKb3140245 = kb7;
    outKb4019276 = kbVista;
    outKb4474419 = kbSha2;
    outKb4490628 = kbSsu;
}

void QueryTlsKbStatus(bool forceRefresh, bool& outKb3140245, bool& outKb4019276) {
    bool sha2 = false, ssu = false;
    QueryAllKbStatus(forceRefresh, outKb3140245, outKb4019276, sha2, ssu);
}

bool IsKB3140245Present(bool forceRefresh = false) {
    bool kb7 = false, kbVista = false, sha2 = false, ssu = false;
    QueryAllKbStatus(forceRefresh, kb7, kbVista, sha2, ssu);
    return kb7;
}

bool IsKB4019276Present(bool forceRefresh = false) {
    bool kb7 = false, kbVista = false, sha2 = false, ssu = false;
    QueryAllKbStatus(forceRefresh, kb7, kbVista, sha2, ssu);
    return kbVista;
}

bool IsKB4474419Present(bool forceRefresh = false) {
    bool kb7 = false, kbVista = false, sha2 = false, ssu = false;
    QueryAllKbStatus(forceRefresh, kb7, kbVista, sha2, ssu);
    return sha2;
}

bool IsKB4490628Present(bool forceRefresh = false) {
    bool kb7 = false, kbVista = false, sha2 = false, ssu = false;
    QueryAllKbStatus(forceRefresh, kb7, kbVista, sha2, ssu);
    return ssu;
}

// ---------------- VirtIO-FS & Offline Updates Status Helpers ----------------

static const wchar_t* const kVirtioFsControlPipeName = L"\\\\.\\pipe\\VAGVirtioFsControl";
static const wchar_t* const kInstallUpdatesMutexName = L"Global\\VAGInstallUpdatesRunning";

struct VirtioFsStatus {
    std::string state = "unavailable";
    std::string reason;
    int shareCount = 0;
    std::string mountPoint = "Z:";
    bool deviceReady = false;
};

std::mutex g_virtioFsSyncMutex;
std::string g_lastVirtioFsState;
int g_lastVirtioFsShareCount = 0;
std::atomic<bool> g_installUpdatesInFlight{false};

bool FileExistsNormal(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool IsWinFspInstalled() {
    const bool is64 = Is64BitWindows();
    const wchar_t* dllLeaf = is64 ? L"\\bin\\winfsp-x64.dll" : L"\\bin\\winfsp-x86.dll";
    REGSAM views[2] = { is64 ? KEY_WOW64_32KEY : (REGSAM)0, Native64RegFlag() };
    for (int i = 0; i < 2; ++i) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WinFsp", 0, KEY_READ | views[i], &hk) == ERROR_SUCCESS) {
            wchar_t dirBuf[MAX_PATH] = {};
            DWORD type = 0, cb = sizeof(dirBuf) - sizeof(wchar_t);
            LONG rc = RegQueryValueExW(hk, L"InstallDir", nullptr, &type, reinterpret_cast<LPBYTE>(dirBuf), &cb);
            RegCloseKey(hk);
            if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && dirBuf[0]) {
                std::wstring base(dirBuf);
                while (!base.empty() && base.back() == L'\\') base.pop_back();
                if (FileExistsNormal(base + dllLeaf)) return true;
            }
        }
    }
    wchar_t pf[MAX_PATH] = {};
    if (is64 && GetEnvironmentVariableW(L"ProgramFiles(x86)", pf, MAX_PATH) > 0) {
        std::wstring base(pf);
        while (!base.empty() && base.back() == L'\\') base.pop_back();
        if (FileExistsNormal(base + L"\\WinFsp" + dllLeaf)) return true;
    }
    if (GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH) > 0) {
        std::wstring base(pf);
        while (!base.empty() && base.back() == L'\\') base.pop_back();
        if (FileExistsNormal(base + L"\\WinFsp" + dllLeaf)) return true;
    }
    return false;
}

bool IsVioFsDriverRegistered() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\VirtioFsDrv",
                      0, KEY_READ | Native64RegFlag(), &hk) == ERROR_SUCCESS) {
        RegCloseKey(hk);
        return true;
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\viofs",
                      0, KEY_READ | Native64RegFlag(), &hk) == ERROR_SUCCESS) {
        RegCloseKey(hk);
        return true;
    }
    return false;
}

bool QueryVirtioFsControlPipe(const char* commandLine, VirtioFsStatus& out) {
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 6; ++attempt) {
        hPipe = CreateFileW(
            kVirtioFsControlPipeName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(kVirtioFsControlPipeName, 500);
            continue;
        }
        return false;
    }
    if (hPipe == INVALID_HANDLE_VALUE) return false;

    HANDLE hEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEv) {
        CloseHandle(hPipe);
        return false;
    }

    std::string wire = commandLine ? commandLine : "QUERY_STATE\n";
    if (wire.empty() || wire.back() != '\n') wire.push_back('\n');

    OVERLAPPED ov = {};
    ov.hEvent = hEv;
    DWORD written = 0;
    BOOL wrOk = WriteFile(hPipe, wire.data(), (DWORD)wire.size(), &written, &ov);
    if (!wrOk) {
        if (GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(hEv, 3000) == WAIT_OBJECT_0) {
                wrOk = GetOverlappedResult(hPipe, &ov, &written, FALSE);
            } else {
                CancelIo(hPipe);
                DWORD ignored = 0;
                GetOverlappedResult(hPipe, &ov, &ignored, TRUE);
            }
        }
    }
    if (!wrOk || written != wire.size()) {
        CloseHandle(hEv);
        CloseHandle(hPipe);
        return false;
    }

    std::string resp;
    char buf[1024];
    ULONGLONG deadline = GetTickCount64() + 8000ULL;
    while (resp.size() < 8192) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) break;
        DWORD remainMs = (DWORD)(deadline - now);
        ResetEvent(hEv);
        ov = {};
        ov.hEvent = hEv;
        DWORD got = 0;
        BOOL rdOk = ReadFile(hPipe, buf, sizeof(buf), &got, &ov);
        if (!rdOk) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                if (WaitForSingleObject(hEv, remainMs) == WAIT_OBJECT_0) {
                    rdOk = GetOverlappedResult(hPipe, &ov, &got, FALSE);
                } else {
                    CancelIo(hPipe);
                    DWORD ignored = 0;
                    GetOverlappedResult(hPipe, &ov, &ignored, TRUE);
                    break;
                }
            } else {
                break;
            }
        }
        if (!rdOk || got == 0) break;
        resp.append(buf, got);
        size_t nl = resp.find('\n');
        if (nl != std::string::npos) {
            resp.resize(nl);
            break;
        }
    }
    CloseHandle(hEv);
    CloseHandle(hPipe);

    if (!resp.empty() && resp.back() == '\r') resp.pop_back();
    if (resp.empty()) return false;

    JsonValue jv;
    JsonParser jp(resp);
    if (!jp.Parse(jv) || jv.type != JsonValue::JObject) return false;
    std::string st = jv.Str("state");
    if (st.empty()) return false;
    out.state = st;
    out.reason = jv.Str("reason");
    out.shareCount = (int)jv.Int("shareCount", 0);
    std::string mp = jv.Str("mountPoint");
    if (!mp.empty()) out.mountPoint = mp;
    out.deviceReady = jv.Bool("deviceReady", false);
    return true;
}

VirtioFsStatus QueryVirtioFsStatus(bool syncFirst, bool forceKbRefresh) {
    VirtioFsStatus st;
    WindowsNTVersion nt = GetWindowsNTVersion();
    const bool supportsVirtioFs =
        (nt.major > 6) ||
        (nt.major == 6 && nt.minor >= 2) ||
        (nt.major == 6 && nt.minor == 1 && nt.build >= 7601);
    if (!supportsVirtioFs) {
        st.state = "unavailable";
        st.reason = "unsupported-os";
        return st;
    }

    bool kb7 = false, kbVista = false, kbSha2 = false, kbSsu = false;
    QueryAllKbStatus(forceKbRefresh, kb7, kbVista, kbSha2, kbSsu);
    if (nt.major == 6 && nt.minor == 1 && nt.build == 7601 && !kbSha2) {
        st.state = "unavailable";
        st.reason = "missing-kb4474419";
        return st;
    }

    if (!IsWinFspInstalled()) {
        st.state = "unavailable";
        st.reason = "winfsp-not-installed";
        return st;
    }

    DWORD svcState = 0;
    bool svcInstalled = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"VirtioFsSvc", SERVICE_QUERY_STATUS);
        if (svc) {
            svcInstalled = true;
            SERVICE_STATUS_PROCESS ssp = {};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                     reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                svcState = ssp.dwCurrentState;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    if (!svcInstalled) {
        st.state = "unavailable";
        st.reason = "service-not-installed";
        return st;
    }

    if (!IsVioFsDriverRegistered()) {
        st.state = "unavailable";
        st.reason = "viofs-driver-missing";
        return st;
    }

    if (svcState == SERVICE_START_PENDING) {
        st.state = "starting";
        st.reason = "";
        return st;
    }
    if (svcState != SERVICE_RUNNING) {
        st.state = "unavailable";
        st.reason = "service-stopped";
        return st;
    }

    if (!QueryVirtioFsControlPipe(syncFirst ? "SYNC_SHARES\n" : "QUERY_STATE\n", st)) {
        st.state = "unavailable";
        st.reason = "pipe-unavailable";
        st.shareCount = 0;
    }
    return st;
}

bool ClearStaleWebDavZDrive() {
    if (GetDriveTypeW(L"Z:\\") != DRIVE_REMOTE) {
        return false;
    }
    DWORD rc = WNetCancelConnection2W(L"Z:", CONNECT_UPDATE_PROFILE, TRUE);
    if (rc != NO_ERROR && rc != ERROR_NOT_CONNECTED) {
        rc = WNetCancelConnection2W(L"Z:", 0, TRUE);
    }
    return rc == NO_ERROR;
}

void NotifyComputerFolderUpdated() {
    LPITEMIDLIST pidl = nullptr;
    if (SUCCEEDED(SHGetSpecialFolderLocation(nullptr, CSIDL_DRIVES, &pidl)) && pidl) {
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_IDLIST | SHCNF_FLUSHNOWAIT, pidl, nullptr);
        CoTaskMemFree(pidl);
    }
}

void NotifyExplorerVirtioFsDriveChange(const std::string& prevState, int prevCount,
                                       const std::string& newState, int newCount,
                                       const std::string& mountPoint) {
    if (g_serviceMode.load()) return;
    std::wstring root = L"Z:\\";
    if (mountPoint.size() >= 2 && mountPoint[1] == ':') {
        root = std::wstring(1, (wchar_t)towupper((unsigned char)mountPoint[0])) + L":\\";
    }
    if (newState == "active" && (prevState != "active" || prevCount == 0)) {
        SHChangeNotify(SHCNE_DRIVEADD, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root.c_str(), nullptr);
        NotifyComputerFolderUpdated();
    } else if (prevState == "active" && newState != "active") {
        SHChangeNotify(SHCNE_DRIVEREMOVED, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root.c_str(), nullptr);
        NotifyComputerFolderUpdated();
    } else if (newState == "active" && prevState == "active" && newCount > 0) {
        SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root.c_str(), nullptr);
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root.c_str(), nullptr);
        NotifyComputerFolderUpdated();
    }
}

bool IsUpdatesRebootPending() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\VirtualAeroGlass\\Session",
                      0, KEY_READ | Native64RegFlag(), &hk) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, val = 0, cb = sizeof(val);
    bool pending = (RegQueryValueExW(hk, L"UpdatesRebootPending", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
                    type == REG_DWORD && val == 1);
    RegCloseKey(hk);
    return pending;
}

bool SetUpdatesRebootPendingVolatile() {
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
    rc = RegSetValueExW(hSession, L"UpdatesRebootPending", 0, REG_DWORD,
                        reinterpret_cast<const BYTE*>(&one), sizeof(one));
    RegCloseKey(hSession);
    return rc == ERROR_SUCCESS;
}

std::wstring GetVagRootDir() {
    wchar_t sysDrive[16] = {};
    if (GetEnvironmentVariableW(L"SystemDrive", sysDrive, 16) > 0 && sysDrive[0]) {
        std::wstring d = sysDrive;
        while (!d.empty() && d.back() == L'\\') d.pop_back();
        return d + L"\\vag";
    }
    return L"C:\\vag";
}

bool IsGuestUpdatesPending() {
    if (g_installUpdatesInFlight.load()) return true;
    HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, kInstallUpdatesMutexName);
    if (h) {
        CloseHandle(h);
        return true;
    }
    if (GetLastError() == ERROR_ACCESS_DENIED) return true;
    if (IsUpdatesRebootPending()) return true;
    std::wstring vagDir = GetVagRootDir();
    if (FileExistsNormal(vagDir + L"\\express-state.cfg") &&
        !FileExistsNormal(vagDir + L"\\express-complete.txt")) {
        return true;
    }
    return false;
}

std::string TrimAsciiWhitespace(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) ++start;
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) --end;
    return s.substr(start, end - start);
}

std::string ReadSmallUtf8File(const std::wstring& path, size_t maxBytes = 65536) {
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return "";
    LARGE_INTEGER sz = {};
    std::string out;
    if (GetFileSizeEx(hf, &sz) && sz.QuadPart > 0 && (uint64_t)sz.QuadPart <= maxBytes) {
        out.resize((size_t)sz.QuadPart);
        DWORD readBytes = 0;
        if (!ReadFile(hf, &out[0], (DWORD)out.size(), &readBytes, nullptr)) {
            out.clear();
        } else {
            out.resize(readBytes);
        }
    }
    CloseHandle(hf);
    return out;
}

// ---------------- Express telemetry, dynamic Aero/WTS/DWM queries ----------------

DWORD QueryActiveConsoleSessionIdDynamic() {
    typedef DWORD(WINAPI* PFN_WTSGetActiveConsoleSessionId)(void);
    static const PFN_WTSGetActiveConsoleSessionId fn = []() {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        return hK32 ? reinterpret_cast<PFN_WTSGetActiveConsoleSessionId>(
                          GetProcAddress(hK32, "WTSGetActiveConsoleSessionId"))
                    : nullptr;
    }();
    return fn ? fn() : 0xFFFFFFFFu;
}

bool QueryProcessSessionIdDynamic(DWORD pid, DWORD& outSessionId) {
    outSessionId = 0xFFFFFFFFu;
    typedef BOOL(WINAPI* PFN_ProcessIdToSessionId)(DWORD, DWORD*);
    static const PFN_ProcessIdToSessionId fn = []() {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        return hK32 ? reinterpret_cast<PFN_ProcessIdToSessionId>(
                          GetProcAddress(hK32, "ProcessIdToSessionId"))
                    : nullptr;
    }();
    return fn && fn(pid, &outSessionId) != FALSE;
}

bool QueryActiveConsoleSessionUserNameDynamic(DWORD sessionId, std::wstring& outUser) {
    outUser.clear();
    if (sessionId == 0xFFFFFFFFu) return false;
    typedef BOOL(WINAPI* PFN_WTSQuerySessionInformationW)(HANDLE, DWORD, DWORD, LPWSTR*, DWORD*);
    typedef void(WINAPI* PFN_WTSFreeMemory)(PVOID);
    struct WtsInfoApi {
        PFN_WTSQuerySessionInformationW queryInfo = nullptr;
        PFN_WTSFreeMemory freeMem = nullptr;
    };
    static const WtsInfoApi kWts = []() {
        WtsInfoApi api;
        HMODULE hWts = LoadLibraryW(L"wtsapi32.dll");
        if (hWts) {
            api.queryInfo = reinterpret_cast<PFN_WTSQuerySessionInformationW>(
                GetProcAddress(hWts, "WTSQuerySessionInformationW"));
            api.freeMem = reinterpret_cast<PFN_WTSFreeMemory>(
                GetProcAddress(hWts, "WTSFreeMemory"));
        }
        return api;
    }();
    if (!kWts.queryInfo || !kWts.freeMem) return false;
    LPWSTR buf = nullptr;
    DWORD bytes = 0;
    // WTS_CURRENT_SERVER_HANDLE = nullptr, WTSUserName = 5
    if (!kWts.queryInfo(nullptr, sessionId, 5u, &buf, &bytes) || !buf) {
        return false;
    }
    outUser = buf;
    kWts.freeMem(buf);
    return !outUser.empty();
}

bool IsDefaultUserOobeAccountName(const std::wstring& name) {
    if (name.size() < 11) return false;
    return _wcsnicmp(name.c_str(), L"defaultuser", 11) == 0;
}

bool ReadExpressCfgValue(const std::string& key, std::string& outVal);

bool IsWindowsOobeOrSetupActive(std::string* outReason = nullptr) {
    const REGSAM regRead = KEY_READ | Native64RegFlag();
    DWORD oobeInProgress = 0;
    HKEY hSetup = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Setup", 0, regRead, &hSetup) == ERROR_SUCCESS && hSetup) {
        DWORD type = 0, val = 0, cb = sizeof(val);
        if (RegQueryValueExW(hSetup, L"SystemSetupInProgress", nullptr, &type,
                             reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
            type == REG_DWORD && val != 0) {
            RegCloseKey(hSetup);
            if (outReason) *outReason = "SystemSetupInProgress";
            return true;
        }
        type = 0; val = 0; cb = sizeof(val);
        if (RegQueryValueExW(hSetup, L"OOBEInProgress", nullptr, &type,
                             reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
            type == REG_DWORD) {
            oobeInProgress = val;
        }
        RegCloseKey(hSetup);
    }

    HKEY hWinlogon = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                      0, regRead, &hWinlogon) == ERROR_SUCCESS && hWinlogon) {
        DWORD type = 0, cb = 0;
        if (RegQueryValueExW(hWinlogon, L"DefaultUserName", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t) && cb <= 1024) {
            std::wstring defUser(cb / sizeof(wchar_t), L'\0');
            if (RegQueryValueExW(hWinlogon, L"DefaultUserName", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(&defUser[0]), &cb) == ERROR_SUCCESS) {
                size_t nul = defUser.find(L'\0');
                if (nul != std::wstring::npos) defUser.resize(nul);
                if (IsDefaultUserOobeAccountName(defUser)) {
                    RegCloseKey(hWinlogon);
                    if (outReason) *outReason = "WinlogonDefaultUser";
                    return true;
                }
            }
        }
        RegCloseKey(hWinlogon);
    }

    DWORD activeSid = QueryActiveConsoleSessionIdDynamic();
    std::wstring activeUser;
    bool hasActiveUser = false;
    if (activeSid != 0xFFFFFFFFu && activeSid != 0) {
        hasActiveUser = QueryActiveConsoleSessionUserNameDynamic(activeSid, activeUser);
        if (hasActiveUser && IsDefaultUserOobeAccountName(activeUser)) {
            if (outReason) *outReason = "ActiveSessionDefaultUser";
            return true;
        }
    }

    if (oobeInProgress != 0) {
        // Distinguish Win10 OOBE (no real user or defaultuser0) from Vista/Win7/Win10 FirstLogonCommands
        // where the real target user is already signed into the active console session.
        if (!hasActiveUser) {
            if (outReason) *outReason = "OOBEInProgressNoActiveUser";
            return true;
        }
        std::string expectedUserUtf8;
        if (ReadExpressCfgValue("VAG_USERNAME", expectedUserUtf8) && !expectedUserUtf8.empty()) {
            std::wstring expectedUserW = Utf8ToWide(expectedUserUtf8);
            if (!expectedUserW.empty() && _wcsicmp(activeUser.c_str(), expectedUserW.c_str()) != 0) {
                if (outReason) *outReason = "OOBEInProgressUserMismatch";
                return true;
            }
        }
    }
    return false;
}

bool IsExplorerRunningInActiveConsoleSession(DWORD* outSessionId = nullptr) {
    DWORD sid = QueryActiveConsoleSessionIdDynamic();
    if (sid == 0xFFFFFFFFu) return false;
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (HasVistaKernel(nt) && sid == 0) return false;
    std::wstring activeUser;
    if (QueryActiveConsoleSessionUserNameDynamic(sid, activeUser) &&
        IsDefaultUserOobeAccountName(activeUser)) {
        return false;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
                DWORD procSid = 0xFFFFFFFFu;
                if (QueryProcessSessionIdDynamic(pe.th32ProcessID, procSid) && procSid == sid) {
                    found = true;
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (found && outSessionId) *outSessionId = sid;
    return found;
}

bool IsAeroGlassSupportedOnCurrentOs(std::string* outReason = nullptr) {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (nt.major > 6 || (nt.major == 6 && nt.minor >= 2)) {
        if (outReason) *outReason = "win8_or_newer";
        return false;
    }
    if (nt.major < 6 || (nt.major == 6 && nt.minor == 0 && nt.build < 6000)) {
        if (outReason) *outReason = "pre_vista";
        return false;
    }
    if (nt.productType != VER_NT_WORKSTATION) {
        if (outReason) *outReason = "server_sku";
        return false;
    }

    typedef BOOL(WINAPI* PFN_GetProductInfo)(DWORD, DWORD, DWORD, DWORD, PDWORD);
    static const PFN_GetProductInfo fnGetProductInfo = []() {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        return hK32 ? reinterpret_cast<PFN_GetProductInfo>(
                          GetProcAddress(hK32, "GetProductInfo"))
                    : nullptr;
    }();
    if (fnGetProductInfo) {
        DWORD productType = 0;
        if (fnGetProductInfo(nt.major, nt.minor, nt.servicePackMajor, 0, &productType)) {
            constexpr DWORD kProductHomeBasic = 0x00000002u;
            constexpr DWORD kProductHomeBasicN = 0x00000005u;
            constexpr DWORD kProductStarter = 0x0000000Bu;
            constexpr DWORD kProductStarterN = 0x0000002Fu;
            constexpr DWORD kProductStarterE = 0x00000042u;
            constexpr DWORD kProductHomeBasicE = 0x00000043u;
            if (productType == kProductStarter || productType == kProductStarterN ||
                productType == kProductStarterE || productType == kProductHomeBasic ||
                productType == kProductHomeBasicN || productType == kProductHomeBasicE) {
                if (outReason) *outReason = "edition_no_aero";
                return false;
            }
        }
    }
    if (outReason) *outReason = "supported";
    return true;
}

struct DynamicDwmApi {
    typedef HRESULT(WINAPI* PFN_DwmIsCompositionEnabled)(BOOL*);
    typedef HRESULT(WINAPI* PFN_DwmEnableComposition)(UINT);
    PFN_DwmIsCompositionEnabled isEnabled = nullptr;
    PFN_DwmEnableComposition enableComposition = nullptr;
};

const DynamicDwmApi& GetDynamicDwmApi() {
    static const DynamicDwmApi kApi = []() {
        DynamicDwmApi api;
        HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
        if (hDwm) {
            api.isEnabled = reinterpret_cast<DynamicDwmApi::PFN_DwmIsCompositionEnabled>(
                GetProcAddress(hDwm, "DwmIsCompositionEnabled"));
            api.enableComposition = reinterpret_cast<DynamicDwmApi::PFN_DwmEnableComposition>(
                GetProcAddress(hDwm, "DwmEnableComposition"));
        }
        return api;
    }();
    return kApi;
}

bool QueryDwmCompositionEnabled() {
    const DynamicDwmApi& api = GetDynamicDwmApi();
    if (!api.isEnabled) return false;
    BOOL enabled = FALSE;
    return SUCCEEDED(api.isEnabled(&enabled)) && enabled != FALSE;
}

bool TryEnableDwmComposition() {
    const DynamicDwmApi& api = GetDynamicDwmApi();
    if (!api.enableComposition) return false;
    // DWM_EC_ENABLECOMPOSITION = 1
    return SUCCEEDED(api.enableComposition(1u));
}

bool ReadExpressCfgValue(const std::string& key, std::string& outVal) {
    outVal.clear();
    std::string raw = ReadSmallUtf8File(GetVagRootDir() + L"\\express\\express.cfg", 32768);
    if (raw.empty()) return false;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        std::string line = (nl == std::string::npos) ? raw.substr(pos) : raw.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? raw.size() : (nl + 1);
        line = TrimAsciiWhitespace(line);
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = TrimAsciiWhitespace(line.substr(0, eq));
        if (_stricmp(k.c_str(), key.c_str()) == 0) {
            outVal = TrimAsciiWhitespace(line.substr(eq + 1));
            return true;
        }
    }
    return false;
}

std::string ReadExpressAeroStatusFile() {
    return TrimAsciiWhitespace(ReadSmallUtf8File(GetVagRootDir() + L"\\express-aero.status", 256));
}

struct ExpressProgressSnapshot {
    bool hasProgressFile = false;
    std::string rawJson;
    std::string phase;
    std::string detail;
    int64_t step = 0;
    int64_t total = 0;
    bool staged = false;
    std::string error;
    bool complete = false;
    bool aeroSupported = false;
    bool aeroEnabled = false;
    std::string aeroStatus = "pending";
    bool desktopReady = false;
};

ExpressProgressSnapshot ReadExpressProgressSnapshot() {
    ExpressProgressSnapshot snap;
    std::wstring vagDir = GetVagRootDir();
    snap.complete = FileExistsNormal(vagDir + L"\\express-complete.txt");

    std::string raw = TrimAsciiWhitespace(ReadSmallUtf8File(vagDir + L"\\express-progress.json", 16384));
    if (!raw.empty()) {
        JsonValue obj;
        JsonParser parser(raw);
        if (parser.Parse(obj) && obj.type == JsonValue::JObject) {
            snap.hasProgressFile = true;
            snap.rawJson = raw;
            snap.phase = obj.Str("phase");
            snap.detail = obj.Str("detail");
            snap.step = obj.Int("step", 0);
            snap.total = obj.Int("total", 0);
            snap.staged = obj.Bool("staged", false);
            snap.error = obj.Str("error");
        }
    }
    if (snap.complete && snap.phase.empty()) {
        snap.phase = "ready";
    }

    WindowsNTVersion nt = GetWindowsNTVersion();
    snap.aeroSupported = IsAeroGlassSupportedOnCurrentOs();

    DWORD mySid = 0xFFFFFFFFu;
    bool gotSid = QueryProcessSessionIdDynamic(GetCurrentProcessId(), mySid);
    bool inInteractiveSession = (!g_serviceMode.load() && (!HasVistaKernel(nt) || (gotSid && mySid != 0)));

    if (inInteractiveSession) {
        snap.desktopReady = (FindWindowW(L"Shell_TrayWnd", nullptr) != nullptr);
        snap.aeroEnabled = QueryDwmCompositionEnabled();
    } else {
        snap.desktopReady = IsExplorerRunningInActiveConsoleSession();
        std::string aeroFile = ReadExpressAeroStatusFile();
        if (aeroFile == "enabled") {
            snap.aeroEnabled = true;
        } else if (nt.major > 6 || (nt.major == 6 && nt.minor >= 2)) {
            snap.aeroEnabled = true;
        } else {
            snap.aeroEnabled = false;
        }
    }
    if (IsWindowsOobeOrSetupActive()) {
        snap.desktopReady = false;
    }

    std::string aeroFile = ReadExpressAeroStatusFile();
    if (!snap.aeroSupported) {
        snap.aeroStatus = "skipped";
    } else if (snap.aeroEnabled) {
        snap.aeroStatus = "enabled";
    } else if (snap.detail == "aero_skipped" || aeroFile == "skipped") {
        snap.aeroStatus = "skipped";
    } else if (snap.detail == "aero_unavailable" || aeroFile == "unavailable" ||
               snap.complete || snap.phase == "ready") {
        snap.aeroStatus = "unavailable";
    } else {
        snap.aeroStatus = "pending";
    }
    return snap;
}

std::string ReadRootCertBundleVersion() {
    std::wstring path = GetProgramDataVagDir() + L"\\root_certs.version";
    std::string raw = ReadSmallUtf8File(path, 512);
    // Strip UTF-8 BOM if present
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        raw.erase(0, 3);
    }
    return TrimAsciiWhitespace(raw);
}

bool IsGuestToolsInstallerRunning() {
    HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\VAGGuestToolsInstaller");
    if (h) {
        CloseHandle(h);
        return true;
    }
    return GetLastError() == ERROR_ACCESS_DENIED;
}

bool IsTlsRebootPending() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\VirtualAeroGlass\\Session",
                      0, KEY_READ | Native64RegFlag(), &hk) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, val = 0, cb = sizeof(val);
    bool pending = (RegQueryValueExW(hk, L"TLSRebootPending", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
                    type == REG_DWORD && val == 1);
    RegCloseKey(hk);
    return pending;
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

bool IsTls12Enabled() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (nt.major >= 10 || (nt.major == 6 && nt.minor >= 2)) {
        // Windows 10/11 enables TLS 1.2 natively unless explicitly disabled in Schannel.
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
                          0, KEY_READ | Native64RegFlag(), &hk) == ERROR_SUCCESS) {
            DWORD type = 0, enabled = 1, disabledByDef = 0, cb = sizeof(DWORD);
            bool hasEnabled = (RegQueryValueExW(hk, L"Enabled", nullptr, &type,
                                                reinterpret_cast<LPBYTE>(&enabled), &cb) == ERROR_SUCCESS &&
                               type == REG_DWORD);
            cb = sizeof(DWORD);
            bool hasDisabled = (RegQueryValueExW(hk, L"DisabledByDefault", nullptr, &type,
                                                 reinterpret_cast<LPBYTE>(&disabledByDef), &cb) == ERROR_SUCCESS &&
                                type == REG_DWORD);
            RegCloseKey(hk);
            if ((hasEnabled && enabled == 0) || (hasDisabled && disabledByDef == 1)) {
                return false;
            }
        }
        return true;
    }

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

std::wstring GetProgramDataVagDir() {
    wchar_t path[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, SHGFP_TYPE_CURRENT, path))) {
        return std::wstring(path) + L"\\VirtualAeroGlass";
    }
    wchar_t env[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"ProgramData", env, MAX_PATH) > 0) {
        return std::wstring(env) + L"\\VirtualAeroGlass";
    }
    return L"C:\\ProgramData\\VirtualAeroGlass";
}

bool RunHiddenProcessAndWait(const std::wstring& commandLine, DWORD timeoutMs, DWORD* outExitCode = nullptr) {
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    std::wstring mutableCmd = commandLine;
    if (!CreateProcessW(nullptr, &mutableCmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        return false;
    }
    DWORD waitRc = WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD exitCode = 0;
    if (waitRc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (outExitCode) *outExitCode = exitCode;
    return waitRc == WAIT_OBJECT_0;
}

std::string FormatOsFriendlyName(const WindowsNTVersion& nt) {
    const bool isServer = (nt.productType != VER_NT_WORKSTATION);
    if (nt.major == 5) {
        if (nt.minor == 0) return isServer ? "Windows 2000 Server" : "Windows 2000";
        if (nt.minor == 1) return (nt.build < 2600) ? "Windows Whistler Preview" : "Windows XP";
        if (nt.minor == 2) return isServer ? "Windows Server 2003" : "Windows XP x64";
    }
    if (nt.major == 6) {
        if (nt.minor == 0) {
            if (nt.build < 5000) return "Windows Longhorn (Pre-Reset)";
            if (nt.build < 6000) return "Windows Longhorn / Vista Preview";
            return isServer ? "Windows Server 2008" : "Windows Vista";
        }
        if (nt.minor == 1) {
            if (nt.build < 7600) return "Windows 7 Preview";
            return isServer ? "Windows Server 2008 R2" : "Windows 7";
        }
        if (nt.minor == 2) {
            if (nt.build < 9200) return "Windows 8 Preview";
            return isServer ? "Windows Server 2012" : "Windows 8";
        }
        if (nt.minor == 3) {
            if (nt.build < 9600) return "Windows 8.1 Preview";
            return isServer ? "Windows Server 2012 R2" : "Windows 8.1";
        }
        if (nt.minor == 4) {
            return "Windows 10 Technical Preview (NT 6.4)";
        }
    }
    if (nt.major == 10 && nt.minor == 0) {
        if (nt.build < 10240) return "Windows 10 Technical Preview";
        if (isServer) {
            if (nt.build >= 26000) return "Windows Server 2025";
            if (nt.build >= 20348) return "Windows Server 2022";
            if (nt.build >= 17763) return "Windows Server 2019";
            return "Windows Server 2016";
        }
        if (nt.build >= 21996) return "Windows 11";
        return "Windows 10";
    }
    return "Windows NT " + nt.versionString + " (Build " + std::to_string(nt.build) + ")";
}

bool IsDevRpcEnabled() {
    if (g_devRpcCliFlag.load()) return true;
    // Production-safe dual gate: requires BOTH HKLM registry opt-in AND ProgramData marker file.
    HKEY hKey = nullptr;
    DWORD val = 0, type = 0, cb = sizeof(val);
    bool regOk = false;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VirtualAeroGlass\\DevHarness", 0,
                      KEY_READ | Native64RegFlag(), &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hKey, L"EnableDevRpc", nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
            type == REG_DWORD && val == 1) {
            regOk = true;
        }
        RegCloseKey(hKey);
    }
    if (!regOk) return false;
    std::wstring marker = GetProgramDataVagDir() + L"\\dev_harness.enabled";
    DWORD attr = GetFileAttributesW(marker.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

void AppendExpressStatusJsonFields(std::string& j, const ExpressProgressSnapshot& ex) {
    j += ",\"expressTelemetry\":true";
    j += ",\"expressPhase\":" + JsonEscape(ex.phase);
    j += ",\"expressDetail\":" + JsonEscape(ex.detail);
    j += ",\"expressStep\":" + std::to_string(ex.step);
    j += ",\"expressTotalSteps\":" + std::to_string(ex.total);
    j += ",\"expressComplete\":" + std::string(ex.complete ? "true" : "false");
    j += ",\"expressError\":" + JsonEscape(ex.error);
    j += ",\"aeroSupported\":" + std::string(ex.aeroSupported ? "true" : "false");
    j += ",\"aeroEnabled\":" + std::string(ex.aeroEnabled ? "true" : "false");
    j += ",\"aeroStatus\":" + JsonEscape(ex.aeroStatus);
    j += ",\"desktopReady\":" + std::string(ex.desktopReady ? "true" : "false");
}

std::string ReadInstalledDisplayDriverVersion();

std::string BuildStatusJson(bool& outChanged, bool forceKbRefresh = false) {
    auto ips = CollectGuestIPv4s();
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    int dpi = ReadGuestDpi();
    int activeDpi = ReadActiveSessionDpi();
    std::string drvVer = ReadInstalledDisplayDriverVersion();
    WindowsNTVersion nt = GetWindowsNTVersion();
    bool isVistaPlus = HasVistaKernel(nt);
    bool tls12 = isVistaPlus ? IsTls12Enabled() : false;
    bool kb7 = false, kbVista = false, kb4474419 = false, kb4490628 = false;
    QueryAllKbStatus(forceKbRefresh, kb7, kbVista, kb4474419, kb4490628);
    VirtioFsStatus vfs;
    {
        // Serialize pipe query, stale WebDAV cleanup, and SHChangeNotify transitions with HandleVirtioFsSharesUpdatedWorker
        // so an older snapshot can never rewind g_lastVirtioFsState or emit a spurious SHCNE_DRIVEREMOVED.
        std::lock_guard<std::mutex> lock(g_virtioFsSyncMutex);
        vfs = QueryVirtioFsStatus(false, false);
        if (!g_serviceMode.load() && (vfs.state == "active" || vfs.state == "idle")) {
            ClearStaleWebDavZDrive();
        }
        if (!g_lastVirtioFsState.empty() &&
            (g_lastVirtioFsState != vfs.state || g_lastVirtioFsShareCount != vfs.shareCount)) {
            NotifyExplorerVirtioFsDriveChange(g_lastVirtioFsState, g_lastVirtioFsShareCount,
                                              vfs.state, vfs.shareCount, vfs.mountPoint);
        }
        g_lastVirtioFsState = vfs.state;
        g_lastVirtioFsShareCount = vfs.shareCount;
    }
    std::string drive;
    std::string transport = "none";
    if (vfs.state == "active") {
        drive = vfs.mountPoint.empty() ? "Z:" : vfs.mountPoint;
        transport = "virtiofs";
    } else if (vfs.state == "idle") {
        drive = "";
        transport = "virtiofs";
    } else {
        drive = CurrentWebDavDrive();
        if (!drive.empty()) transport = "webdav";
    }
    std::string certBundleVer = ReadRootCertBundleVersion();
    bool tlsReboot = isVistaPlus ? IsTlsRebootPending() : false;
    bool installerRunning = IsGuestToolsInstallerRunning();
    bool updatesPending = IsGuestUpdatesPending();
    ExpressProgressSnapshot ex = ReadExpressProgressSnapshot();
    bool svcMode = g_serviceMode.load();
    bool devRpc = IsDevRpcEnabled();
    const char* osArch = Is64BitWindows() ? "x64" : "x86";
    const char* osProductType = (nt.productType != VER_NT_WORKSTATION) ? "server" : "workstation";

    std::string sig;
    for (const auto& ip : ips) { sig += ip; sig.push_back(','); }
    sig += "|" + std::to_string(w) + "x" + std::to_string(h) + "|" + drive +
           "|" + std::to_string(dpi) + "/" + std::to_string(activeDpi) +
           "|" + drvVer +
           "|" + nt.versionString + "." + std::to_string(nt.build) + "/" + osArch +
           "|" + (tls12 ? "1" : "0") +
           "|" + (kb7 ? "1" : "0") + (kbVista ? "1" : "0") + (kb4474419 ? "1" : "0") + (kb4490628 ? "1" : "0") +
           "|" + certBundleVer +
           "|" + (tlsReboot ? "1" : "0") +
           "|" + (installerRunning ? "1" : "0") +
           "|" + (updatesPending ? "1" : "0") +
           "|" + vfs.state + "/" + vfs.reason + "/" + std::to_string(vfs.shareCount) + "/" + transport +
           "|" + (svcMode ? "1" : "0") + (devRpc ? "1" : "0") +
           "|" + ex.phase + "/" + ex.detail + "/" + std::to_string(ex.step) + "/" + std::to_string(ex.total) +
           "/" + (ex.complete ? "1" : "0") + "/" + ex.error +
           "/" + (ex.aeroSupported ? "1" : "0") + (ex.aeroEnabled ? "1" : "0") + "/" + ex.aeroStatus +
           "/" + (ex.desktopReady ? "1" : "0");
    {
        std::lock_guard<std::mutex> lock(g_statusSigMutex);
        outChanged = (sig != g_lastStatusSignature);
        if (outChanged) g_lastStatusSignature = sig;
    }

    std::string j = "{\"type\":\"status\",\"ips\":[";
    for (size_t i = 0; i < ips.size(); ++i) {
        if (i) j.push_back(',');
        j += JsonEscape(ips[i]);
    }
    j += "],\"screen\":[" + std::to_string(w) + "," + std::to_string(h) + "]";
    j += ",\"mountedDrive\":" + JsonEscape(drive);
    j += ",\"dpi\":" + std::to_string(dpi);
    j += ",\"activeDpi\":" + std::to_string(activeDpi);
    j += ",\"agentVersion\":" + JsonEscape(kAgentVersion);
    j += ",\"driverVersion\":" + JsonEscape(drvVer);
    j += ",\"os\":" + JsonEscape(FormatOsFriendlyName(nt));
    j += ",\"osVersion\":" + JsonEscape(nt.versionString);
    j += ",\"osMajor\":" + std::to_string(nt.major);
    j += ",\"osMinor\":" + std::to_string(nt.minor);
    j += ",\"osBuild\":" + std::to_string(nt.build);
    j += ",\"osServicePack\":" + std::to_string(nt.servicePackMajor);
    j += ",\"osProductType\":" + JsonEscape(osProductType);
    j += ",\"osArch\":" + JsonEscape(osArch);
    j += ",\"serviceMode\":" + std::string(svcMode ? "true" : "false");
    j += ",\"devRpcEnabled\":" + std::string(devRpc ? "true" : "false");
    j += ",\"tls12Enabled\":" + std::string(tls12 ? "true" : "false");
    j += ",\"tls12RegistryEnabled\":" + std::string(tls12 ? "true" : "false");
    j += ",\"kb3140245Present\":" + std::string(kb7 ? "true" : "false");
    j += ",\"kb4019276Present\":" + std::string(kbVista ? "true" : "false");
    j += ",\"kb4474419Present\":" + std::string(kb4474419 ? "true" : "false");
    j += ",\"kb4490628Present\":" + std::string(kb4490628 ? "true" : "false");
    j += ",\"guestUpdatesPending\":" + std::string(updatesPending ? "true" : "false");
    j += ",\"virtioFsState\":" + JsonEscape(vfs.state);
    j += ",\"virtioFsReason\":" + JsonEscape(vfs.reason);
    j += ",\"virtioFsShareCount\":" + std::to_string(vfs.shareCount);
    j += ",\"sharedFolderTransport\":" + JsonEscape(transport);
    j += ",\"rootCertBundleVersion\":" + JsonEscape(certBundleVer);
    j += ",\"tlsRebootRequired\":" + std::string(tlsReboot ? "true" : "false");
    j += ",\"installerRunning\":" + std::string(installerRunning ? "true" : "false");
    AppendExpressStatusJsonFields(j, ex);
    j += "}";
    return j;
}

std::string ReadInstalledDisplayDriverVersion() {
    static const wchar_t* kDisplayClass =
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    static const GUID kGuidDevClassDisplay = {
        0x4d36e968u, 0xe325u, 0x11ceu, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}
    };
    const REGSAM regRead = KEY_READ | Native64RegFlag();

    auto readRegStr = [](HKEY k, const wchar_t* name) -> std::wstring {
        DWORD type = 0, bytes = 0;
        if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t) || bytes > 4096) {
            return L"";
        }
        std::wstring buf(bytes / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(k, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &bytes) != ERROR_SUCCESS) {
            return L"";
        }
        size_t nul = buf.find(L'\0');
        if (nul != std::wstring::npos) buf.resize(nul);
        return buf;
    };
    auto toLowerCopy = [](const std::wstring& s) -> std::wstring {
        std::wstring low = s;
        for (auto& ch : low) ch = (wchar_t)towlower(ch);
        return low;
    };
    auto containsInsensitive = [&](const std::wstring& hay, const wchar_t* needle) -> bool {
        if (hay.empty()) return false;
        return toLowerCopy(hay).find(needle) != std::wstring::npos;
    };
    auto isInboxFallbackDriver = [&](const std::wstring& svc, const std::wstring& infPath) -> bool {
        std::wstring lowSvc = toLowerCopy(svc);
        std::wstring lowInf = toLowerCopy(infPath);
        if (lowSvc == L"vga" || lowSvc == L"vgasave" || lowSvc == L"basicdisplay") return true;
        if (lowInf == L"display.inf" || lowInf == L"basicdisplay.inf" || lowInf == L"vga.inf") return true;
        return false;
    };
    auto isVagDisplayDriver = [&](const std::wstring& svc,
                                  const std::wstring& infPath,
                                  const std::wstring& infSec,
                                  const std::wstring& matchId,
                                  const std::wstring& desc) -> bool {
        if (isInboxFallbackDriver(svc, infPath)) return false;
        std::wstring lowSvc = toLowerCopy(svc);
        std::wstring lowSec = toLowerCopy(infSec);
        if (lowSvc == L"viogpu3d" || lowSvc == L"vagvbe") return true;
        if (lowSec.rfind(L"viogpu3d_inst", 0) == 0 || lowSec.rfind(L"vagvbe", 0) == 0) return true;
        if (containsInsensitive(infPath, L"viogpu3d") || containsInsensitive(infPath, L"viogpu_xp")) return true;
        if (containsInsensitive(matchId, L"ven_1af4&dev_1050")) return true;
        if (containsInsensitive(desc, L"virtio") || containsInsensitive(desc, L"virtual aero glass")) return true;
        return false;
    };
    struct QuadVer {
        uint32_t p[4] = {0, 0, 0, 0};
        bool valid = false;
    };
    auto parseQuad = [](const std::wstring& s) -> QuadVer {
        QuadVer q;
        size_t i = 0;
        int part = 0;
        while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) ++i;
        if (i >= s.size()) return q;
        while (i < s.size() && part < 4) {
            if (s[i] < L'0' || s[i] > L'9') return QuadVer{};
            uint64_t val = 0;
            while (i < s.size() && s[i] >= L'0' && s[i] <= L'9') {
                val = val * 10u + (uint64_t)(s[i] - L'0');
                if (val > 0xFFFFFFFFULL) val = 0xFFFFFFFFULL;
                ++i;
            }
            q.p[part++] = (uint32_t)val;
            if (i < s.size()) {
                if (s[i] == L'.') {
                    ++i;
                    if (i >= s.size() || part >= 4) return QuadVer{};
                } else {
                    while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) ++i;
                    if (i < s.size()) return QuadVer{};
                }
            }
        }
        q.valid = (part > 0);
        return q;
    };
    auto isNewerQuad = [](const QuadVer& cand, const QuadVer& best) -> bool {
        if (!best.valid) return true;
        if (!cand.valid) return false;
        for (int k = 0; k < 4; ++k) {
            if (cand.p[k] != best.p[k]) return cand.p[k] > best.p[k];
        }
        return false;
    };
    auto updateBest = [&](std::string& bestStr, QuadVer& bestQ, const std::wstring& verW) {
        if (verW.empty()) return;
        QuadVer cq = parseQuad(verW);
        if (bestStr.empty() || isNewerQuad(cq, bestQ)) {
            bestStr = WideToUtf8(verW);
            bestQ = cq;
        }
    };
    auto readClassKeyDriverInfo = [&](const std::wstring& driverKey,
                                      std::wstring& outVer,
                                      std::wstring& outInf,
                                      std::wstring& outSec,
                                      std::wstring& outMatch,
                                      std::wstring& outDesc) -> bool {
        if (driverKey.empty()) return false;
        std::wstring path = L"SYSTEM\\CurrentControlSet\\Control\\Class\\" + driverKey;
        HKEY hClass = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, regRead, &hClass) != ERROR_SUCCESS) {
            return false;
        }
        outVer = readRegStr(hClass, L"DriverVersion");
        outInf = readRegStr(hClass, L"InfPath");
        outSec = readRegStr(hClass, L"InfSection");
        outMatch = readRegStr(hClass, L"MatchingDeviceId");
        outDesc = readRegStr(hClass, L"DriverDesc");
        RegCloseKey(hClass);
        return !outVer.empty();
    };

    // Tier 1: Query live physically-present Display devices via dynamically resolved
    // SetupAPI + CfgMgr32 (keeps static DLL import allowlist intact on XP..Win11).
    {
        struct VagSpDevInfoData {
            DWORD cbSize;
            GUID ClassGuid;
            DWORD DevInst;
            ULONG_PTR Reserved;
        };
        static_assert(sizeof(VagSpDevInfoData) == (sizeof(void*) == 8 ? 32 : 28),
                      "SP_DEVINFO_DATA ABI mismatch");

        typedef HANDLE(WINAPI *PFN_SetupDiGetClassDevsW)(const GUID*, PCWSTR, HWND, DWORD);
        typedef BOOL(WINAPI *PFN_SetupDiEnumDeviceInfo)(HANDLE, DWORD, VagSpDevInfoData*);
        typedef BOOL(WINAPI *PFN_SetupDiGetDeviceRegistryPropertyW)(
            HANDLE, const VagSpDevInfoData*, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
        typedef BOOL(WINAPI *PFN_SetupDiGetDeviceInstanceIdW)(
            HANDLE, const VagSpDevInfoData*, PWSTR, DWORD, PDWORD);
        typedef BOOL(WINAPI *PFN_SetupDiDestroyDeviceInfoList)(HANDLE);
        typedef DWORD(WINAPI *PFN_CM_Get_DevNode_Status)(PULONG, PULONG, DWORD, ULONG);

        struct SetupApiFns {
            PFN_SetupDiGetClassDevsW getClassDevs = nullptr;
            PFN_SetupDiEnumDeviceInfo enumDeviceInfo = nullptr;
            PFN_SetupDiGetDeviceRegistryPropertyW getRegProp = nullptr;
            PFN_SetupDiGetDeviceInstanceIdW getInstId = nullptr;
            PFN_SetupDiDestroyDeviceInfoList destroyList = nullptr;
            PFN_CM_Get_DevNode_Status getDevNodeStatus = nullptr;
            bool ok = false;
        };
        static const SetupApiFns kApi = []() {
            SetupApiFns fn;
            HMODULE hSetup = LoadLibraryW(L"setupapi.dll");
            if (hSetup) {
                fn.getClassDevs = reinterpret_cast<PFN_SetupDiGetClassDevsW>(
                    GetProcAddress(hSetup, "SetupDiGetClassDevsW"));
                fn.enumDeviceInfo = reinterpret_cast<PFN_SetupDiEnumDeviceInfo>(
                    GetProcAddress(hSetup, "SetupDiEnumDeviceInfo"));
                fn.getRegProp = reinterpret_cast<PFN_SetupDiGetDeviceRegistryPropertyW>(
                    GetProcAddress(hSetup, "SetupDiGetDeviceRegistryPropertyW"));
                fn.getInstId = reinterpret_cast<PFN_SetupDiGetDeviceInstanceIdW>(
                    GetProcAddress(hSetup, "SetupDiGetDeviceInstanceIdW"));
                fn.destroyList = reinterpret_cast<PFN_SetupDiDestroyDeviceInfoList>(
                    GetProcAddress(hSetup, "SetupDiDestroyDeviceInfoList"));
                fn.ok = (fn.getClassDevs && fn.enumDeviceInfo && fn.getRegProp && fn.destroyList);
            }
            HMODULE hCfg = LoadLibraryW(L"cfgmgr32.dll");
            if (hCfg) {
                fn.getDevNodeStatus = reinterpret_cast<PFN_CM_Get_DevNode_Status>(
                    GetProcAddress(hCfg, "CM_Get_DevNode_Status"));
            }
            return fn;
        }();

        if (kApi.ok) {
            constexpr DWORD kDigcfPresent = 0x00000002u;
            constexpr DWORD kSpdrpService = 4u;
            constexpr DWORD kSpdrpDriver = 9u;
            constexpr ULONG kDnStarted = 0x00000008u;

            HANDLE hDevInfo = kApi.getClassDevs(&kGuidDevClassDisplay, nullptr, nullptr, kDigcfPresent);
            if (hDevInfo != INVALID_HANDLE_VALUE) {
                auto getDevPropStr = [&](const VagSpDevInfoData& d, DWORD prop) -> std::wstring {
                    DWORD type = 0, reqBytes = 0;
                    kApi.getRegProp(hDevInfo, &d, prop, &type, nullptr, 0, &reqBytes);
                    if (reqBytes < sizeof(wchar_t) || reqBytes > 4096) return L"";
                    std::wstring buf(reqBytes / sizeof(wchar_t), L'\0');
                    if (!kApi.getRegProp(hDevInfo, &d, prop, &type,
                                         reinterpret_cast<PBYTE>(buf.data()), reqBytes, nullptr)) {
                        return L"";
                    }
                    size_t nul = buf.find(L'\0');
                    if (nul != std::wstring::npos) buf.resize(nul);
                    return buf;
                };

                std::string bestActive, bestPresent;
                QuadVer bestActiveQ, bestPresentQ;
                VagSpDevInfoData devData = {};
                devData.cbSize = sizeof(devData);
                for (DWORD idx = 0; kApi.enumDeviceInfo(hDevInfo, idx, &devData); ++idx) {
                    std::wstring svc = getDevPropStr(devData, kSpdrpService);
                    std::wstring drvKey = getDevPropStr(devData, kSpdrpDriver);
                    if ((svc.empty() || drvKey.empty()) && kApi.getInstId) {
                        wchar_t instBuf[512] = {};
                        if (kApi.getInstId(hDevInfo, &devData, instBuf, 512, nullptr)) {
                            HKEY hEnum = nullptr;
                            std::wstring enumPath = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\") + instBuf;
                            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enumPath.c_str(), 0, regRead, &hEnum) == ERROR_SUCCESS) {
                                if (svc.empty()) svc = readRegStr(hEnum, L"Service");
                                if (drvKey.empty()) drvKey = readRegStr(hEnum, L"Driver");
                                RegCloseKey(hEnum);
                            }
                        }
                    }

                    std::wstring ver, infPath, infSec, matchId, desc;
                    if (!readClassKeyDriverInfo(drvKey, ver, infPath, infSec, matchId, desc)) continue;
                    if (!isVagDisplayDriver(svc, infPath, infSec, matchId, desc)) continue;

                    bool isStarted = false;
                    if (kApi.getDevNodeStatus) {
                        ULONG dnStatus = 0, dnProblem = 0;
                        if (kApi.getDevNodeStatus(&dnStatus, &dnProblem, devData.DevInst, 0) == 0 &&
                            (dnStatus & kDnStarted) != 0 && dnProblem == 0) {
                            isStarted = true;
                        }
                    }
                    if (isStarted) {
                        updateBest(bestActive, bestActiveQ, ver);
                    }
                    updateBest(bestPresent, bestPresentQ, ver);
                }
                kApi.destroyList(hDevInfo);
                if (!bestActive.empty()) return bestActive;
                if (!bestPresent.empty()) return bestPresent;
            }
        }
    }

    // Tier 2: Active kernel PnP service Enum bindings (volatile per-boot, excludes phantom class entries).
    {
        static const wchar_t* const kSvcNames[] = { L"VioGpu3D", L"vagvbe" };
        std::string bestSvcVer;
        QuadVer bestSvcQ;
        for (const wchar_t* svcName : kSvcNames) {
            std::wstring enumKeyPath = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + svcName + L"\\Enum";
            HKEY hSvcEnum = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enumKeyPath.c_str(), 0, regRead, &hSvcEnum) != ERROR_SUCCESS) {
                continue;
            }
            DWORD count = 0, type = 0, cb = sizeof(count);
            if (RegQueryValueExW(hSvcEnum, L"Count", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(&count), &cb) == ERROR_SUCCESS &&
                type == REG_DWORD) {
                if (count > 32) count = 32;
                for (DWORD i = 0; i < count; ++i) {
                    wchar_t idxName[16] = {};
                    swprintf(idxName, 16, L"%lu", (unsigned long)i);
                    std::wstring instId = readRegStr(hSvcEnum, idxName);
                    if (instId.empty()) continue;
                    HKEY hInst = nullptr;
                    std::wstring instPath = L"SYSTEM\\CurrentControlSet\\Enum\\" + instId;
                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, instPath.c_str(), 0, regRead, &hInst) != ERROR_SUCCESS) {
                        continue;
                    }
                    std::wstring drvKey = readRegStr(hInst, L"Driver");
                    RegCloseKey(hInst);
                    std::wstring ver, infPath, infSec, matchId, desc;
                    if (readClassKeyDriverInfo(drvKey, ver, infPath, infSec, matchId, desc) &&
                        isVagDisplayDriver(svcName, infPath, infSec, matchId, desc)) {
                        updateBest(bestSvcVer, bestSvcQ, ver);
                    }
                }
            }
            RegCloseKey(hSvcEnum);
        }
        if (!bestSvcVer.empty()) return bestSvcVer;
    }

    // Tier 3: Registry Display class fallback - enumerate all subkeys and pick the newest matching
    // version instead of stopping at a stale phantom 0000 subkey.
    HKEY rootKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kDisplayClass, 0, regRead, &rootKey) != ERROR_SUCCESS) {
        return "";
    }
    std::string bestVersion;
    QuadVer bestQ;
    for (DWORD idx = 0; ; ++idx) {
        wchar_t sub[64] = {};
        DWORD subLen = 64;
        LONG rc = RegEnumKeyExW(rootKey, idx, sub, &subLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        HKEY subKey = nullptr;
        if (RegOpenKeyExW(rootKey, sub, 0, regRead, &subKey) != ERROR_SUCCESS) continue;
        std::wstring matchId = readRegStr(subKey, L"MatchingDeviceId");
        std::wstring infPath = readRegStr(subKey, L"InfPath");
        std::wstring infSec = readRegStr(subKey, L"InfSection");
        std::wstring desc = readRegStr(subKey, L"DriverDesc");
        std::wstring ver = readRegStr(subKey, L"DriverVersion");
        RegCloseKey(subKey);
        if (!ver.empty() && isVagDisplayDriver(L"", infPath, infSec, matchId, desc)) {
            updateBest(bestVersion, bestQ, ver);
        }
    }
    RegCloseKey(rootKey);
    return bestVersion;
}

void SendHelloAndStatus(bool forceKbRefresh = true) {
    ResetStatusSignature();
    wchar_t host[256] = {}, user[256] = {};
    DWORD hLen = 256, uLen = 256;
    GetComputerNameW(host, &hLen);
    GetUserNameW(user, &uLen);

    WindowsNTVersion nt = GetWindowsNTVersion();
    std::string osName = FormatOsFriendlyName(nt);
    const char* osArch = Is64BitWindows() ? "x64" : "x86";
    const char* osProductType = (nt.productType != VER_NT_WORKSTATION) ? "server" : "workstation";
    bool isVistaPlus = HasVistaKernel(nt);

    std::string drvVer = ReadInstalledDisplayDriverVersion();
    int dpi = ReadGuestDpi();
    int activeDpi = ReadActiveSessionDpi();
    bool tls12 = isVistaPlus ? IsTls12Enabled() : false;
    bool kb7 = false, kbVista = false, kb4474419 = false, kb4490628 = false;
    QueryAllKbStatus(forceKbRefresh, kb7, kbVista, kb4474419, kb4490628);
    VirtioFsStatus vfs;
    {
        std::lock_guard<std::mutex> lock(g_virtioFsSyncMutex);
        vfs = QueryVirtioFsStatus(false, false);
        if (!g_serviceMode.load() && (vfs.state == "active" || vfs.state == "idle")) {
            ClearStaleWebDavZDrive();
        }
        g_lastVirtioFsState = vfs.state;
        g_lastVirtioFsShareCount = vfs.shareCount;
    }
    std::string transport = (vfs.state == "active" || vfs.state == "idle")
                                ? "virtiofs"
                                : (!CurrentWebDavDrive().empty() ? "webdav" : "none");
    std::string certBundleVer = ReadRootCertBundleVersion();
    bool tlsReboot = isVistaPlus ? IsTlsRebootPending() : false;
    bool installerRunning = IsGuestToolsInstallerRunning();
    bool updatesPending = IsGuestUpdatesPending();
    ExpressProgressSnapshot ex = ReadExpressProgressSnapshot();

    std::string hello = "{\"type\":\"hello\",\"protocol\":1,\"version\":" +
        JsonEscape(kAgentVersion) + ",\"agentVersion\":" + JsonEscape(kAgentVersion) +
        ",\"driverVersion\":" + JsonEscape(drvVer) +
        ",\"os\":" + JsonEscape(osName) +
        ",\"osVersion\":" + JsonEscape(nt.versionString) +
        ",\"osMajor\":" + std::to_string(nt.major) +
        ",\"osMinor\":" + std::to_string(nt.minor) +
        ",\"osBuild\":" + std::to_string(nt.build) +
        ",\"osServicePack\":" + std::to_string(nt.servicePackMajor) +
        ",\"osProductType\":" + JsonEscape(osProductType) +
        ",\"osArch\":" + JsonEscape(osArch) +
        ",\"serviceMode\":" + std::string(g_serviceMode.load() ? "true" : "false") +
        ",\"devRpcEnabled\":" + std::string(IsDevRpcEnabled() ? "true" : "false") +
        ",\"hostname\":" + JsonEscape(WideToUtf8(host)) +
        ",\"user\":" + JsonEscape(WideToUtf8(user)) +
        ",\"dpi\":" + std::to_string(dpi) +
        ",\"activeDpi\":" + std::to_string(activeDpi) +
        ",\"tls12Enabled\":" + std::string(tls12 ? "true" : "false") +
        ",\"tls12RegistryEnabled\":" + std::string(tls12 ? "true" : "false") +
        ",\"kb3140245Present\":" + std::string(kb7 ? "true" : "false") +
        ",\"kb4019276Present\":" + std::string(kbVista ? "true" : "false") +
        ",\"kb4474419Present\":" + std::string(kb4474419 ? "true" : "false") +
        ",\"kb4490628Present\":" + std::string(kb4490628 ? "true" : "false") +
        ",\"guestUpdatesPending\":" + std::string(updatesPending ? "true" : "false") +
        ",\"virtioFsState\":" + JsonEscape(vfs.state) +
        ",\"virtioFsReason\":" + JsonEscape(vfs.reason) +
        ",\"virtioFsShareCount\":" + std::to_string(vfs.shareCount) +
        ",\"sharedFolderTransport\":" + JsonEscape(transport) +
        ",\"rootCertBundleVersion\":" + JsonEscape(certBundleVer) +
        ",\"tlsRebootRequired\":" + std::string(tlsReboot ? "true" : "false") +
        ",\"installerRunning\":" + std::string(installerRunning ? "true" : "false");
    AppendExpressStatusJsonFields(hello, ex);
    hello += "}";
    EnqueueMessage(hello);
    bool dummy = false;
    EnqueueMessage(BuildStatusJson(dummy, false));
}

// ---------------- GDI+ / Clipboard helpers ----------------

bool GetPngEncoderClsid(CLSID& clsidOut) {
    UINT num = 0, size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return false;
    std::vector<uint8_t> buf(size);
    auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
    if (Gdiplus::GetImageEncoders(num, size, info) != Gdiplus::Ok) return false;
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(info[i].MimeType, L"image/png") == 0) {
            clsidOut = info[i].Clsid;
            return true;
        }
    }
    return false;
}

bool EncodeDibToPng(const uint8_t* dibBytes, size_t dibSize, std::vector<uint8_t>& pngOut) {
    if (!g_gdiplusReady.load()) return false;
    if (dibSize < sizeof(BITMAPINFOHEADER)) return false;
    const auto* bih = reinterpret_cast<const BITMAPINFOHEADER*>(dibBytes);
    if (bih->biSize < sizeof(BITMAPINFOHEADER) || bih->biSize > dibSize) return false;
    size_t paletteBytes = 0;
    if (bih->biBitCount <= 8) {
        DWORD colors = bih->biClrUsed ? bih->biClrUsed : (1u << bih->biBitCount);
        paletteBytes = (size_t)colors * sizeof(RGBQUAD);
    } else if (bih->biCompression == BI_BITFIELDS && bih->biSize == sizeof(BITMAPINFOHEADER)) {
        paletteBytes = 3 * sizeof(DWORD);
    }
    size_t offset = bih->biSize + paletteBytes;
    if (offset >= dibSize) return false;
    const BITMAPINFO* bmi = reinterpret_cast<const BITMAPINFO*>(dibBytes);
    void* bits = const_cast<uint8_t*>(dibBytes + offset);
    Gdiplus::Bitmap bmp(bmi, bits);
    if (bmp.GetLastStatus() != Gdiplus::Ok) return false;

    CLSID pngClsid;
    if (!GetPngEncoderClsid(pngClsid)) return false;
    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || !stream) return false;
    bool ok = (bmp.Save(stream, &pngClsid, nullptr) == Gdiplus::Ok);
    if (ok) {
        STATSTG st = {};
        if (SUCCEEDED(stream->Stat(&st, STATFLAG_NONAME)) && st.cbSize.QuadPart > 0 && st.cbSize.QuadPart <= kMaxClipImageBytes) {
            LARGE_INTEGER zero = {};
            stream->Seek(zero, STREAM_SEEK_SET, nullptr);
            pngOut.resize((size_t)st.cbSize.QuadPart);
            ULONG readBytes = 0;
            ok = SUCCEEDED(stream->Read(pngOut.data(), (ULONG)pngOut.size(), &readBytes)) && readBytes == pngOut.size();
        } else {
            ok = false;
        }
    }
    stream->Release();
    return ok;
}

void HandleGuestClipboardUpdate(HWND hwnd) {
    if (g_applyingClipboard.load()) return;
    DWORD seq = GetClipboardSequenceNumber();
    if (seq != 0 && seq == g_lastAppliedSeq) return;

    if (!OpenClipboard(hwnd)) return;
    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        if (h) {
            const wchar_t* p = static_cast<const wchar_t*>(GlobalLock(h));
            if (p) {
                std::wstring ws(p);
                GlobalUnlock(h);
                CloseClipboard();
                std::string utf8 = WideToUtf8(ws);
                if (!utf8.empty() && utf8.size() <= kMaxClipTextBytes) {
                    uint64_t n = ++g_clipSeq;
                    EnqueueMessage("{\"type\":\"clipboard-text\",\"seq\":" + std::to_string(n) +
                                   ",\"text\":" + JsonEscape(utf8) + "}");
                }
                return;
            }
        }
    } else if (g_pngFormat && IsClipboardFormatAvailable(g_pngFormat)) {
        HANDLE h = GetClipboardData(g_pngFormat);
        if (h) {
            SIZE_T sz = GlobalSize(h);
            const uint8_t* p = static_cast<const uint8_t*>(GlobalLock(h));
            if (p && sz > 8 && sz <= kMaxClipImageBytes) {
                std::vector<uint8_t> png(p, p + sz);
                GlobalUnlock(h);
                CloseClipboard();
                uint64_t n = ++g_clipSeq;
                EnqueueMessage("{\"type\":\"clipboard-image\",\"seq\":" + std::to_string(n) +
                               ",\"mime\":\"image/png\",\"data\":" +
                               JsonEscape(Base64Encode(png.data(), png.size())) + "}");
                return;
            }
            if (p) GlobalUnlock(h);
        }
    } else if (IsClipboardFormatAvailable(CF_DIB)) {
        HANDLE h = GetClipboardData(CF_DIB);
        if (h) {
            SIZE_T sz = GlobalSize(h);
            const uint8_t* p = static_cast<const uint8_t*>(GlobalLock(h));
            if (p && sz >= sizeof(BITMAPINFOHEADER)) {
                std::vector<uint8_t> dib(p, p + sz);
                GlobalUnlock(h);
                CloseClipboard();
                std::vector<uint8_t> png;
                if (EncodeDibToPng(dib.data(), dib.size(), png) && !png.empty()) {
                    uint64_t n = ++g_clipSeq;
                    EnqueueMessage("{\"type\":\"clipboard-image\",\"seq\":" + std::to_string(n) +
                                   ",\"mime\":\"image/png\",\"data\":" +
                                   JsonEscape(Base64Encode(png.data(), png.size())) + "}");
                }
                return;
            }
            if (p) GlobalUnlock(h);
        }
    }
    CloseClipboard();
}

void ApplyHostClipboardOnWindowThread(HWND hwnd, ClipboardApplyPayload* payload) {
    if (!payload) return;
    g_applyingClipboard.store(true);
    bool opened = false;
    for (int attempt = 0; attempt < 6; ++attempt) {
        if (OpenClipboard(hwnd)) { opened = true; break; }
        Sleep(20);
    }
    if (opened) {
        EmptyClipboard();
        if (!payload->isImage) {
            SIZE_T bytes = (payload->text.size() + 1) * sizeof(wchar_t);
            HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (hMem) {
                void* dst = GlobalLock(hMem);
                if (dst) {
                    memcpy(dst, payload->text.c_str(), bytes);
                    GlobalUnlock(hMem);
                    if (!SetClipboardData(CF_UNICODETEXT, hMem)) GlobalFree(hMem);
                } else {
                    GlobalFree(hMem);
                }
            }
        } else if (!payload->pngData.empty()) {
            // Set registered "PNG" format
            if (g_pngFormat) {
                HGLOBAL hPng = GlobalAlloc(GMEM_MOVEABLE, payload->pngData.size());
                if (hPng) {
                    void* dst = GlobalLock(hPng);
                    if (dst) {
                        memcpy(dst, payload->pngData.data(), payload->pngData.size());
                        GlobalUnlock(hPng);
                        if (!SetClipboardData(g_pngFormat, hPng)) GlobalFree(hPng);
                    } else {
                        GlobalFree(hPng);
                    }
                }
            }
            // Convert PNG to bottom-up 32bpp CF_DIB for universal Windows app compatibility (Paint, WordPad, etc.)
            if (g_gdiplusReady.load()) {
            HGLOBAL hSrc = GlobalAlloc(GMEM_MOVEABLE, payload->pngData.size());
            if (hSrc) {
                void* pSrc = GlobalLock(hSrc);
                if (pSrc) memcpy(pSrc, payload->pngData.data(), payload->pngData.size());
                GlobalUnlock(hSrc);
                IStream* stream = nullptr;
                if (SUCCEEDED(CreateStreamOnHGlobal(hSrc, TRUE, &stream)) && stream) {
                    Gdiplus::Bitmap* bmp = Gdiplus::Bitmap::FromStream(stream);
                    if (bmp && bmp->GetLastStatus() == Gdiplus::Ok) {
                        UINT w = bmp->GetWidth(), h = bmp->GetHeight();
                        if (w > 0 && h > 0 && w <= 16384 && h <= 16384) {
                            Gdiplus::Rect rect(0, 0, (INT)w, (INT)h);
                            Gdiplus::BitmapData bd = {};
                            if (bmp->LockBits(&rect, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bd) == Gdiplus::Ok) {
                                size_t rowBytes = (size_t)w * 4;
                                size_t dibBytes = sizeof(BITMAPINFOHEADER) + rowBytes * h;
                                HGLOBAL hDib = GlobalAlloc(GMEM_MOVEABLE, dibBytes);
                                if (hDib) {
                                    uint8_t* dst = static_cast<uint8_t*>(GlobalLock(hDib));
                                    if (dst) {
                                        auto* bih = reinterpret_cast<BITMAPINFOHEADER*>(dst);
                                        memset(bih, 0, sizeof(BITMAPINFOHEADER));
                                        bih->biSize = sizeof(BITMAPINFOHEADER);
                                        bih->biWidth = (LONG)w;
                                        bih->biHeight = (LONG)h; // positive = bottom-up DIB
                                        bih->biPlanes = 1;
                                        bih->biBitCount = 32;
                                        bih->biCompression = BI_RGB;
                                        bih->biSizeImage = (DWORD)(rowBytes * h);
                                        uint8_t* dstPixels = dst + sizeof(BITMAPINFOHEADER);
                                        const uint8_t* srcPixels = static_cast<const uint8_t*>(bd.Scan0);
                                        for (UINT y = 0; y < h; ++y) {
                                            const uint8_t* srcRow = srcPixels + (size_t)(h - 1 - y) * bd.Stride;
                                            memcpy(dstPixels + (size_t)y * rowBytes, srcRow, rowBytes);
                                        }
                                        GlobalUnlock(hDib);
                                        if (!SetClipboardData(CF_DIB, hDib)) GlobalFree(hDib);
                                    } else {
                                        GlobalFree(hDib);
                                    }
                                }
                                bmp->UnlockBits(&bd);
                            }
                        }
                    }
                    delete bmp;
                    stream->Release();
                } else {
                    GlobalFree(hSrc);
                }
            }
            }
        }
        CloseClipboard();
        g_lastAppliedSeq = GetClipboardSequenceNumber();
    }
    g_applyingClipboard.store(false);
    delete payload;
}

// ---------------- Shutdown (U8) ----------------

void ExecuteGuestShutdown() {
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        TOKEN_PRIVILEGES tp = {};
        if (LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
        }
        CloseHandle(tok);
    }
    if (InitiateSystemShutdownExW(nullptr, nullptr, 0, FALSE, FALSE,
            SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER | SHTDN_REASON_FLAG_PLANNED)) {
        return;
    }
    if (ExitWindowsEx(EWX_SHUTDOWN | EWX_POWEROFF, SHTDN_REASON_MAJOR_OTHER)) {
        return;
    }
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    wchar_t cmd[] = L"shutdown.exe /s /t 0";
    if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

void HandleRestartWorker() {
    EnablePrivilegeByName(SE_SHUTDOWN_NAME);
    bool ok = false;
    std::string errMsg;
    if (InitiateSystemShutdownExW(
            nullptr, nullptr, 1, FALSE, TRUE,
            SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_INSTALLATION | SHTDN_REASON_FLAG_PLANNED)) {
        ok = true;
    } else {
        DWORD shutdownErr = GetLastError();
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi = {};
        wchar_t cmd[] = L"shutdown.exe /r /t 1";
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            ok = true;
        } else {
            errMsg = "InitiateSystemShutdownExW error " + std::to_string(shutdownErr) +
                     "; shutdown.exe error " + std::to_string(GetLastError());
        }
    }
    EnqueueMessage("{\"type\":\"restart-result\",\"ok\":" + std::string(ok ? "true" : "false") +
                   ",\"error\":" + JsonEscape(errMsg) + "}");
}

// ---------------- WebClient & Shared Drive Mount (U10) ----------------

void ConfigureAndStartWebClient() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters",
                      0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        DWORD auth = 2;
        DWORD limit = 0xFFFFFFFFu;
        RegSetValueExW(hk, L"BasicAuthLevel", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&auth), sizeof(auth));
        RegSetValueExW(hk, L"FileSizeLimitInBytes", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&limit), sizeof(limit));
        RegCloseKey(hk);
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, L"WebClient", SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
    if (svc) {
        DWORD needed = 0;
        QueryServiceConfigW(svc, nullptr, 0, &needed);
        if (needed > 0) {
            std::vector<uint8_t> cfgBuf(needed);
            auto* cfg = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(cfgBuf.data());
            if (QueryServiceConfigW(svc, cfg, needed, &needed) && cfg->dwStartType != SERVICE_AUTO_START) {
                ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                     nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            }
        }
    } else {
        svc = OpenServiceW(scm, L"WebClient", SERVICE_QUERY_STATUS | SERVICE_START);
    }
    if (svc) {
        SERVICE_STATUS_PROCESS ssp = {};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            if (ssp.dwCurrentState != SERVICE_RUNNING) {
                StartServiceW(svc, 0, nullptr);
                for (int i = 0; i < 25; ++i) {
                    Sleep(200);
                    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes) &&
                        ssp.dwCurrentState == SERVICE_RUNNING) {
                        break;
                    }
                }
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

std::wstring ResolveLocalizedWebDavLabel() {
    LANGID langId = GetUserDefaultUILanguage();
    if (langId == 0) langId = GetSystemDefaultUILanguage();
    switch (PRIMARYLANGID(langId)) {
        case LANG_CHINESE: {
            WORD sub = SUBLANGID(langId);
            if (sub == SUBLANG_CHINESE_TRADITIONAL ||
                sub == SUBLANG_CHINESE_HONGKONG ||
                sub == SUBLANG_CHINESE_MACAU) {
                return L"Mac \x5171\x4EAB\x8CC7\x6599\x593E";
            }
            return L"Mac \x5171\x4EAB\x6587\x4EF6\x5939";
        }
        case LANG_JAPANESE:   return L"Mac \x5171\x6709\x30D5\x30A9\x30EB\x30C0";
        case LANG_KOREAN:     return L"Mac \xACF5\xC720 \xD3F4\xB354";
        case LANG_GERMAN:     return L"Mac-Freigaben";
        case LANG_FRENCH:     return L"Partages Mac";
        case LANG_SPANISH:    return L"Archivos de Mac";
        case LANG_PORTUGUESE: return L"Pastas do Mac";
        case LANG_ITALIAN:    return L"Condivisioni Mac";
        case LANG_RUSSIAN:    return L"\x041E\x0431\x0449\x0438\x0435 \x043F\x0430\x043F\x043A\x0438 Mac";
        default:              return L"Mac Shared Folders";
    }
}

void ApplyWebDavLocalizedDriveLabel(const std::wstring& uncTarget) {
    if (g_serviceMode.load() || uncTarget.size() < 4 || uncTarget[0] != L'\\' || uncTarget[1] != L'\\') {
        return;
    }
    std::wstring mpKey = uncTarget;
    for (auto& ch : mpKey) {
        if (ch == L'\\') ch = L'#';
    }
    std::wstring regPath =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\" + mpKey;
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, regPath.c_str(), 0, nullptr, 0,
                        KEY_SET_VALUE, nullptr, &hk, nullptr) == ERROR_SUCCESS) {
        std::wstring label = ResolveLocalizedWebDavLabel();
        RegSetValueExW(hk, L"_LabelFromReg", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(label.c_str()),
                       static_cast<DWORD>((label.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hk);
    }
    SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, L"Z:\\", nullptr);
    NotifyComputerFolderUpdated();
}

std::wstring HttpUrlToDavUnc(const std::wstring& url) {
    // Convert "http://10.0.2.2:12345" -> "\\10.0.2.2@12345\DavWWWRoot"
    URL_COMPONENTSW uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    if (!WinHttpCrackUrl(url.c_str(), (DWORD)url.size(), 0, &uc) || !host[0]) return L"";
    return L"\\\\" + std::wstring(host) + L"@" + std::to_wstring(uc.nPort) + L"\\DavWWWRoot";
}

void HandleMountSharesWorker(std::string urlUtf8, bool enabled) {
    bool ok = true;
    std::string errMsg;
    if (!enabled || urlUtf8.empty()) {
        if (GetDriveTypeW(L"Z:\\") == DRIVE_REMOTE || !CurrentWebDavDrive().empty()) {
            DWORD rc = WNetCancelConnection2W(L"Z:", CONNECT_UPDATE_PROFILE, TRUE);
            if (rc != NO_ERROR && rc != ERROR_NOT_CONNECTED) {
                rc = WNetCancelConnection2W(L"Z:", 0, TRUE);
            }
            if (rc != NO_ERROR && rc != ERROR_NOT_CONNECTED) {
                ok = false;
                errMsg = "WNetCancelConnection2W error " + std::to_string(rc);
            } else {
                for (int i = 0; i < 10 && !CurrentWebDavDrive().empty(); ++i) {
                    Sleep(30);
                }
            }
        }
    } else {
        ConfigureAndStartWebClient();
        while (!urlUtf8.empty() && urlUtf8.back() == '/') urlUtf8.pop_back();
        std::wstring httpTarget = Utf8ToWide(urlUtf8);
        std::wstring uncTarget = HttpUrlToDavUnc(httpTarget);

        wchar_t existing[1024] = {};
        DWORD len = 1024;
        if (WNetGetConnectionW(L"Z:", existing, &len) == NO_ERROR) {
            if (_wcsicmp(existing, httpTarget.c_str()) == 0 ||
                (!uncTarget.empty() && _wcsicmp(existing, uncTarget.c_str()) == 0)) {
                ApplyWebDavLocalizedDriveLabel(uncTarget);
                EnqueueMessage("{\"type\":\"mount-result\",\"ok\":true,\"drive\":\"Z:\",\"error\":\"\"}");
                bool ch = false;
                std::string st = BuildStatusJson(ch);
                if (ch) EnqueueMessage(st);
                return;
            }
            WNetCancelConnection2W(L"Z:", CONNECT_UPDATE_PROFILE, TRUE);
        }

        auto tryConnect = [](const std::wstring& remote) -> DWORD {
            NETRESOURCEW nr = {};
            nr.dwType = RESOURCETYPE_DISK;
            nr.lpLocalName = const_cast<LPWSTR>(L"Z:");
            nr.lpRemoteName = const_cast<LPWSTR>(remote.c_str());
            return WNetAddConnection2W(&nr, nullptr, nullptr, 0);
        };

        DWORD rc = tryConnect(httpTarget);
        if (rc != NO_ERROR && !uncTarget.empty()) {
            rc = tryConnect(uncTarget);
        }
        if (rc != NO_ERROR) {
            Sleep(1000);
            rc = tryConnect(httpTarget);
            if (rc != NO_ERROR && !uncTarget.empty()) rc = tryConnect(uncTarget);
        }
        if (rc != NO_ERROR) {
            ok = false;
            errMsg = "WNetAddConnection2W error " + std::to_string(rc);
        } else {
            ApplyWebDavLocalizedDriveLabel(uncTarget);
        }
    }

    std::string drive = (!enabled || urlUtf8.empty())
                            ? (ok ? "" : CurrentMountedDrive())
                            : (ok ? "Z:" : CurrentMountedDrive());
    EnqueueMessage("{\"type\":\"mount-result\",\"ok\":" + std::string(ok ? "true" : "false") +
                   ",\"drive\":" + JsonEscape(drive) +
                   ",\"error\":" + JsonEscape(errMsg) + "}");
    bool changed = false;
    std::string status = BuildStatusJson(changed);
    if (changed) EnqueueMessage(status);
}

void HandleVirtioFsSharesUpdatedWorker(uint64_t generation, int64_t expectedCount) {
    (void)expectedCount;
    VirtioFsStatus st;
    std::string prevState;
    int prevCount = 0;
    {
        std::lock_guard<std::mutex> lock(g_virtioFsSyncMutex);
        prevState = g_lastVirtioFsState;
        prevCount = g_lastVirtioFsShareCount;
        // Query/sync VirtioFsSvc FIRST (LocalSystem \GLOBAL??\Z: never collides with per-session WebDAV Z:)
        // so we NEVER tear down a working WebDAV fallback when VirtIO-FS is unavailable.
        st = QueryVirtioFsStatus(/*syncFirst=*/true, /*forceKbRefresh=*/false);
        if (!g_serviceMode.load() && (st.state == "active" || st.state == "idle")) {
            ClearStaleWebDavZDrive();
        }
        NotifyExplorerVirtioFsDriveChange(prevState, prevCount, st.state, st.shareCount, st.mountPoint);
        g_lastVirtioFsState = st.state;
        g_lastVirtioFsShareCount = st.shareCount;
    }

    bool ok = (st.state == "active" || st.state == "idle");
    std::string drive = (st.state == "active") ? (st.mountPoint.empty() ? "Z:" : st.mountPoint) : "";
    std::string transport = ok ? "virtiofs" : (!CurrentWebDavDrive().empty() ? "webdav" : "none");
    std::string errMsg = ok ? "" : (st.reason.empty() ? "virtiofs-unavailable" : st.reason);

    EnqueueMessage("{\"type\":\"virtiofs-shares-updated-result\",\"ok\":" + std::string(ok ? "true" : "false") +
                   ",\"generation\":" + std::to_string(generation) +
                   ",\"state\":" + JsonEscape(st.state) +
                   ",\"reason\":" + JsonEscape(st.reason) +
                   ",\"shareCount\":" + std::to_string(st.shareCount) +
                   ",\"virtioFsState\":" + JsonEscape(st.state) +
                   ",\"virtioFsReason\":" + JsonEscape(st.reason) +
                   ",\"virtioFsShareCount\":" + std::to_string(st.shareCount) +
                   ",\"sharedFolderTransport\":" + JsonEscape(transport) +
                   ",\"drive\":" + JsonEscape(drive) +
                   ",\"error\":" + JsonEscape(errMsg) + "}");

    ResetStatusSignature();
    bool changed = false;
    EnqueueMessage(BuildStatusJson(changed, false));
}

// ---------------- Clock Sync (U23), DPI Setter (U14), TLS 1.2 (U15) ----------------

static constexpr uint64_t kUnixEpochFileTime100ns = 116444736000000000ULL;
static constexpr int64_t kMinValidUtcMs = 946684800000LL;   // 2000-01-01T00:00:00Z
static constexpr int64_t kMaxValidUtcMs = 4102444800000LL;  // 2100-01-01T00:00:00Z

int64_t CurrentGuestUtcMs() {
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli = {};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    if (uli.QuadPart < kUnixEpochFileTime100ns) return 0;
    return (int64_t)((uli.QuadPart - kUnixEpochFileTime100ns) / 10000ULL);
}

bool TrySetSystemTimeFromUtcMs(int64_t utcMs, DWORD& outErr) {
    outErr = ERROR_SUCCESS;
    if (utcMs < kMinValidUtcMs || utcMs > kMaxValidUtcMs) {
        outErr = ERROR_INVALID_PARAMETER;
        return false;
    }
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        TOKEN_PRIVILEGES tp = {};
        if (LookupPrivilegeValueW(nullptr, SE_SYSTEMTIME_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
        }
        CloseHandle(tok);
    }
    ULARGE_INTEGER uli = {};
    uli.QuadPart = (uint64_t)utcMs * 10000ULL + kUnixEpochFileTime100ns;
    FILETIME ft = {};
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    SYSTEMTIME st = {};
    if (!FileTimeToSystemTime(&ft, &st)) {
        outErr = GetLastError();
        return false;
    }
    if (!SetSystemTime(&st)) {
        outErr = GetLastError();
        return false;
    }
    return true;
}

bool ApplyClockSyncFile() {
    std::wstring dir = GetProgramDataVagDir();
    std::wstring path = dir + L"\\clock_sync.txt";
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return false;
    }
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hFile, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow == 0 || info.nFileSizeLow > 128) {
        CloseHandle(hFile);
        return false;
    }
    char buf[160] = {};
    DWORD readBytes = 0;
    BOOL readOk = ReadFile(hFile, buf, sizeof(buf) - 1, &readBytes, nullptr);
    CloseHandle(hFile);
    DeleteFileW(path.c_str());
    if (!readOk || readBytes == 0) return false;
    buf[readBytes] = '\0';

    char* endPtr = nullptr;
    int64_t hostUtcMs = std::strtoll(buf, &endPtr, 10);
    if (endPtr == buf || hostUtcMs < kMinValidUtcMs || hostUtcMs > kMaxValidUtcMs) return false;
    if (endPtr && (*endPtr == ' ' || *endPtr == '\t')) {
        char* endTick = nullptr;
        uint64_t writeTick = std::strtoull(endPtr, &endTick, 10);
        if (endTick != endPtr && writeTick > 0) {
            ULONGLONG nowTick = GetTickCount64();
            if (nowTick >= writeTick) {
                ULONGLONG elapsed = nowTick - writeTick;
                if (elapsed <= 15000ULL) {
                    hostUtcMs += (int64_t)elapsed;
                }
            }
        }
    }
    DWORD err = 0;
    return TrySetSystemTimeFromUtcMs(hostUtcMs, err);
}

void HandleSyncClockWorker(int64_t hostUtcMs) {
    if (hostUtcMs < kMinValidUtcMs || hostUtcMs > kMaxValidUtcMs) {
        EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":false,\"driftMs\":0,\"applied\":false,\"error\":\"Invalid UTC timestamp\"}");
        return;
    }
    int64_t guestUtcMs = CurrentGuestUtcMs();
    int64_t driftMs = hostUtcMs - guestUtcMs;
    int64_t absDrift = driftMs < 0 ? -driftMs : driftMs;
    if (absDrift <= 2000) {
        EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":true,\"driftMs\":" + std::to_string(driftMs) +
                       ",\"applied\":false,\"error\":\"\"}");
        return;
    }

    DWORD err = 0;
    if (TrySetSystemTimeFromUtcMs(hostUtcMs, err)) {
        EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":true,\"driftMs\":" + std::to_string(driftMs) +
                       ",\"applied\":true,\"error\":\"\"}");
        return;
    }

    if (err == ERROR_PRIVILEGE_NOT_HELD || err == ERROR_ACCESS_DENIED) {
        std::wstring dir = GetProgramDataVagDir();
        SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
        std::wstring filePath = dir + L"\\clock_sync.txt";
        ULONGLONG writeTick = GetTickCount64();
        std::string payload = std::to_string(hostUtcMs) + " " + std::to_string(writeTick) + "\n";

        HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            BOOL wrote = WriteFile(hFile, payload.data(), (DWORD)payload.size(), &written, nullptr) &&
                         written == payload.size();
            CloseHandle(hFile);
            if (wrote) {
                DWORD taskRc = 1;
                if (RunHiddenProcessAndWait(L"schtasks.exe /Run /TN \"VAGClockSync\"", 4000, &taskRc) && taskRc == 0) {
                    bool synced = false;
                    for (int i = 0; i < 30; ++i) {
                        Sleep(100);
                        ULONGLONG elapsed = GetTickCount64() - writeTick;
                        int64_t expectedUtcMs = hostUtcMs + (int64_t)elapsed;
                        int64_t newDrift = expectedUtcMs - CurrentGuestUtcMs();
                        if (newDrift < 0) newDrift = -newDrift;
                        if (newDrift <= 2000) {
                            synced = true;
                            break;
                        }
                        if (GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES && i >= 3) {
                            // Task consumed the file; re-check drift once more.
                            newDrift = (hostUtcMs + (int64_t)(GetTickCount64() - writeTick)) - CurrentGuestUtcMs();
                            if (newDrift < 0) newDrift = -newDrift;
                            synced = (newDrift <= 2000);
                            break;
                        }
                    }
                    if (synced) {
                        EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":true,\"driftMs\":" + std::to_string(driftMs) +
                                       ",\"applied\":true,\"error\":\"\"}");
                        return;
                    }
                    EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":false,\"driftMs\":" + std::to_string(driftMs) +
                                   ",\"applied\":false,\"error\":\"VAGClockSync task did not update system time\"}");
                    return;
                }
                EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":false,\"driftMs\":" + std::to_string(driftMs) +
                               ",\"applied\":false,\"error\":\"VAGClockSync task unavailable; reinstall Guest Tools\"}");
                return;
            }
        }
    }

    EnqueueMessage("{\"type\":\"clock-synced\",\"ok\":false,\"driftMs\":" + std::to_string(driftMs) +
                   ",\"applied\":false,\"error\":" + JsonEscape("SetSystemTime error " + std::to_string(err)) + "}");
}

void HandleSetDpi(int dpi) {
    if (dpi != 96 && dpi != 120 && dpi != 144 && dpi != 192) {
        EnqueueMessage("{\"type\":\"dpi-updated\",\"ok\":false,\"dpi\":" + std::to_string(ReadGuestDpi()) +
                       ",\"activeDpi\":" + std::to_string(ReadActiveSessionDpi()) +
                       ",\"signOutRequired\":false,\"error\":\"Unsupported DPI value (expected 96, 120, 144, or 192)\"}");
        return;
    }
    dpi = ClampDpiForCurrentOs(dpi);
    HKEY hk = nullptr;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", 0, nullptr, 0,
                              KEY_SET_VALUE, nullptr, &hk, nullptr);
    if (rc != ERROR_SUCCESS) {
        EnqueueMessage("{\"type\":\"dpi-updated\",\"ok\":false,\"dpi\":" + std::to_string(ReadGuestDpi()) +
                       ",\"activeDpi\":" + std::to_string(ReadActiveSessionDpi()) +
                       ",\"signOutRequired\":false,\"error\":" + JsonEscape("RegCreateKeyExW error " + std::to_string(rc)) + "}");
        return;
    }
    DWORD dwDpi = (DWORD)dpi;
    DWORD dwWin8 = (dpi != 96) ? 1u : 0u;
    LONG w1 = RegSetValueExW(hk, L"LogPixels", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwDpi), sizeof(dwDpi));
    RegSetValueExW(hk, L"Win8DpiScaling", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwWin8), sizeof(dwWin8));
    RegCloseKey(hk);
    if (w1 != ERROR_SUCCESS) {
        EnqueueMessage("{\"type\":\"dpi-updated\",\"ok\":false,\"dpi\":" + std::to_string(ReadGuestDpi()) +
                       ",\"activeDpi\":" + std::to_string(ReadActiveSessionDpi()) +
                       ",\"signOutRequired\":false,\"error\":" + JsonEscape("RegSetValueExW LogPixels error " + std::to_string(w1)) + "}");
        return;
    }
    HKEY hkMetrics = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\WindowMetrics", 0, nullptr, 0,
                        KEY_SET_VALUE, nullptr, &hkMetrics, nullptr) == ERROR_SUCCESS) {
        RegSetValueExW(hkMetrics, L"AppliedDPI", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwDpi), sizeof(dwDpi));
        RegCloseKey(hkMetrics);
    }
    int activeDpi = ReadActiveSessionDpi();
    bool needsSignOut = (activeDpi != dpi);
    EnqueueMessage("{\"type\":\"dpi-updated\",\"ok\":true,\"dpi\":" + std::to_string(dpi) +
                   ",\"activeDpi\":" + std::to_string(activeDpi) +
                   ",\"signOutRequired\":" + std::string(needsSignOut ? "true" : "false") + ",\"error\":\"\"}");
    bool changed = false;
    std::string st = BuildStatusJson(changed);
    if (changed) EnqueueMessage(st);
}

void HandleLogoffWorker() {
    Sleep(120);
    ExitWindowsEx(EWX_LOGOFF, SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_RECONFIG);
}

bool WriteRegistryDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD value, REGSAM extraSam = 0) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, subKey, 0, nullptr, 0, KEY_SET_VALUE | extraSam, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegSetValueExW(hk, valueName, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

bool WriteUtf8FileAtomic(const std::wstring& path, const std::string& content) {
    uint64_t seq = ++g_stageTmpSeq;
    std::wstring tmpPath = path + L"." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(seq) + L".tmp";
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
        // Fallback direct write if replace fails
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

bool AddDerOrPemCertToStore(HCERTSTORE hStore, const std::vector<uint8_t>& raw) {
    if (raw.empty()) return false;
    if (CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                         raw.data(), (DWORD)raw.size(),
                                         CERT_STORE_ADD_REPLACE_EXISTING, nullptr)) {
        return true;
    }
    // Fallback: PEM/Base64-encoded certificate
    DWORD derSize = 0;
    if (!CryptStringToBinaryA(reinterpret_cast<const char*>(raw.data()), (DWORD)raw.size(),
                              CRYPT_STRING_BASE64HEADER, nullptr, &derSize, nullptr, nullptr) ||
        derSize == 0) {
        return false;
    }
    std::vector<uint8_t> der(derSize);
    if (!CryptStringToBinaryA(reinterpret_cast<const char*>(raw.data()), (DWORD)raw.size(),
                              CRYPT_STRING_BASE64HEADER, der.data(), &derSize, nullptr, nullptr)) {
        return false;
    }
    return CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                            der.data(), derSize,
                                            CERT_STORE_ADD_REPLACE_EXISTING, nullptr) != FALSE;
}

void ImportRootCertsFromDirectory(const std::wstring& certsDir, int& outImported, int& outFailed, std::string& outError) {
    outImported = 0;
    outFailed = 0;
    DWORD attrs = GetFileAttributesW(certsDir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return;
    }

    // Open Local Machine ROOT store directly (zero interactive confirmation dialogs, machine-wide trust).
    HCERTSTORE hRoot = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
    if (!hRoot) {
        hRoot = CertOpenSystemStoreW(0, L"ROOT");
    }
    if (!hRoot) {
        outError = "Failed to open ROOT certificate store (error " + std::to_string(GetLastError()) + ")";
        return;
    }

    // 1) Serialized store roots.sst if present
    std::wstring sstPath = certsDir + L"\\roots.sst";
    if (GetFileAttributesW(sstPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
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

    // 2) Individual *.cer / *.crt DER (or PEM) certificates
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
}

bool ApplyTlsRegistryLocalMachineDirect() {
    bool is64 = Is64BitWindows();
    REGSAM view64 = is64 ? KEY_WOW64_64KEY : 0;
    bool ok = true;
    ok &= WriteRegistryDword(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client",
        L"DisabledByDefault", 0, view64);
    ok &= WriteRegistryDword(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client",
        L"Enabled", 1, view64);
    ok &= WriteRegistryDword(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
        L"DisabledByDefault", 0, view64);
    ok &= WriteRegistryDword(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
        L"Enabled", 1, view64);
    ok &= WriteRegistryDword(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp",
        L"DefaultSecureProtocols", 0x00000A80u, view64);
    ok &= WriteRegistryDword(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        L"SecureProtocols", 0x00000A80u, view64);
    if (is64) {
        WriteRegistryDword(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp",
            L"DefaultSecureProtocols", 0x00000A80u, KEY_WOW64_32KEY);
        WriteRegistryDword(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            L"SecureProtocols", 0x00000A80u, KEY_WOW64_32KEY);
    }
    WriteRegistryDword(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        L"SecureProtocols", 0x00000A80u);
    return ok;
}

std::wstring GetExeDirectory() {
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0) return L"";
    std::wstring s(exePath);
    size_t sl = s.rfind(L'\\');
    return (sl == std::wstring::npos) ? L"" : s.substr(0, sl);
}

bool ApplyTlsFixElevated() {
    std::wstring dataDir = GetProgramDataVagDir();
    SHCreateDirectoryExW(nullptr, dataDir.c_str(), nullptr);
    std::wstring resultPath = dataDir + L"\\tls_fix.result";
    std::wstring donePath = dataDir + L"\\tls_fix.done";

    WindowsNTVersion nt = GetWindowsNTVersion();
    if (nt.major >= 10) {
        std::string certVer = ReadRootCertBundleVersion();
        std::string json = "{\"ok\":true,\"skipped\":true,\"tls12Enabled\":true,\"tls12RegistryEnabled\":true"
                           ",\"kb3140245Present\":false,\"kb4019276Present\":false"
                           ",\"certsImported\":0,\"certsFailed\":0"
                           ",\"rootCertBundleVersion\":" + JsonEscape(certVer) +
                           ",\"rebootRequired\":false,\"error\":\"\"}\n";
        WriteUtf8FileAtomic(resultPath, json);
        WriteUtf8FileAtomic(donePath, "OK\r\n");
        return true;
    }

    bool ok = true;
    bool rebootRequired = IsTlsRebootPending();
    std::string errMsg;

    if (nt.major == 6 && (nt.minor == 0 || nt.minor == 1)) {
        bool wasEnabled = IsTls12Enabled();
        if (!ApplyTlsRegistryLocalMachineDirect()) {
            ok = false;
            errMsg = "Failed to write Schannel/WinHTTP TLS 1.2 registry keys";
        } else if (!wasEnabled) {
            SetTlsRebootPendingVolatile();
            rebootRequired = true;
        }
    }

    int certsImported = 0;
    int certsFailed = 0;
    std::wstring exeDir = GetExeDirectory();
    if (!exeDir.empty()) {
        std::wstring certsDir = exeDir + L"\\certs";
        std::string certErr;
        ImportRootCertsFromDirectory(certsDir, certsImported, certsFailed, certErr);
        if (!certErr.empty()) {
            if (!errMsg.empty()) errMsg += "; ";
            errMsg += certErr;
            ok = false;
        }
        std::wstring bundleVerSrc = certsDir + L"\\BUNDLE_VERSION.txt";
        if (certsImported > 0 && GetFileAttributesW(bundleVerSrc.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::string rawVer = ReadSmallUtf8File(bundleVerSrc, 512);
            std::string trimmed = TrimAsciiWhitespace(rawVer);
            if (!trimmed.empty()) {
                WriteUtf8FileAtomic(dataDir + L"\\root_certs.version", trimmed + "\n");
            }
        }
    }

    bool nowEnabled = IsTls12Enabled();
    if (nt.major == 6 && (nt.minor == 0 || nt.minor == 1) && !nowEnabled) {
        ok = false;
        if (errMsg.empty()) errMsg = "TLS 1.2 registry keys were not enabled";
    }
    if (IsTlsRebootPending()) rebootRequired = true;

    bool kb7 = IsKB3140245Present(true);
    bool kbVista = IsKB4019276Present(false);
    std::string certBundleVer = ReadRootCertBundleVersion();

    std::string json = "{\"ok\":" + std::string(ok ? "true" : "false") +
                       ",\"skipped\":false" +
                       ",\"tls12Enabled\":" + std::string(nowEnabled ? "true" : "false") +
                       ",\"tls12RegistryEnabled\":" + std::string(nowEnabled ? "true" : "false") +
                       ",\"kb3140245Present\":" + std::string(kb7 ? "true" : "false") +
                       ",\"kb4019276Present\":" + std::string(kbVista ? "true" : "false") +
                       ",\"certsImported\":" + std::to_string(certsImported) +
                       ",\"certsFailed\":" + std::to_string(certsFailed) +
                       ",\"rootCertBundleVersion\":" + JsonEscape(certBundleVer) +
                       ",\"rebootRequired\":" + std::string(rebootRequired ? "true" : "false") +
                       ",\"error\":" + JsonEscape(errMsg) + "}\n";
    WriteUtf8FileAtomic(resultPath, json);
    WriteUtf8FileAtomic(donePath, ok ? "OK\r\n" : "FAIL\r\n");
    return ok;
}

void HandleApplyTlsFixWorker() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (nt.major >= 10) {
        std::string certVer = ReadRootCertBundleVersion();
        EnqueueMessage("{\"type\":\"tls-fix-result\",\"ok\":true,\"skipped\":true"
                       ",\"tls12Enabled\":true,\"tls12RegistryEnabled\":true"
                       ",\"kb3140245Present\":false,\"kb4019276Present\":false"
                       ",\"certsImported\":0"
                       ",\"rootCertBundleVersion\":" + JsonEscape(certVer) +
                       ",\"rebootRequired\":false,\"error\":\"\"}");
        return;
    }

    bool wasEnabled = IsTls12Enabled();
    if (nt.major == 6 && (nt.minor == 0 || nt.minor == 1)) {
        // Always update HKCU Internet Settings for the active interactive user.
        WriteRegistryDword(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            L"SecureProtocols", 0x00000A80u);
    }

    std::wstring dir = GetProgramDataVagDir();
    SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    std::wstring resultPath = dir + L"\\tls_fix.result";
    std::wstring donePath = dir + L"\\tls_fix.done";
    DeleteFileW(resultPath.c_str());
    DeleteFileW(donePath.c_str());

    bool ok = false;
    bool skipped = false;
    bool nowEnabled = IsTls12Enabled();
    bool kb7 = IsKB3140245Present(true);
    bool kbVista = IsKB4019276Present(false);
    int64_t certsImported = 0;
    std::string certBundleVer = ReadRootCertBundleVersion();
    bool rebootRequired = IsTlsRebootPending();
    std::string errMsg;

    auto parseResultFile = [&]() -> bool {
        std::string raw = ReadSmallUtf8File(resultPath, 65536);
        if (raw.empty()) return false;
        JsonValue rv;
        JsonParser jp(raw);
        if (!jp.Parse(rv) || rv.type != JsonValue::JObject) return false;
        ok = rv.Bool("ok", false);
        skipped = rv.Bool("skipped", false);
        nowEnabled = rv.Bool("tls12Enabled", IsTls12Enabled());
        kb7 = rv.Bool("kb3140245Present", kb7);
        kbVista = rv.Bool("kb4019276Present", kbVista);
        certsImported = rv.Int("certsImported", 0);
        certBundleVer = rv.Str("rootCertBundleVersion", ReadRootCertBundleVersion());
        rebootRequired = rv.Bool("rebootRequired", IsTlsRebootPending());
        errMsg = rv.Str("error", "");
        return true;
    };

    DWORD taskRc = 1;
    if (RunHiddenProcessAndWait(L"schtasks.exe /Run /TN \"VAGApplyTLSFix\"", 5000, &taskRc) && taskRc == 0) {
        bool sawResult = false;
        bool sawDone = false;
        for (int i = 0; i < 125; ++i) {
            Sleep(200);
            if (GetFileAttributesW(resultPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                sawResult = true;
                break;
            }
            if (GetFileAttributesW(donePath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                sawDone = true;
                // Wait briefly in case native --apply-tls-fix wrote resultPath right before donePath
                Sleep(100);
                if (GetFileAttributesW(resultPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    sawResult = true;
                }
                break;
            }
        }
        if (sawResult && parseResultFile()) {
            // Parsed full native result
        } else if (sawDone) {
            // Fallback for legacy VAGApplyTLSFix task pointing to InstallTLSFix.bat
            nowEnabled = IsTls12Enabled();
            ok = nowEnabled;
            QueryTlsKbStatus(true, kb7, kbVista);
            certBundleVer = ReadRootCertBundleVersion();
            rebootRequired = IsTlsRebootPending() || (ok && !wasEnabled);
            if (!ok) errMsg = "VAGApplyTLSFix task completed but TLS 1.2 registry keys were not enabled";
        } else {
            nowEnabled = IsTls12Enabled();
            ok = false;
            errMsg = "VAGApplyTLSFix task timed out before reporting status";
        }
    } else if (ApplyTlsFixElevated()) {
        if (!parseResultFile()) {
            ok = IsTls12Enabled();
            nowEnabled = ok;
            QueryTlsKbStatus(true, kb7, kbVista);
            certBundleVer = ReadRootCertBundleVersion();
            rebootRequired = IsTlsRebootPending() || (ok && !wasEnabled);
        }
    } else {
        nowEnabled = IsTls12Enabled();
        ok = false;
        errMsg = "Administrator privileges or VAGApplyTLSFix task required; reinstall Guest Tools or run Setup.exe";
    }

    EnqueueMessage("{\"type\":\"tls-fix-result\",\"ok\":" + std::string(ok ? "true" : "false") +
                   ",\"skipped\":" + std::string(skipped ? "true" : "false") +
                   ",\"tls12Enabled\":" + std::string(nowEnabled ? "true" : "false") +
                   ",\"tls12RegistryEnabled\":" + std::string(nowEnabled ? "true" : "false") +
                   ",\"kb3140245Present\":" + std::string(kb7 ? "true" : "false") +
                   ",\"kb4019276Present\":" + std::string(kbVista ? "true" : "false") +
                   ",\"certsImported\":" + std::to_string(certsImported) +
                   ",\"rootCertBundleVersion\":" + JsonEscape(certBundleVer) +
                   ",\"rebootRequired\":" + std::string(rebootRequired ? "true" : "false") +
                   ",\"error\":" + JsonEscape(errMsg) + "}");
    bool changed = false;
    std::string st = BuildStatusJson(changed, true);
    if (changed) EnqueueMessage(st);
}

// ---------------- Desktop Drop Helpers (U10 / U24) ----------------

std::wstring GetDesktopDir() {
    wchar_t path[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, SHGFP_TYPE_CURRENT, path))) {
        return std::wstring(path);
    }
    wchar_t prof[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH) > 0) {
        return std::wstring(prof) + L"\\Desktop";
    }
    return L"C:\\";
}

bool IsReservedDosName(const std::wstring& name) {
    size_t dot = name.find(L'.');
    std::wstring base = (dot == std::wstring::npos) ? name : name.substr(0, dot);
    std::wstring up;
    up.reserve(base.size());
    for (wchar_t ch : base) up.push_back((wchar_t)towupper(ch));
    if (up == L"CON" || up == L"PRN" || up == L"AUX" || up == L"NUL") return true;
    if (up.size() == 4 && (up.compare(0, 3, L"COM") == 0 || up.compare(0, 3, L"LPT") == 0) &&
        up[3] >= L'1' && up[3] <= L'9') {
        return true;
    }
    return false;
}

std::wstring SanitizeWindowsComponent(const std::wstring& raw) {
    std::wstring out;
    out.reserve(raw.size());
    for (wchar_t ch : raw) {
        if (ch < 0x20) continue;
        switch (ch) {
            case L'?':  out.push_back(0xFF1F); break;
            case L':':  out.push_back(0xFF1A); break;
            case L'*':  out.push_back(0xFF0A); break;
            case L'"':  out.push_back(0xFF02); break;
            case L'<':  out.push_back(0xFF1C); break;
            case L'>':  out.push_back(0xFF1E); break;
            case L'|':  out.push_back(0xFF5C); break;
            case L'\\': out.push_back(0xFF3C); break;
            default:    out.push_back(ch); break;
        }
    }
    while (!out.empty() && (out.back() == L' ' || out.back() == L'.')) {
        out.pop_back();
    }
    if (out.empty() || out == L"." || out == L"..") return L"";
    if (IsReservedDosName(out)) out.insert(out.begin(), L'_');
    return out;
}

bool SplitSafeRelativePath(const std::string& relUtf8, std::vector<std::wstring>& parts) {
    parts.clear();
    if (relUtf8.empty() || relUtf8[0] == '/') return false;
    std::string cur;
    auto flushPart = [&]() -> bool {
        if (cur.empty()) return true;
        if (cur == "." || cur == "..") return false;
        std::wstring w = Utf8ToWide(cur);
        if (w.empty()) return false;
        std::wstring safe = SanitizeWindowsComponent(w);
        if (safe.empty()) return false;
        parts.push_back(std::move(safe));
        cur.clear();
        return true;
    };
    for (char c : relUtf8) {
        if (c == '/') {
            if (!flushPart()) return false;
        } else {
            cur.push_back(c);
        }
    }
    if (!flushPart()) return false;
    return !parts.empty();
}

void DeletePathRecursively(const std::wstring& path) {
    if (path.empty()) return;
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if (attrs & FILE_ATTRIBUTE_READONLY) {
        SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileW((path + L"\\*").c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                DeletePathRecursively(path + L"\\" + fd.cFileName);
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
        RemoveDirectoryW(path.c_str());
    } else {
        DeleteFileW(path.c_str());
    }
}

void EmitDropProgress(const std::string& dropId, uint64_t bytesTransferred, uint64_t totalBytes, const std::string& currentName) {
    EnqueueProgressMessage("{\"type\":\"drop-progress\",\"id\":" + JsonEscape(dropId) +
                           ",\"bytes\":" + std::to_string(bytesTransferred) +
                           ",\"total\":" + std::to_string(totalBytes) +
                           ",\"name\":" + JsonEscape(currentName) + "}");
}

bool IsDropIdMarkedCancelled(const std::string& dropId) {
    std::lock_guard<std::mutex> lock(g_activeDropsMutex);
    return std::find(g_cancelledDropIds.begin(), g_cancelledDropIds.end(), dropId) != g_cancelledDropIds.end();
}

std::wstring UniqueChildName(const std::wstring& parentDir, const std::wstring& name, bool isDir) {
    std::wstring candidate = parentDir + L"\\" + name;
    if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES) return name;
    std::wstring stem = name, ext;
    if (!isDir) {
        size_t dot = name.rfind(L'.');
        if (dot != std::wstring::npos && dot > 0) {
            stem = name.substr(0, dot);
            ext = name.substr(dot);
        }
    }
    for (int i = 2; i <= 9999; ++i) {
        std::wstring alt = stem + L" (" + std::to_wstring(i) + L")" + ext;
        std::wstring full = parentDir + L"\\" + alt;
        if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES) return alt;
    }
    return name;
}

void EnsureDirectories(const std::wstring& dirPath) {
    if (dirPath.empty()) return;
    SHCreateDirectoryExW(nullptr, dirPath.c_str(), nullptr);
}

std::wstring ResolveDesktopTarget(const std::wstring& desktop, const std::vector<std::wstring>& parts,
                                  bool leafIsDir, std::map<std::wstring, std::wstring>& topMap,
                                  std::vector<std::wstring>* outCreatedTopPaths = nullptr) {
    auto it = topMap.find(parts[0]);
    if (it == topMap.end()) {
        bool topIsDir = (parts.size() > 1) || leafIsDir;
        std::wstring resolved = UniqueChildName(desktop, parts[0], topIsDir);
        it = topMap.emplace(parts[0], resolved).first;
        if (outCreatedTopPaths) {
            outCreatedTopPaths->push_back(desktop + L"\\" + resolved);
        }
    }
    std::wstring full = desktop + L"\\" + it->second;
    for (size_t i = 1; i < parts.size(); ++i) {
        full += L"\\" + parts[i];
    }
    return full;
}

std::string UrlPathEncodeUtf8(const std::string& rel) {
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : rel) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
            out.push_back((char)c);
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

struct DropManifestItem {
    std::string rel;
    bool isDir = false;
    uint64_t size = 0;
};

struct DropProgressTracker {
    std::string dropId;
    uint64_t totalBytes = 0;
    uint64_t bytesTransferred = 0;
    uint64_t lastReportBytes = 0;
    ULONGLONG lastReportTick = 0;
    std::string currentName;

    void MaybeEmit(bool force = false) {
        ULONGLONG now = GetTickCount64();
        if (force ||
            (bytesTransferred - lastReportBytes) >= 262144ULL ||
            (now - lastReportTick) >= 150ULL) {
            lastReportBytes = bytesTransferred;
            lastReportTick = now;
            EmitDropProgress(dropId, bytesTransferred, totalBytes, currentName);
        }
    }
};

bool DownloadHttpFileToDisk(HINTERNET hConnect, const std::wstring& basePath, const std::string& relUtf8,
                            const std::wstring& destPath, std::atomic<bool>& cancelFlag,
                            DropProgressTracker& progress, bool& outCancelled, std::string& errOut) {
    if (cancelFlag.load()) {
        outCancelled = true;
        errOut = "Cancelled";
        return false;
    }
    std::string encodedRel = UrlPathEncodeUtf8(relUtf8);
    std::wstring fullObjectPath = basePath;
    if (!fullObjectPath.empty() && fullObjectPath.back() != L'/') fullObjectPath.push_back(L'/');
    fullObjectPath += Utf8ToWide(encodedRel);

    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", fullObjectPath.c_str(),
                                        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hReq) {
        errOut = "WinHttpOpenRequest failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    BOOL sent = WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr);
    if (!sent) {
        if (cancelFlag.load()) {
            outCancelled = true;
            errOut = "Cancelled";
        } else {
            errOut = "WinHttpSendRequest/ReceiveResponse failed (" + std::to_string(GetLastError()) + ")";
        }
        WinHttpCloseHandle(hReq);
        return false;
    }
    DWORD status = 0, statusSize = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
    if (status < 200 || status >= 300) {
        if (cancelFlag.load()) {
            outCancelled = true;
            errOut = "Cancelled";
        } else {
            errOut = "HTTP " + std::to_string(status);
        }
        WinHttpCloseHandle(hReq);
        return false;
    }

    size_t slash = destPath.rfind(L'\\');
    if (slash != std::wstring::npos) EnsureDirectories(destPath.substr(0, slash));
    HANDLE hFile = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        errOut = "CreateFileW failed (" + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(hReq);
        return false;
    }

    std::vector<uint8_t> buf(65536);
    bool ok = true;
    while (true) {
        if (cancelFlag.load()) {
            outCancelled = true;
            errOut = "Cancelled";
            ok = false;
            break;
        }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) {
            if (cancelFlag.load()) { outCancelled = true; errOut = "Cancelled"; }
            else errOut = "WinHttpQueryDataAvailable failed";
            ok = false;
            break;
        }
        if (avail == 0) break;
        DWORD toRead = (DWORD)std::min<size_t>((size_t)avail, buf.size());
        DWORD readBytes = 0;
        if (!WinHttpReadData(hReq, buf.data(), toRead, &readBytes)) {
            if (cancelFlag.load()) { outCancelled = true; errOut = "Cancelled"; }
            else errOut = "WinHttpReadData failed";
            ok = false;
            break;
        }
        if (readBytes == 0) break;
        if (cancelFlag.load()) {
            outCancelled = true;
            errOut = "Cancelled";
            ok = false;
            break;
        }
        DWORD written = 0;
        if (!WriteFile(hFile, buf.data(), readBytes, &written, nullptr) || written != readBytes) {
            errOut = "WriteFile failed";
            ok = false;
            break;
        }
        progress.bytesTransferred += written;
        progress.MaybeEmit(false);
    }
    CloseHandle(hFile);
    WinHttpCloseHandle(hReq);
    if (!ok) DeleteFileW(destPath.c_str());
    return ok;
}

void HandleDropFilesWorker(std::string dropId, std::string baseUrlUtf8, std::vector<DropManifestItem> items) {
    auto state = std::make_shared<ActiveWebDavDrop>();
    {
        std::lock_guard<std::mutex> lock(g_activeDropsMutex);
        if (std::find(g_cancelledDropIds.begin(), g_cancelledDropIds.end(), dropId) != g_cancelledDropIds.end()) {
            state->cancelled.store(true);
        }
        g_activeWebDavDrops[dropId] = state;
    }

    uint64_t totalBytes = 0;
    for (const auto& entry : items) {
        if (!entry.isDir) totalBytes += entry.size;
    }
    DropProgressTracker progress;
    progress.dropId = dropId;
    progress.totalBytes = totalBytes;
    progress.lastReportTick = GetTickCount64();

    std::wstring baseUrlW = Utf8ToWide(baseUrlUtf8);
    URL_COMPONENTSW uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {}, path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1024;
    bool ok = true;
    bool cancelled = state->cancelled.load();
    std::string err;
    std::vector<std::string> savedNames;
    std::wstring desktop = GetDesktopDir();
    std::vector<std::wstring> createdTopPaths;

    if (cancelled) {
        ok = false;
        err = "Cancelled";
    } else if (!WinHttpCrackUrl(baseUrlW.c_str(), (DWORD)baseUrlW.size(), 0, &uc) || !host[0]) {
        ok = false;
        err = "Invalid drop baseUrl";
    } else {
        HINTERNET hSession = WinHttpOpen(L"VAGGuestAgent/1.4", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        HINTERNET hConnect = hSession ? WinHttpConnect(hSession, host, uc.nPort, 0) : nullptr;
        if (!hSession || !hConnect) {
            ok = false;
            err = "WinHttpConnect failed";
        } else {
            std::map<std::wstring, std::wstring> topMap;
            for (const auto& entry : items) {
                if (state->cancelled.load()) {
                    cancelled = true;
                    ok = false;
                    err = "Cancelled";
                    break;
                }
                std::vector<std::wstring> parts;
                if (!SplitSafeRelativePath(entry.rel, parts)) {
                    ok = false;
                    err = "Unsafe relative path: " + entry.rel;
                    break;
                }
                std::wstring destPath = ResolveDesktopTarget(desktop, parts, entry.isDir, topMap, &createdTopPaths);
                progress.currentName = WideToUtf8(parts.back());
                if (entry.isDir) {
                    EnsureDirectories(destPath);
                } else {
                    if (!DownloadHttpFileToDisk(hConnect, path, entry.rel, destPath, state->cancelled, progress, cancelled, err)) {
                        ok = false;
                        break;
                    }
                }
            }
            if (cancelled) {
                for (const auto& created : createdTopPaths) {
                    DeletePathRecursively(created);
                }
                savedNames.clear();
            } else if (ok) {
                progress.MaybeEmit(true);
                for (const auto& kv : topMap) savedNames.push_back(WideToUtf8(kv.second));
            }
            SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW, desktop.c_str(), nullptr);
        }
        if (hConnect) WinHttpCloseHandle(hConnect);
        if (hSession) WinHttpCloseHandle(hSession);
    }

    {
        std::lock_guard<std::mutex> lock(g_activeDropsMutex);
        auto it = g_activeWebDavDrops.find(dropId);
        if (it != g_activeWebDavDrops.end() && it->second == state) {
            g_activeWebDavDrops.erase(it);
        }
    }

    std::string reply = "{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) +
                        ",\"ok\":" + (ok ? "true" : "false") +
                        ",\"cancelled\":" + (cancelled ? "true" : "false") + ",\"saved\":[";
    for (size_t i = 0; i < savedNames.size(); ++i) {
        if (i) reply.push_back(',');
        reply += JsonEscape(savedNames[i]);
    }
    reply += "],\"error\":" + JsonEscape(err) + "}";
    EnqueueMessage(reply);
}

void HandleInlineDropMessage(const std::string& type, const JsonValue& msg) {
    std::lock_guard<std::mutex> lock(g_inlineDropMutex);
    std::string dropId = msg.Str("id");
    if (type == "drop-inline-begin") {
        if (g_inlineDrop.file != INVALID_HANDLE_VALUE) {
            CloseHandle(g_inlineDrop.file);
            g_inlineDrop.file = INVALID_HANDLE_VALUE;
        }
        g_inlineDrop = {};
        if (IsDropIdMarkedCancelled(dropId)) {
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) +
                           ",\"ok\":false,\"cancelled\":true,\"saved\":[],\"error\":\"Cancelled\"}");
            return;
        }
        std::vector<std::wstring> parts;
        if (!SplitSafeRelativePath(msg.Str("rel"), parts)) {
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"cancelled\":false,\"saved\":[],\"error\":\"Unsafe path\"}");
            return;
        }
        std::wstring desktop = GetDesktopDir();
        std::map<std::wstring, std::wstring> topMap;
        std::vector<std::wstring> createdTop;
        std::wstring destPath = ResolveDesktopTarget(desktop, parts, false, topMap, &createdTop);
        size_t slash = destPath.rfind(L'\\');
        if (slash != std::wstring::npos) EnsureDirectories(destPath.substr(0, slash));
        HANDLE hFile = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            if (!createdTop.empty()) DeletePathRecursively(createdTop[0]);
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"cancelled\":false,\"saved\":[],\"error\":\"CreateFileW failed\"}");
            return;
        }
        g_inlineDrop.dropId = dropId;
        g_inlineDrop.destDir = desktop;
        g_inlineDrop.topLevelPath = createdTop.empty() ? destPath : createdTop[0];
        g_inlineDrop.targetPath = destPath;
        g_inlineDrop.displayName = WideToUtf8(parts.back());
        int64_t sz = msg.Int("size", 0);
        g_inlineDrop.totalBytes = sz > 0 ? (uint64_t)sz : 0ULL;
        g_inlineDrop.bytesWritten = 0;
        g_inlineDrop.lastReportBytes = 0;
        g_inlineDrop.lastReportTick = GetTickCount64();
        g_inlineDrop.file = hFile;
        g_inlineDrop.active = true;
    } else if (type == "drop-inline-chunk") {
        if (!g_inlineDrop.active || g_inlineDrop.dropId != dropId || g_inlineDrop.file == INVALID_HANDLE_VALUE) return;
        std::vector<uint8_t> raw;
        if (!Base64Decode(msg.Str("data"), raw)) {
            CloseHandle(g_inlineDrop.file);
            g_inlineDrop.file = INVALID_HANDLE_VALUE;
            g_inlineDrop.active = false;
            DeletePathRecursively(g_inlineDrop.topLevelPath);
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"cancelled\":false,\"saved\":[],\"error\":\"Invalid base64 chunk\"}");
            return;
        }
        if (!raw.empty()) {
            DWORD written = 0;
            if (!WriteFile(g_inlineDrop.file, raw.data(), (DWORD)raw.size(), &written, nullptr) || written != raw.size()) {
                CloseHandle(g_inlineDrop.file);
                g_inlineDrop.file = INVALID_HANDLE_VALUE;
                g_inlineDrop.active = false;
                DeletePathRecursively(g_inlineDrop.topLevelPath);
                EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"cancelled\":false,\"saved\":[],\"error\":\"WriteFile failed\"}");
                return;
            }
            g_inlineDrop.bytesWritten += written;
            ULONGLONG now = GetTickCount64();
            if ((g_inlineDrop.bytesWritten - g_inlineDrop.lastReportBytes) >= 262144ULL ||
                (now - g_inlineDrop.lastReportTick) >= 150ULL) {
                g_inlineDrop.lastReportBytes = g_inlineDrop.bytesWritten;
                g_inlineDrop.lastReportTick = now;
                EmitDropProgress(dropId, g_inlineDrop.bytesWritten, g_inlineDrop.totalBytes, g_inlineDrop.displayName);
            }
        }
    } else if (type == "drop-inline-end") {
        if (!g_inlineDrop.active || g_inlineDrop.dropId != dropId) return;
        if (g_inlineDrop.file != INVALID_HANDLE_VALUE) {
            CloseHandle(g_inlineDrop.file);
            g_inlineDrop.file = INVALID_HANDLE_VALUE;
        }
        g_inlineDrop.active = false;
        EmitDropProgress(dropId, g_inlineDrop.bytesWritten,
                         g_inlineDrop.totalBytes > 0 ? g_inlineDrop.totalBytes : g_inlineDrop.bytesWritten,
                         g_inlineDrop.displayName);
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW, g_inlineDrop.destDir.c_str(), nullptr);
        std::wstring fileName = PathFindFileNameW(g_inlineDrop.targetPath.c_str());
        EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":true,\"cancelled\":false,\"saved\":[" +
                       JsonEscape(WideToUtf8(fileName)) + "],\"error\":\"\"}");
    }
}

void HandleDropCancel(const std::string& dropId) {
    if (!dropId.empty()) {
        std::lock_guard<std::mutex> lock(g_activeDropsMutex);
        if (g_cancelledDropIds.size() >= 32) g_cancelledDropIds.pop_front();
        g_cancelledDropIds.push_back(dropId);
        auto it = g_activeWebDavDrops.find(dropId);
        if (it != g_activeWebDavDrops.end() && it->second) {
            it->second->cancelled.store(true);
        }
    }
    std::lock_guard<std::mutex> lock(g_inlineDropMutex);
    if (g_inlineDrop.active && (dropId.empty() || g_inlineDrop.dropId == dropId)) {
        std::string cancelledId = g_inlineDrop.dropId;
        std::wstring topPath = g_inlineDrop.topLevelPath;
        std::wstring destDir = g_inlineDrop.destDir;
        if (g_inlineDrop.file != INVALID_HANDLE_VALUE) {
            CloseHandle(g_inlineDrop.file);
            g_inlineDrop.file = INVALID_HANDLE_VALUE;
        }
        g_inlineDrop.active = false;
        DeletePathRecursively(topPath);
        if (!destDir.empty()) {
            SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW, destDir.c_str(), nullptr);
        }
        EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(cancelledId) +
                       ",\"ok\":false,\"cancelled\":true,\"saved\":[],\"error\":\"Cancelled\"}");
    }
}

// ---------------- Gated Dev Harness RPC (OFF by default in production) ----------------

std::string DecodeConsoleBytesToUtf8(const std::string& raw, std::string& outEncoding) {
    if (raw.empty()) {
        outEncoding = "utf8";
        return "";
    }
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), (int)raw.size(), nullptr, 0);
    if (wlen > 0) {
        outEncoding = "utf8";
        return raw;
    }
    UINT cp = GetOEMCP();
    wlen = MultiByteToWideChar(cp, 0, raw.data(), (int)raw.size(), nullptr, 0);
    if (wlen <= 0) {
        cp = CP_ACP;
        wlen = MultiByteToWideChar(cp, 0, raw.data(), (int)raw.size(), nullptr, 0);
    }
    if (wlen <= 0) {
        outEncoding = "raw";
        return raw;
    }
    std::wstring w(wlen, L'\0');
    MultiByteToWideChar(cp, 0, raw.data(), (int)raw.size(), &w[0], wlen);
    outEncoding = "oem";
    return WideToUtf8(w);
}

struct Sha256Ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;

    void Init() {
        datalen = 0;
        bitlen = 0;
        state[0] = 0x6a09e667u; state[1] = 0xbb67ae85u; state[2] = 0x3c6ef372u; state[3] = 0xa54ff53au;
        state[4] = 0x510e527fu; state[5] = 0x9b05688cu; state[6] = 0x1f83d9abu; state[7] = 0x5be0cd19u;
    }

    static inline uint32_t Rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

    void Transform() {
        static const uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };
        uint32_t m[64];
        for (int i = 0, j = 0; i < 16; ++i, j += 4) {
            m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
                   ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = Rotr(m[i - 15], 7) ^ Rotr(m[i - 15], 18) ^ (m[i - 15] >> 3);
            uint32_t s1 = Rotr(m[i - 2], 17) ^ Rotr(m[i - 2], 19) ^ (m[i - 2] >> 10);
            m[i] = m[i - 16] + s0 + m[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + s1 + ch + k[i] + m[i];
            uint32_t s0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void Update(const uint8_t* bytes, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            data[datalen++] = bytes[i];
            if (datalen == 64) {
                Transform();
                bitlen += 512;
                datalen = 0;
            }
        }
    }

    std::string FinalHex() {
        size_t i = datalen;
        if (datalen < 56) {
            data[i++] = 0x80;
            while (i < 56) data[i++] = 0x00;
        } else {
            data[i++] = 0x80;
            while (i < 64) data[i++] = 0x00;
            Transform();
            memset(data, 0, 56);
        }
        bitlen += (uint64_t)datalen * 8ULL;
        for (int k = 0; k < 8; ++k) {
            data[63 - k] = (uint8_t)((bitlen >> (k * 8)) & 0xFFu);
        }
        Transform();
        static const char hex[] = "0123456789abcdef";
        std::string out(64, '0');
        for (int w = 0; w < 8; ++w) {
            for (int b = 0; b < 4; ++b) {
                uint8_t byteVal = (uint8_t)((state[w] >> (24 - b * 8)) & 0xFFu);
                out[(w * 4 + b) * 2] = hex[byteVal >> 4];
                out[(w * 4 + b) * 2 + 1] = hex[byteVal & 0x0Fu];
            }
        }
        return out;
    }
};

void ReadPipeToStringBounded(HANDLE hPipe, std::string* out, size_t maxBytes) {
    char buf[4096];
    DWORD readBytes = 0;
    while (ReadFile(hPipe, buf, sizeof(buf), &readBytes, nullptr) && readBytes > 0) {
        if (out->size() < maxBytes) {
            size_t take = std::min<size_t>((size_t)readBytes, maxBytes - out->size());
            out->append(buf, take);
        }
    }
}

struct CapturedProcessResult {
    bool started = false;
    DWORD startError = 0;
    bool timedOut = false;
    DWORD exitCode = 1;
    std::string rawOut;
    std::string rawErr;
};

CapturedProcessResult RunCapturedProcessWithJob(
    const std::wstring& commandLine,
    const std::wstring& cwd,
    DWORD timeoutMs,
    bool mergeStderrToStdout,
    size_t maxPipeBytes) {
    CapturedProcessResult res;
    if (commandLine.empty()) {
        res.startError = ERROR_INVALID_PARAMETER;
        return res;
    }

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE outRd = nullptr, outWr = nullptr, errRd = nullptr, errWr = nullptr;
    if (!CreatePipe(&outRd, &outWr, &sa, 0)) {
        res.startError = GetLastError();
        return res;
    }
    SetHandleInformation(outRd, HANDLE_FLAG_INHERIT, 0);
    if (!mergeStderrToStdout) {
        if (!CreatePipe(&errRd, &errWr, &sa, 0)) {
            res.startError = GetLastError();
            CloseHandle(outRd);
            CloseHandle(outWr);
            return res;
        }
        SetHandleInformation(errRd, HANDLE_FLAG_INHERIT, 0);
    }

    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (hJob) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }

    // Bind stdin to a closed anonymous pipe (FILE_TYPE_PIPE -> immediate EOF)
    // so .NET / PowerShell children see Console.IsInputRedirected == true and
    // never hang (L"NUL" reports FILE_TYPE_CHAR, which still blocks bare
    // `powershell -Command ...` without `-InputFormat None` / piped stdin).
    HANDLE hStdinIn = INVALID_HANDLE_VALUE;
    HANDLE hStdinWr = nullptr;
    if (CreatePipe(&hStdinIn, &hStdinWr, &sa, 0)) {
        SetHandleInformation(hStdinWr, HANDLE_FLAG_INHERIT, 0);
        CloseHandle(hStdinWr);
        hStdinWr = nullptr;
    } else {
        hStdinIn = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = outWr;
    si.hStdError = mergeStderrToStdout ? outWr : errWr;
    si.hStdInput = (hStdinIn != INVALID_HANDLE_VALUE) ? hStdinIn : INVALID_HANDLE_VALUE;

    PROCESS_INFORMATION pi = {};
    std::wstring mutableCmd = commandLine;
    DWORD createFlags = CREATE_NO_WINDOW | CREATE_SUSPENDED | (hJob ? CREATE_BREAKAWAY_FROM_JOB : 0);
    BOOL started = CreateProcessW(
        nullptr, &mutableCmd[0], nullptr, nullptr, TRUE, createFlags,
        nullptr, cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    if (!started && (createFlags & CREATE_BREAKAWAY_FROM_JOB)) {
        // Pre-Win8 parent jobs without BREAKAWAY_OK reject CREATE_BREAKAWAY_FROM_JOB; retry without it.
        mutableCmd = commandLine;
        started = CreateProcessW(
            nullptr, &mutableCmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
            nullptr, cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    }
    if (hStdinIn != INVALID_HANDLE_VALUE) CloseHandle(hStdinIn);
    CloseHandle(outWr);
    if (errWr) CloseHandle(errWr);

    if (!started) {
        res.startError = GetLastError();
        if (hJob) CloseHandle(hJob);
        CloseHandle(outRd);
        if (errRd) CloseHandle(errRd);
        return res;
    }

    res.started = true;
    bool inJob = false;
    if (hJob) {
        inJob = (AssignProcessToJobObject(hJob, pi.hProcess) != FALSE);
    }
    ResumeThread(pi.hThread);

    std::thread tOut(ReadPipeToStringBounded, outRd, &res.rawOut, maxPipeBytes);
    std::thread tErr;
    if (errRd) {
        tErr = std::thread(ReadPipeToStringBounded, errRd, &res.rawErr, maxPipeBytes);
    }

    DWORD waitRc = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (waitRc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &res.exitCode);
    } else {
        res.timedOut = true;
        res.exitCode = 124;
        if (inJob && hJob) {
            TerminateJobObject(hJob, 124);
        }
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 5000);
    }

    // Closing hJob (KILL_ON_JOB_CLOSE) terminates any surviving detached grandchildren still
    // holding inherited pipe handles so reader threads never deadlock in ReadFile.
    if (hJob) CloseHandle(hJob);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (tOut.joinable()) tOut.join();
    if (tErr.joinable()) tErr.join();
    CloseHandle(outRd);
    if (errRd) CloseHandle(errRd);
    return res;
}

static const wchar_t* const kDevExecPipeName = L"\\\\.\\pipe\\VAGDevExecSvc";
static constexpr DWORD kPipeRejectRemoteClientsFlag = 0x00000008u; // PIPE_REJECT_REMOTE_CLIENTS (Vista+)

bool IsCurrentProcessElevated() {
    if (g_serviceMode.load()) return true;
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
    bool elevated = false;
    if (HasVistaKernel(GetWindowsNTVersion())) {
        TOKEN_ELEVATION te = {};
        DWORD retLen = 0;
        if (GetTokenInformation(hTok, TokenElevation, &te, sizeof(te), &retLen)) {
            elevated = (te.TokenIsElevated != 0);
        }
    } else {
        // Pre-Vista (XP / Win2k): no UAC split tokens; check local Administrators membership.
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        PSID adminSid = nullptr;
        if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                     DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
            BOOL isMember = FALSE;
            if (CheckTokenMembership(nullptr, adminSid, &isMember) && isMember) {
                elevated = true;
            }
            FreeSid(adminSid);
        }
    }
    CloseHandle(hTok);
    return elevated;
}

std::string ExecuteDevExecJson(const std::string& id, const std::string& command, const std::string& cwd,
                               bool shell, int64_t rawTimeoutMs) {
    if (command.empty()) {
        return "{\"type\":\"exec-result\",\"id\":" + JsonEscape(id) +
               ",\"ok\":false,\"error\":\"Empty command\"}";
    }
    DWORD timeoutMs = 60000;
    if (rawTimeoutMs > 0) {
        timeoutMs = (rawTimeoutMs > 600000) ? 600000u : (DWORD)rawTimeoutMs;
    }
    static constexpr size_t kMaxPipeBytes = 256 * 1024;

    std::wstring cmdW = Utf8ToWide(command);
    if (shell) {
        cmdW = L"\"" + GetNativeSystem32Path(L"cmd.exe") + L"\" /c " + cmdW;
    }
    std::wstring cwdW = cwd.empty() ? std::wstring() : Utf8ToWide(cwd);

    CapturedProcessResult res = RunCapturedProcessWithJob(cmdW, cwdW, timeoutMs, false, kMaxPipeBytes);
    if (!res.started) {
        return "{\"type\":\"exec-result\",\"id\":" + JsonEscape(id) +
               ",\"ok\":false,\"error\":\"CreateProcessW failed (" + std::to_string(res.startError) + ")\"}";
    }

    std::string encOut, encErr;
    std::string utf8Out = DecodeConsoleBytesToUtf8(res.rawOut, encOut);
    std::string utf8Err = DecodeConsoleBytesToUtf8(res.rawErr, encErr);

    return "{\"type\":\"exec-result\",\"id\":" + JsonEscape(id) +
           ",\"ok\":" + std::string(res.timedOut ? "false" : "true") +
           ",\"exitCode\":" + std::to_string(res.exitCode) +
           ",\"timedOut\":" + std::string(res.timedOut ? "true" : "false") +
           ",\"stdoutEncoding\":" + JsonEscape(encOut) +
           ",\"stderrEncoding\":" + JsonEscape(encErr) +
           ",\"stdout\":" + JsonEscape(utf8Out) +
           ",\"stderr\":" + JsonEscape(utf8Err) + "}";
}

bool ForwardDevRpcToElevatedService(const std::string& reqJsonLine, std::string& outRespLine, std::string& outErr) {
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 15; ++attempt) {
        hPipe = CreateFileW(
            kDevExecPipeName,
            FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(kDevExecPipeName, 200);
            continue;
        }
        outErr = "Elevated DevExec service unavailable (VAGGuestAgentService pipe err=" + std::to_string(err) + ")";
        return false;
    }
    if (hPipe == INVALID_HANDLE_VALUE) {
        outErr = "Elevated DevExec service busy/unavailable";
        return false;
    }

    std::string wire = reqJsonLine;
    if (wire.empty() || wire.back() != '\n') wire.push_back('\n');
    size_t off = 0;
    while (off < wire.size()) {
        DWORD written = 0;
        if (!WriteFile(hPipe, wire.data() + off, (DWORD)(wire.size() - off), &written, nullptr) || written == 0) {
            DWORD err = GetLastError();
            CloseHandle(hPipe);
            outErr = "Write to elevated DevExec pipe failed (" + std::to_string(err) + ")";
            return false;
        }
        off += written;
    }
    FlushFileBuffers(hPipe);

    std::string resp;
    char buf[4096];
    static constexpr size_t kMaxPipeRespBytes = 1024 * 1024;
    while (resp.size() < kMaxPipeRespBytes) {
        DWORD got = 0;
        if (!ReadFile(hPipe, buf, sizeof(buf), &got, nullptr) || got == 0) break;
        resp.append(buf, got);
        size_t nl = resp.find('\n');
        if (nl != std::string::npos) {
            resp.resize(nl);
            break;
        }
    }
    CloseHandle(hPipe);
    if (!resp.empty() && resp.back() == '\r') resp.pop_back();
    if (resp.empty()) {
        outErr = "Empty response from elevated DevExec service";
        return false;
    }
    outRespLine = std::move(resp);
    return true;
}

void HandleDevExecWorker(std::string id, std::string command, std::string cwd, bool shell,
                         bool elevated, int64_t rawTimeoutMs) {
    if (elevated && !IsCurrentProcessElevated()) {
        std::string req = "{\"type\":\"dev-exec\",\"id\":" + JsonEscape(id) +
                          ",\"command\":" + JsonEscape(command) +
                          ",\"cwd\":" + JsonEscape(cwd) +
                          ",\"shell\":" + std::string(shell ? "true" : "false") +
                          ",\"timeoutMs\":" + std::to_string(rawTimeoutMs) + "}";
        std::string resp, err;
        if (ForwardDevRpcToElevatedService(req, resp, err)) {
            EnqueueMessage(resp);
        } else {
            EnqueueMessage("{\"type\":\"exec-result\",\"id\":" + JsonEscape(id) +
                           ",\"ok\":false,\"error\":" + JsonEscape(err) + "}");
        }
        return;
    }
    EnqueueMessage(ExecuteDevExecJson(id, command, cwd, shell, rawTimeoutMs));
}

void HandleStageHttpWorker(std::string id, std::string urlUtf8, std::string destUtf8, std::string expectedSha256) {
    std::wstring urlW = Utf8ToWide(urlUtf8);
    std::wstring destW = Utf8ToWide(destUtf8);
    URL_COMPONENTS uc = {};
    wchar_t host[256] = {};
    wchar_t path[2048] = {};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(urlW.c_str(), (DWORD)urlW.size(), 0, &uc) || !host[0] || destW.empty() ||
        (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS)) {
        EnqueueMessage("{\"type\":\"stage-result\",\"id\":" + JsonEscape(id) +
                       ",\"ok\":false,\"error\":\"Invalid http/https url or dest\"}");
        return;
    }

    HINTERNET hSession = WinHttpOpen(L"VAGGuestAgent/2.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (hSession) {
        WinHttpSetTimeouts(hSession, 15000, 15000, 30000, 60000);
    }
    HINTERNET hConnect = hSession ? WinHttpConnect(hSession, host, uc.nPort, 0) : nullptr;
    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = hConnect ? WinHttpOpenRequest(hConnect, L"GET", path[0] ? path : L"/",
                                                   nullptr, WINHTTP_NO_REFERER,
                                                   WINHTTP_DEFAULT_ACCEPT_TYPES, flags) : nullptr;
    bool ok = false;
    std::string err;
    uint64_t totalBytes = 0;
    std::string actualSha;

    if (!hReq) {
        err = "WinHttp init failed (" + std::to_string(GetLastError()) + ")";
    } else if (!WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
               !WinHttpReceiveResponse(hReq, nullptr)) {
        err = "WinHttp request failed (" + std::to_string(GetLastError()) + ")";
    } else {
        DWORD status = 0, statusSize = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
        if (status < 200 || status >= 300) {
            err = "HTTP " + std::to_string(status);
        } else {
            size_t slash = destW.rfind(L'\\');
            if (slash != std::wstring::npos) EnsureDirectories(destW.substr(0, slash));
            uint64_t tmpSeq = g_stageTmpSeq.fetch_add(1) + 1;
            std::wstring tmpPath = destW + L".vagtmp." + std::to_wstring(GetCurrentProcessId()) +
                                   L"." + std::to_wstring(tmpSeq);
            HANDLE hFile = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile == INVALID_HANDLE_VALUE) {
                err = "CreateFileW failed (" + std::to_string(GetLastError()) + ")";
            } else {
                Sha256Ctx sha;
                sha.Init();
                std::vector<uint8_t> buf(65536);
                ok = true;
                while (true) {
                    DWORD avail = 0;
                    if (!WinHttpQueryDataAvailable(hReq, &avail)) { err = "WinHttpQueryDataAvailable failed"; ok = false; break; }
                    if (avail == 0) break;
                    DWORD toRead = (DWORD)std::min<size_t>((size_t)avail, buf.size());
                    DWORD readBytes = 0;
                    if (!WinHttpReadData(hReq, buf.data(), toRead, &readBytes)) { err = "WinHttpReadData failed"; ok = false; break; }
                    if (readBytes == 0) break;
                    DWORD written = 0;
                    if (!WriteFile(hFile, buf.data(), readBytes, &written, nullptr) || written != readBytes) {
                        err = "WriteFile failed"; ok = false; break;
                    }
                    sha.Update(buf.data(), readBytes);
                    totalBytes += written;
                }
                CloseHandle(hFile);
                if (ok) {
                    actualSha = sha.FinalHex();
                    if (!expectedSha256.empty()) {
                        std::string wantLow = expectedSha256;
                        for (char& c : wantLow) c = (char)tolower((unsigned char)c);
                        if (wantLow != actualSha) {
                            ok = false;
                            err = "SHA-256 mismatch (expected " + wantLow + ", got " + actualSha + ")";
                        }
                    }
                }
                if (ok) {
                    if (!MoveFileExW(tmpPath.c_str(), destW.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                        ok = false;
                        err = "MoveFileExW failed (" + std::to_string(GetLastError()) + ")";
                        DeleteFileW(tmpPath.c_str());
                    }
                } else {
                    DeleteFileW(tmpPath.c_str());
                }
            }
        }
    }

    if (hReq) WinHttpCloseHandle(hReq);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);

    EnqueueMessage("{\"type\":\"stage-result\",\"id\":" + JsonEscape(id) +
                   ",\"ok\":" + std::string(ok ? "true" : "false") +
                   ",\"bytes\":" + std::to_string(totalBytes) +
                   ",\"sha256\":" + JsonEscape(actualSha) +
                   ",\"dest\":" + JsonEscape(destUtf8) +
                   ",\"error\":" + JsonEscape(err) + "}");
}

void HandleQueryEventsWorker(std::string id, std::string logName, int maxCount) {
    if (logName.empty()) logName = "System";
    if (maxCount <= 0) maxCount = 20;
    if (maxCount > 100) maxCount = 100;

    HANDLE hLog = OpenEventLogW(nullptr, Utf8ToWide(logName).c_str());
    if (!hLog) {
        EnqueueMessage("{\"type\":\"events-result\",\"id\":" + JsonEscape(id) +
                       ",\"ok\":false,\"error\":\"OpenEventLogW failed (" + std::to_string(GetLastError()) + ")\"}");
        return;
    }

    std::vector<uint8_t> buf(64 * 1024);
    std::string eventsJson = "[";
    int collected = 0;
    DWORD readBytes = 0, minBytes = 0;
    while (collected < maxCount &&
           ReadEventLogW(hLog, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ, 0,
                         buf.data(), (DWORD)buf.size(), &readBytes, &minBytes)) {
        DWORD offset = 0;
        while (offset + sizeof(EVENTLOGRECORD) <= readBytes && collected < maxCount) {
            const auto* rec = reinterpret_cast<const EVENTLOGRECORD*>(buf.data() + offset);
            if (rec->Length < sizeof(EVENTLOGRECORD) || offset + rec->Length > readBytes) break;
            const wchar_t* srcW = reinterpret_cast<const wchar_t*>(buf.data() + offset + sizeof(EVENTLOGRECORD));
            size_t maxChars = (rec->Length - sizeof(EVENTLOGRECORD)) / sizeof(wchar_t);
            size_t srcLen = wcsnlen(srcW, maxChars);
            std::string srcUtf8 = WideToUtf8(std::wstring(srcW, srcLen));
            if (collected > 0) eventsJson.push_back(',');
            eventsJson += "{\"record\":" + std::to_string(rec->RecordNumber) +
                          ",\"eventId\":" + std::to_string(rec->EventID & 0xFFFFu) +
                          ",\"type\":" + std::to_string(rec->EventType) +
                          ",\"time\":" + std::to_string(rec->TimeGenerated) +
                          ",\"source\":" + JsonEscape(srcUtf8) + "}";
            ++collected;
            offset += rec->Length;
        }
    }
    eventsJson.push_back(']');
    CloseEventLog(hLog);

    EnqueueMessage("{\"type\":\"events-result\",\"id\":" + JsonEscape(id) +
                   ",\"ok\":true,\"log\":" + JsonEscape(logName) +
                   ",\"count\":" + std::to_string(collected) +
                   ",\"events\":" + eventsJson + "}");
}

bool IsSafeQuotedWinPathUtf8(const std::string& s) {
    if (s.empty() || s.size() > 32767) return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == '"' || c == 0x7f) return false;
    }
    if (s.back() == '\\') return false;
    return true;
}

std::string ExecuteInstallDriverJson(const std::string& id, const std::string& infUtf8, const std::string& certUtf8) {
    if (!IsSafeQuotedWinPathUtf8(infUtf8)) {
        return "{\"type\":\"install-driver-result\",\"id\":" + JsonEscape(id) +
               ",\"ok\":false,\"error\":\"Invalid or missing inf path\"}";
    }
    if (!certUtf8.empty() && !IsSafeQuotedWinPathUtf8(certUtf8)) {
        return "{\"type\":\"install-driver-result\",\"id\":" + JsonEscape(id) +
               ",\"ok\":false,\"error\":\"Invalid cert path\"}";
    }
    if (!certUtf8.empty()) {
        std::vector<uint8_t> raw;
        if (ReadBinaryFile(Utf8ToWide(certUtf8), raw) && !raw.empty()) {
            for (const wchar_t* storeName : {L"ROOT", L"TrustedPublisher"}) {
                HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                              CERT_SYSTEM_STORE_LOCAL_MACHINE, storeName);
                if (st) {
                    AddDerOrPemCertToStore(st, raw);
                    CertCloseStore(st, 0);
                }
            }
        }
    }

    std::wstring pnpUtil = GetNativeSystem32Path(L"pnputil.exe");
    DWORD pnpAttr = GetFileAttributesW(pnpUtil.c_str());
    bool hasPnpUtil = (pnpAttr != INVALID_FILE_ATTRIBUTES && !(pnpAttr & FILE_ATTRIBUTE_DIRECTORY));
    std::wstring cmdW;
    if (hasPnpUtil) {
        cmdW = L"\"" + pnpUtil + L"\" -i -a \"" + Utf8ToWide(infUtf8) + L"\"";
    } else {
        cmdW = L"\"" + GetNativeSystem32Path(L"rundll32.exe") + L"\" setupapi.dll,InstallHinfSection DefaultInstall 132 \"" +
               Utf8ToWide(infUtf8) + L"\"";
    }

    CapturedProcessResult res = RunCapturedProcessWithJob(cmdW, std::wstring(), 180000, true, 128 * 1024);
    if (!res.started) {
        return "{\"type\":\"install-driver-result\",\"id\":" + JsonEscape(id) +
               ",\"ok\":false,\"error\":\"CreateProcessW failed (" + std::to_string(res.startError) + ")\"}";
    }

    std::string enc;
    std::string utf8Out = DecodeConsoleBytesToUtf8(res.rawOut, enc);
    bool ok = !res.timedOut && (res.exitCode == 0 || res.exitCode == 259 || res.exitCode == 3010);
    bool needsReboot = !res.timedOut && (res.exitCode == 3010);
    return "{\"type\":\"install-driver-result\",\"id\":" + JsonEscape(id) +
           ",\"ok\":" + std::string(ok ? "true" : "false") +
           ",\"exitCode\":" + std::to_string(res.exitCode) +
           ",\"timedOut\":" + std::string(res.timedOut ? "true" : "false") +
           ",\"needsReboot\":" + std::string(needsReboot ? "true" : "false") +
           ",\"output\":" + JsonEscape(utf8Out) + "}";
}

void HandleInstallDriverWorker(std::string id, std::string infUtf8, std::string certUtf8, bool elevated) {
    if (elevated && !IsCurrentProcessElevated()) {
        std::string req = "{\"type\":\"install_driver\",\"id\":" + JsonEscape(id) +
                          ",\"inf\":" + JsonEscape(infUtf8) +
                          ",\"cert\":" + JsonEscape(certUtf8) + "}";
        std::string resp, err;
        if (ForwardDevRpcToElevatedService(req, resp, err)) {
            EnqueueMessage(resp);
        } else {
            EnqueueMessage("{\"type\":\"install-driver-result\",\"id\":" + JsonEscape(id) +
                           ",\"ok\":false,\"error\":" + JsonEscape(err) + "}");
        }
        return;
    }
    EnqueueMessage(ExecuteInstallDriverJson(id, infUtf8, certUtf8));
}

bool PipeReadChunkOverlapped(HANDLE hPipe, HANDLE hEv, void* buf, DWORD bufSize, DWORD timeoutMs, DWORD& outGot) {
    outGot = 0;
    ResetEvent(hEv);
    OVERLAPPED ov = {};
    ov.hEvent = hEv;
    DWORD got = 0;
    if (ReadFile(hPipe, buf, bufSize, &got, &ov)) {
        outGot = got;
        return got > 0;
    }
    if (GetLastError() != ERROR_IO_PENDING) return false;
    HANDLE waits[2] = {hEv, g_stopEvent};
    DWORD waitCount = g_stopEvent ? 2 : 1;
    DWORD w = WaitForMultipleObjects(waitCount, waits, FALSE, timeoutMs);
    if (w != WAIT_OBJECT_0) {
        CancelIo(hPipe);
        DWORD ignored = 0;
        GetOverlappedResult(hPipe, &ov, &ignored, TRUE);
        return false;
    }
    if (!GetOverlappedResult(hPipe, &ov, &got, FALSE) || got == 0) return false;
    outGot = got;
    return true;
}

bool PipeWriteAllOverlapped(HANDLE hPipe, HANDLE hEv, const std::string& data, DWORD timeoutMs) {
    size_t off = 0;
    while (off < data.size()) {
        ResetEvent(hEv);
        OVERLAPPED ov = {};
        ov.hEvent = hEv;
        DWORD written = 0;
        if (!WriteFile(hPipe, data.data() + off, (DWORD)(data.size() - off), &written, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING) return false;
            HANDLE waits[2] = {hEv, g_stopEvent};
            DWORD waitCount = g_stopEvent ? 2 : 1;
            DWORD w = WaitForMultipleObjects(waitCount, waits, FALSE, timeoutMs);
            if (w != WAIT_OBJECT_0) {
                CancelIo(hPipe);
                DWORD ignored = 0;
                GetOverlappedResult(hPipe, &ov, &ignored, TRUE);
                return false;
            }
            if (!GetOverlappedResult(hPipe, &ov, &written, FALSE) || written == 0) return false;
        }
        off += written;
    }
    return true;
}

static std::atomic<int> g_devPipeActiveClients{0};

bool VerifyDevPipeClientIdentity(HANDLE hPipe) {
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    if (!hK32) return false;
    using GetNamedPipeClientProcessIdFn = BOOL (WINAPI*)(HANDLE, PULONG);
    using QueryFullProcessImageNameWFn = BOOL (WINAPI*)(HANDLE, DWORD, LPWSTR, PDWORD);
    auto pGetClientPid = reinterpret_cast<GetNamedPipeClientProcessIdFn>(
        GetProcAddress(hK32, "GetNamedPipeClientProcessId"));
    auto pQueryImageName = reinterpret_cast<QueryFullProcessImageNameWFn>(
        GetProcAddress(hK32, "QueryFullProcessImageNameW"));
    if (!pGetClientPid || !pQueryImageName) return false;

    ULONG clientPid = 0;
    if (!pGetClientPid(hPipe, &clientPid) || clientPid == 0) return false;

    // 0x1000 = PROCESS_QUERY_LIMITED_INFORMATION (Vista+)
    HANDLE hClient = OpenProcess(0x1000u, FALSE, clientPid);
    if (!hClient) return false;

    std::wstring clientPath(4096, L'\0');
    DWORD clientLen = (DWORD)clientPath.size();
    BOOL gotClient = pQueryImageName(hClient, 0, &clientPath[0], &clientLen);
    CloseHandle(hClient);
    if (!gotClient || clientLen == 0 || clientLen >= clientPath.size()) return false;
    clientPath.resize(clientLen);

    std::wstring selfPath(4096, L'\0');
    DWORD selfLen = (DWORD)selfPath.size();
    if (!pQueryImageName(GetCurrentProcess(), 0, &selfPath[0], &selfLen) ||
        selfLen == 0 || selfLen >= selfPath.size()) {
        return false;
    }
    selfPath.resize(selfLen);

    return _wcsicmp(clientPath.c_str(), selfPath.c_str()) == 0;
}

HANDLE CreateHardenedDevExecPipeInstance(DWORD pipeMode, bool firstInstance) {
    // Local-only dev-gated fail-closed DACL + Medium Mandatory Label:
    // - SYSTEM & Administrators: GA (full control)
    // - Interactive Users (IU): 0x0012018b (FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES),
    //   explicitly omitting FILE_CREATE_PIPE_INSTANCE (0x0004) so non-admins cannot create rogue instances.
    // - Medium integrity No-Write-Up (S:(ML;;NW;;;ME)) blocks Low-IL / AppContainer callers.
    static const wchar_t* const kDevPipeSddl =
        L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012018b;;;IU)S:(ML;;NW;;;ME)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kDevPipeSddl, SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return INVALID_HANDLE_VALUE; // Fail closed: never fall back to a default/null DACL.
    }
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if (firstInstance) {
        openMode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    HANDLE hPipe = CreateNamedPipeW(
        kDevExecPipeName,
        openMode,
        pipeMode,
        8,
        65536, 65536, 0,
        &sa);
    LocalFree(sd);
    return hPipe;
}

void HandleDevPipeClient(HANDLE hPipe) {
    // Authenticate caller image path BEFORE reading or writing a single byte.
    if (!IsDevRpcEnabled() || !VerifyDevPipeClientIdentity(hPipe)) {
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
        return;
    }
    HANDLE hEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEv) {
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
        return;
    }
    std::string req;
    char buf[4096];
    static constexpr size_t kMaxPipeReqBytes = 64 * 1024;
    while (req.size() < kMaxPipeReqBytes) {
        DWORD got = 0;
        if (!PipeReadChunkOverlapped(hPipe, hEv, buf, sizeof(buf), 15000, got)) break;
        req.append(buf, got);
        size_t nl = req.find('\n');
        if (nl != std::string::npos) {
            req.resize(nl);
            break;
        }
    }
    if (!req.empty() && req.back() == '\r') req.pop_back();

    std::string resp;
    JsonValue msg;
    JsonParser parser(req);
    if (!IsDevRpcEnabled()) {
        resp = "{\"type\":\"rpc-result\",\"ok\":false,\"error\":\"dev-rpc-disabled\"}";
    } else if (!parser.Parse(msg) || msg.type != JsonValue::JObject) {
        resp = "{\"type\":\"rpc-result\",\"ok\":false,\"error\":\"invalid-json\"}";
    } else {
        std::string type = msg.Str("type");
        std::string id = msg.Str("id");
        if (type == "exec" || type == "dev-exec") {
            std::string cmd = msg.Str("command");
            if (cmd.empty()) cmd = msg.Str("cmdLine");
            resp = ExecuteDevExecJson(id, cmd, msg.Str("cwd"), msg.Bool("shell", true), msg.Int("timeoutMs", 60000));
        } else if (type == "install_driver") {
            resp = ExecuteInstallDriverJson(id, msg.Str("inf"), msg.Str("cert"));
        } else {
            resp = "{\"type\":\"rpc-result\",\"id\":" + JsonEscape(id) +
                   ",\"ok\":false,\"error\":\"unsupported-elevated-rpc\"}";
        }
    }

    resp.push_back('\n');
    PipeWriteAllOverlapped(hPipe, hEv, resp, 30000);
    FlushFileBuffers(hPipe);
    CloseHandle(hEv);
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
}

void DevExecServicePipeLoop() {
    if (!HasVistaKernel(GetWindowsNTVersion())) {
        // Pre-Vista (XP / Win2003): no UAC split token (interactive Admin runs elevated directly)
        // and GetNamedPipeClientProcessId / QueryFullProcessImageNameW are Vista+ APIs.
        return;
    }
    HANDLE hConnectEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hConnectEvent) return;
    DWORD pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | kPipeRejectRemoteClientsFlag;
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    while (!g_stopping.load()) {
        if (!IsDevRpcEnabled()) {
            if (hPipe != INVALID_HANDLE_VALUE) {
                CloseHandle(hPipe);
                hPipe = INVALID_HANDLE_VALUE;
            }
            WaitForSingleObject(g_stopEvent, 2000);
            continue;
        }
        if (hPipe == INVALID_HANDLE_VALUE) {
            bool firstInst = (g_devPipeActiveClients.load() == 0);
            hPipe = CreateHardenedDevExecPipeInstance(pipeMode, firstInst);
            if (hPipe == INVALID_HANDLE_VALUE) {
                WaitForSingleObject(g_stopEvent, 1000);
                continue;
            }
        }

        ResetEvent(hConnectEvent);
        OVERLAPPED ov = {};
        ov.hEvent = hConnectEvent;
        BOOL connected = ConnectNamedPipe(hPipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = {hConnectEvent, g_stopEvent};
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0) {
                    DWORD ignored = 0;
                    connected = GetOverlappedResult(hPipe, &ov, &ignored, FALSE);
                } else {
                    CancelIo(hPipe);
                    CloseHandle(hPipe);
                    hPipe = INVALID_HANDLE_VALUE;
                    break;
                }
            }
        }
        if (connected) {
            HANDLE hNextPipe = IsDevRpcEnabled()
                ? CreateHardenedDevExecPipeInstance(pipeMode, false)
                : INVALID_HANDLE_VALUE;
            HANDLE hClientPipe = hPipe;
            hPipe = hNextPipe;
            g_devPipeActiveClients.fetch_add(1);
            std::thread([hClientPipe]() {
                HandleDevPipeClient(hClientPipe);
                g_devPipeActiveClients.fetch_sub(1);
            }).detach();
        } else {
            CloseHandle(hPipe);
            hPipe = INVALID_HANDLE_VALUE;
        }
    }
    if (hPipe != INVALID_HANDLE_VALUE) {
        CloseHandle(hPipe);
    }
    CloseHandle(hConnectEvent);
}

void HandleSetDisplayMode(const std::string& id, int width, int height, int bpp) {
    if (width < 640 || width > 4096 || height < 480 || height > 2560) {
        EnqueueMessage("{\"type\":\"display-mode-result\",\"id\":" + JsonEscape(id) +
                       ",\"ok\":false,\"error\":\"Resolution out of range\"}");
        return;
    }
    if (bpp != 16 && bpp != 24 && bpp != 32) bpp = 32;
    DEVMODEW dm = {};
    dm.dmSize = sizeof(dm);
    bool matched = false;
    DEVMODEW cand = {};
    cand.dmSize = sizeof(cand);
    for (DWORD i = 0; EnumDisplaySettingsW(nullptr, i, &cand); ++i) {
        if ((int)cand.dmPelsWidth == width && (int)cand.dmPelsHeight == height &&
            (int)cand.dmBitsPerPel == bpp) {
            dm = cand;
            matched = true;
            break;
        }
    }
    if (!matched) {
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
        dm.dmPelsWidth = (DWORD)width;
        dm.dmPelsHeight = (DWORD)height;
        dm.dmBitsPerPel = (DWORD)bpp;
    }
    LONG rc = ChangeDisplaySettingsExW(nullptr, &dm, nullptr, CDS_UPDATEREGISTRY, nullptr);
    bool ok = (rc == DISP_CHANGE_SUCCESSFUL);
    EnqueueMessage("{\"type\":\"display-mode-result\",\"id\":" + JsonEscape(id) +
                   ",\"ok\":" + std::string(ok ? "true" : "false") +
                   ",\"width\":" + std::to_string(width) +
                   ",\"height\":" + std::to_string(height) +
                   ",\"bpp\":" + std::to_string(bpp) +
                   ",\"dispChange\":" + std::to_string(rc) + "}");
}

// ---------------- Offline Windows Updates Installer (Path B Repair) ----------------

struct StagedMsuEntry {
    int64_t order = 0;
    std::string kb;
    std::string isoFilename;
    std::string sha256;
    uint64_t bytes = 0;
};

bool IsSafeUpdateIsoFilename(const std::string& name) {
    if (name.empty() || name.size() > 60) return false;
    if (name.find("..") != std::string::npos) return false;
    for (unsigned char c : name) {
        if (c == '\\' || c == '/' || c == ':' || c < 0x20 || c >= 0x7F) return false;
        if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) return false;
    }
    if (name.size() < 5) return false;
    std::string ext = name.substr(name.size() - 4);
    for (char& ch : ext) ch = (char)std::tolower((unsigned char)ch);
    return ext == ".msu";
}

bool IsValidHexSha256(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) return false;
    }
    return true;
}

bool ComputeFileSha256AndSize(const std::wstring& path, uint64_t& outSize, std::string& outSha256) {
    outSize = 0;
    outSha256.clear();
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0) {
        CloseHandle(hf);
        return false;
    }
    outSize = (uint64_t)sz.QuadPart;
    Sha256Ctx ctx;
    ctx.Init();
    std::vector<uint8_t> buf(65536);
    uint64_t total = 0;
    bool ok = true;
    while (total < outSize) {
        DWORD got = 0;
        if (!ReadFile(hf, buf.data(), (DWORD)buf.size(), &got, nullptr)) {
            ok = false;
            break;
        }
        if (got == 0) break;
        ctx.Update(buf.data(), got);
        total += got;
    }
    CloseHandle(hf);
    if (!ok || total != outSize) return false;
    outSha256 = ctx.FinalHex();
    return true;
}

bool IsKbAlreadyActive(const std::string& kb) {
    std::string up = kb;
    for (char& ch : up) ch = (char)std::toupper((unsigned char)ch);
    bool kb7 = false, kbVista = false, kbSha2 = false, kbSsu = false;
    QueryAllKbStatus(true, kb7, kbVista, kbSha2, kbSsu);
    if (up == "KB4490628") return kbSsu;
    if (up == "KB4474419") return kbSha2;
    if (up == "KB3140245") return kb7;
    if (up == "KB4019276") return kbVista;
    std::wstring low = Utf8ToWide(kb);
    for (wchar_t& ch : low) ch = (wchar_t)towlower(ch);
    const wchar_t* needles[1] = { low.c_str() };
    return HasCbsPackageInstalled(needles, 1);
}

std::wstring FindVagUpdatesCdRoot() {
    wchar_t drives[512] = {};
    DWORD len = GetLogicalDriveStringsW(511, drives);
    if (len == 0 || len >= 512) return L"";
    for (const wchar_t* p = drives; *p; p += wcslen(p) + 1) {
        if (GetDriveTypeW(p) != DRIVE_CDROM) continue;
        std::wstring root(p);
        if (FileExistsNormal(root + L"VAG_UPDATES.TAG") &&
            FileExistsNormal(root + L"updates\\manifest.json")) {
            return root;
        }
    }
    return L"";
}

bool RunInstallUpdatesElevated() {
    std::wstring dataDir = GetProgramDataVagDir();
    SHCreateDirectoryExW(nullptr, dataDir.c_str(), nullptr);
    std::wstring resultPath = dataDir + L"\\install_updates.result";
    std::wstring donePath = dataDir + L"\\install_updates.done";

    auto writeResult = [&](bool ok, bool rebootReq, const std::vector<std::string>& installed, const std::string& err) {
        bool kb7 = false, kbVista = false, kbSha2 = false, kbSsu = false;
        QueryAllKbStatus(true, kb7, kbVista, kbSha2, kbSsu);
        std::string json = "{\"ok\":" + std::string(ok ? "true" : "false") +
                           ",\"rebootRequired\":" + std::string(rebootReq ? "true" : "false") +
                           ",\"installed\":[";
        for (size_t i = 0; i < installed.size(); ++i) {
            if (i) json.push_back(',');
            json += JsonEscape(installed[i]);
        }
        json += "],\"kb3140245Present\":" + std::string(kb7 ? "true" : "false") +
                ",\"kb4019276Present\":" + std::string(kbVista ? "true" : "false") +
                ",\"kb4474419Present\":" + std::string(kbSha2 ? "true" : "false") +
                ",\"kb4490628Present\":" + std::string(kbSsu ? "true" : "false") +
                ",\"error\":" + JsonEscape(err) + "}\n";
        WriteUtf8FileAtomic(resultPath, json);
        WriteUtf8FileAtomic(donePath, ok ? "OK\r\n" : "FAIL\r\n");
    };

    HANDLE hMutex = CreateMutexW(nullptr, TRUE, kInstallUpdatesMutexName);
    if (!hMutex) {
        writeResult(false, false, {}, "Failed to create VAGInstallUpdates mutex");
        return false;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        // Never overwrite the active run's install_updates.result / .done files.
        CloseHandle(hMutex);
        return false;
    }

    std::vector<std::string> installed;
    bool ok = false;
    bool rebootRequired = false;
    std::string errMsg;
    std::wstring workDir;

    do {
        // Bounded poll for hot-plugged USB/SATA CD-ROM arrival (usbstor/cdrom/MountMgr takes ~1-8s on Win7 SP1).
        std::wstring cdRoot;
        for (int poll = 0; poll < 80; ++poll) {
            cdRoot = FindVagUpdatesCdRoot();
            if (!cdRoot.empty() || g_stopping.load()) break;
            Sleep(250);
        }
        if (cdRoot.empty()) {
            errMsg = "VAG_UPDATES media with updates\\manifest.json not found in optical drives";
            break;
        }
        std::string manifestRaw = ReadSmallUtf8File(cdRoot + L"updates\\manifest.json", 1024 * 1024);
        if (manifestRaw.empty()) {
            errMsg = "Failed to read updates\\manifest.json";
            break;
        }
        JsonValue manifest;
        JsonParser jp(manifestRaw);
        if (!jp.Parse(manifest) || manifest.type != JsonValue::JObject) {
            errMsg = "Invalid JSON in updates\\manifest.json";
            break;
        }

        WindowsNTVersion nt = GetWindowsNTVersion();
        const std::string localArch = Is64BitWindows() ? "x64" : "x86";
        std::string manifestArch = manifest.Str("arch");
        if (!manifestArch.empty() && manifestArch != localArch) {
            errMsg = "Updates ISO architecture mismatch (ISO=" + manifestArch + ", guest=" + localArch + ")";
            break;
        }
        int64_t manifestBuild = manifest.Int("build", 0);
        if (manifestBuild > 0 && (DWORD)manifestBuild != nt.build) {
            errMsg = "Updates ISO build mismatch (ISO=" + std::to_string(manifestBuild) +
                     ", guest=" + std::to_string(nt.build) + ")";
            break;
        }

        const JsonValue* arr = manifest.Get("updates");
        if (!arr || arr->type != JsonValue::JArray || arr->arrVal.empty()) {
            errMsg = "updates\\manifest.json contains no update entries";
            break;
        }

        std::vector<StagedMsuEntry> entries;
        bool parseOk = true;
        for (const auto& item : arr->arrVal) {
            if (item.type != JsonValue::JObject) { parseOk = false; break; }
            StagedMsuEntry e;
            e.order = item.Int("order", 0);
            e.kb = item.Str("kb");
            e.isoFilename = item.Str("isoFilename");
            e.sha256 = item.Str("sha256");
            for (char& ch : e.sha256) ch = (char)std::tolower((unsigned char)ch);
            int64_t b = item.Int("bytes", 0);
            e.bytes = (b > 0) ? (uint64_t)b : 0ULL;
            if (e.kb.empty() || !IsSafeUpdateIsoFilename(e.isoFilename) ||
                !IsValidHexSha256(e.sha256) || e.bytes == 0 || e.bytes > 512ULL * 1024ULL * 1024ULL) {
                errMsg = "Invalid update manifest entry for " + (e.kb.empty() ? "<unknown>" : e.kb);
                parseOk = false;
                break;
            }
            entries.push_back(std::move(e));
        }
        if (!parseOk) break;

        std::sort(entries.begin(), entries.end(), [](const StagedMsuEntry& a, const StagedMsuEntry& b) {
            if (a.order != b.order) return a.order < b.order;
            return a.isoFilename < b.isoFilename;
        });

        // Fail-closed: verify EVERY .msu exact byte length and SHA-256 before invoking expand/dism.
        bool verifiedAll = true;
        for (const auto& e : entries) {
            std::wstring msuPath = cdRoot + L"updates\\" + Utf8ToWide(e.isoFilename);
            uint64_t actualBytes = 0;
            std::string actualSha;
            if (!ComputeFileSha256AndSize(msuPath, actualBytes, actualSha)) {
                errMsg = "Failed to read update package " + e.isoFilename;
                verifiedAll = false;
                break;
            }
            if (actualBytes != e.bytes || actualSha != e.sha256) {
                errMsg = "SHA-256 or size verification failed for " + e.isoFilename;
                verifiedAll = false;
                break;
            }
        }
        if (!verifiedAll) break;

        wchar_t tmpBase[MAX_PATH] = {};
        if (GetTempPathW(MAX_PATH, tmpBase) == 0) {
            wcscpy_s(tmpBase, L"C:\\Windows\\Temp\\");
        }
        workDir = std::wstring(tmpBase) + L"vag_updates_" + std::to_wstring(GetCurrentProcessId()) +
                  L"_" + std::to_wstring((uint64_t)GetTickCount64());
        SHCreateDirectoryExW(nullptr, workDir.c_str(), nullptr);

        std::wstring expandExe = GetNativeSystem32Path(L"expand.exe");
        std::wstring dismExe = GetNativeSystem32Path(L"dism.exe");
        std::wstring pkgmgrExe = GetNativeSystem32Path(L"pkgmgr.exe");
        const bool hasDism = FileExistsNormal(dismExe);
        const bool usePkgMgr = !hasDism && FileExistsNormal(pkgmgrExe);
        if (!hasDism && !usePkgMgr) {
            errMsg = "Neither dism.exe nor pkgmgr.exe is available on this Windows image";
            break;
        }
        const std::string toolName = usePkgMgr ? "pkgmgr.exe" : "dism.exe";

        ok = true;
        for (size_t idx = 0; idx < entries.size(); ++idx) {
            const auto& e = entries[idx];
            if (IsKbAlreadyActive(e.kb)) {
                installed.push_back(e.kb);
                continue;
            }
            std::wstring srcMsu = cdRoot + L"updates\\" + Utf8ToWide(e.isoFilename);
            std::wstring localMsu = workDir + L"\\" + Utf8ToWide(e.isoFilename);
            if (!CopyFileW(srcMsu.c_str(), localMsu.c_str(), FALSE)) {
                ok = false;
                errMsg = "CopyFileW failed for " + e.isoFilename + " (" + std::to_string(GetLastError()) + ")";
                break;
            }

            std::wstring cabDir = workDir + L"\\cab_" + std::to_wstring(idx);
            CreateDirectoryW(cabDir.c_str(), nullptr);

            std::wstring expandCmd = L"\"" + expandExe + L"\" -F:Windows*.cab \"" + localMsu + L"\" \"" + cabDir + L"\"";
            CapturedProcessResult expRes = RunCapturedProcessWithJob(expandCmd, workDir, 180000, true, 65536);
            if (!expRes.started || expRes.timedOut || expRes.exitCode != 0) {
                ok = false;
                errMsg = "expand.exe failed for " + e.kb + " (rc=" + std::to_string(expRes.exitCode) + ")";
                break;
            }

            std::vector<std::wstring> cabs;
            WIN32_FIND_DATAW fd = {};
            HANDLE hFind = FindFirstFileW((cabDir + L"\\*.cab").c_str(), &fd);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                    // Explicitly skip WSUSSCAN.cab (DISM rejects it with 0x800F081E).
                    if (_wcsicmp(fd.cFileName, L"WSUSSCAN.cab") == 0) continue;
                    cabs.push_back(cabDir + L"\\" + fd.cFileName);
                } while (FindNextFileW(hFind, &fd));
                FindClose(hFind);
            }
            if (cabs.empty()) {
                ok = false;
                errMsg = "No installable Windows*.cab extracted from " + e.isoFilename;
                break;
            }

            bool needSsuRebootBreak = false;
            for (const auto& cabPath : cabs) {
                std::wstring installCmd = usePkgMgr
                    ? (L"\"" + pkgmgrExe + L"\" /ip /m:\"" + cabPath + L"\" /quiet /norestart")
                    : (L"\"" + dismExe + L"\" /Online /Add-Package /PackagePath:\"" +
                       cabPath + L"\" /Quiet /NoRestart");
                CapturedProcessResult installRes = RunCapturedProcessWithJob(installCmd, workDir, 600000, true, 65536);
                if (!installRes.started || installRes.timedOut) {
                    ok = false;
                    errMsg = toolName + " timed out or failed to start for " + e.kb;
                    break;
                }
                DWORD rc = installRes.exitCode;
                if (rc == 0) {
                    // Installed cleanly without immediate reboot requirement.
                } else if (rc == 3010u || rc == 0x80070BC2u) {
                    rebootRequired = true;
                } else if (rc == 0x800F081Eu) {
                    // CBS_E_NOT_APPLICABLE: only acceptable if KB is already active.
                    if (!IsKbAlreadyActive(e.kb)) {
                        ok = false;
                        errMsg = e.kb + " not applicable to this Windows image (0x800F081E)";
                        break;
                    }
                } else if (rc == 0x800F0823u) {
                    // CBS_E_PENDING: servicing stack update requires reboot before continuing.
                    rebootRequired = true;
                    needSsuRebootBreak = true;
                    if (installed.empty()) {
                        ok = false;
                        errMsg = e.kb + " requires a pending reboot before installation (0x800F0823)";
                    }
                    break;
                } else {
                    char hexBuf[32];
                    std::snprintf(hexBuf, sizeof(hexBuf), "0x%08X", (unsigned)rc);
                    ok = false;
                    errMsg = toolName + " failed for " + e.kb + " (exit " + hexBuf + ")";
                    break;
                }
            }
            DeletePathRecursively(cabDir);
            DeleteFileW(localMsu.c_str());
            if (!ok) break;
            if (needSsuRebootBreak) break;
            installed.push_back(e.kb);
        }
        if (ok && rebootRequired) {
            SetUpdatesRebootPendingVolatile();
        }
    } while (false);

    if (!workDir.empty()) {
        DeletePathRecursively(workDir);
    }

    writeResult(ok, rebootRequired, installed, errMsg);
    ReleaseMutex(hMutex);
    CloseHandle(hMutex);
    return ok;
}

void HandleInstallUpdatesWorker(std::string reqId) {
    bool expected = false;
    if (!g_installUpdatesInFlight.compare_exchange_strong(expected, true)) {
        EnqueueMessage("{\"type\":\"install-updates-result\",\"id\":" + JsonEscape(reqId) +
                       ",\"ok\":false,\"rebootRequired\":false,\"installed\":[]"
                       ",\"error\":\"Update installation already in progress\"}");
        return;
    }

    std::wstring dir = GetProgramDataVagDir();
    SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    std::wstring resultPath = dir + L"\\install_updates.result";
    std::wstring donePath = dir + L"\\install_updates.done";
    DeleteFileW(resultPath.c_str());
    DeleteFileW(donePath.c_str());

    bool ok = false;
    bool rebootReq = false;
    std::vector<std::string> installed;
    std::string errMsg;

    auto parseResultFile = [&]() -> bool {
        std::string raw = ReadSmallUtf8File(resultPath, 65536);
        if (raw.empty()) return false;
        JsonValue rv;
        JsonParser jp(raw);
        if (!jp.Parse(rv) || rv.type != JsonValue::JObject) return false;
        ok = rv.Bool("ok", false);
        rebootReq = rv.Bool("rebootRequired", false);
        errMsg = rv.Str("error", "");
        installed.clear();
        const JsonValue* arr = rv.Get("installed");
        if (arr && arr->type == JsonValue::JArray) {
            for (const auto& item : arr->arrVal) {
                if (item.type == JsonValue::JString) installed.push_back(item.strVal);
            }
        }
        return true;
    };

    if (IsCurrentProcessElevated()) {
        ok = RunInstallUpdatesElevated();
        parseResultFile();
    } else {
        DWORD taskRc = 1;
        std::wstring schtasksCmd = L"\"" + GetNativeSystem32Path(L"schtasks.exe") + L"\" /Run /TN \"VAGInstallUpdates\"";
        if (RunHiddenProcessAndWait(schtasksCmd, 5000, &taskRc) && taskRc == 0) {
            bool sawDone = false;
            for (int i = 0; i < 1180; ++i) { // up to ~590s (within Host 600s timeout)
                if (g_stopping.load()) break;
                Sleep(500);
                // Wait strictly for donePath (written AFTER resultPath) so resultPath is guaranteed complete.
                if (GetFileAttributesW(donePath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    sawDone = true;
                    break;
                }
            }
            if (!sawDone || !parseResultFile()) {
                ok = false;
                errMsg = "VAGInstallUpdates task timed out before reporting status";
            }
        } else {
            ok = false;
            errMsg = "VAGInstallUpdates scheduled task unavailable; reinstall Guest Tools";
        }
    }

    g_installUpdatesInFlight.store(false);

    bool kb7 = false, kbVista = false, kbSha2 = false, kbSsu = false;
    QueryAllKbStatus(true, kb7, kbVista, kbSha2, kbSsu);
    bool updatesPending = IsGuestUpdatesPending();

    std::string reply = "{\"type\":\"install-updates-result\",\"id\":" + JsonEscape(reqId) +
                        ",\"ok\":" + std::string(ok ? "true" : "false") +
                        ",\"rebootRequired\":" + std::string(rebootReq ? "true" : "false") +
                        ",\"installed\":[";
    for (size_t i = 0; i < installed.size(); ++i) {
        if (i) reply.push_back(',');
        reply += JsonEscape(installed[i]);
    }
    reply += "],\"kb3140245Present\":" + std::string(kb7 ? "true" : "false") +
             ",\"kb4019276Present\":" + std::string(kbVista ? "true" : "false") +
             ",\"kb4474419Present\":" + std::string(kbSha2 ? "true" : "false") +
             ",\"kb4490628Present\":" + std::string(kbSsu ? "true" : "false") +
             ",\"guestUpdatesPending\":" + std::string(updatesPending ? "true" : "false") +
             ",\"error\":" + JsonEscape(errMsg) + "}";
    EnqueueMessage(reply);

    ResetStatusSignature();
    bool changed = false;
    EnqueueMessage(BuildStatusJson(changed, true));
}

// ---------------- Host JSON message dispatch ----------------

bool DispatchIncomingLine(const std::string& line) {
    if (line.empty()) return false;
    JsonValue msg;
    JsonParser parser(line);
    if (!parser.Parse(msg) || msg.type != JsonValue::JObject) return false;
    std::string type = msg.Str("type");
    if (type.empty()) type = msg.Str("cmd");
    if (type.empty()) return false;
    if (type == "ping") {
        EnqueueMessage("{\"type\":\"pong\",\"seq\":" + std::to_string(msg.Int("seq", 0)) + "}");
    } else if (type == "query-status") {
        ResetStatusSignature();
        bool ch = false;
        EnqueueMessage(BuildStatusJson(ch, true));
    } else if (type == "shutdown") {
        EnqueueMessage("{\"type\":\"shutdown-ack\",\"ok\":true}");
        std::thread([]() { Sleep(100); ExecuteGuestShutdown(); }).detach();
    } else if (type == "restart") {
        std::thread(HandleRestartWorker).detach();
    } else if (type == "clipboard-text") {
        std::string text = msg.Str("text");
        if (text.size() <= kMaxClipTextBytes && g_hwnd) {
            auto* payload = new ClipboardApplyPayload();
            payload->isImage = false;
            payload->text = Utf8ToWide(text);
            PostMessageW(g_hwnd, WM_APP_APPLY_CLIPBOARD, 0, reinterpret_cast<LPARAM>(payload));
        }
    } else if (type == "clipboard-image") {
        std::string b64 = msg.Str("data");
        std::vector<uint8_t> raw;
        if (!b64.empty() && b64.size() <= (kMaxClipImageBytes * 4 / 3 + 16) &&
            Base64Decode(b64, raw) && raw.size() > 8 && raw.size() <= kMaxClipImageBytes && g_hwnd) {
            auto* payload = new ClipboardApplyPayload();
            payload->isImage = true;
            payload->pngData = std::move(raw);
            PostMessageW(g_hwnd, WM_APP_APPLY_CLIPBOARD, 0, reinterpret_cast<LPARAM>(payload));
        }
    } else if (type == "mount-shares") {
        std::string url = msg.Str("url");
        bool enabled = msg.Bool("enabled", false);
        std::thread(HandleMountSharesWorker, std::move(url), enabled).detach();
    } else if (type == "virtiofs-shares-updated") {
        int64_t genVal = msg.Int("generation", 0);
        uint64_t generation = genVal > 0 ? (uint64_t)genVal : 0ULL;
        int64_t count = msg.Int("count", 0);
        std::thread(HandleVirtioFsSharesUpdatedWorker, generation, count).detach();
    } else if (type == "install-updates") {
        std::string id = msg.Str("id");
        std::thread(HandleInstallUpdatesWorker, std::move(id)).detach();
    } else if (type == "sync-clock") {
        int64_t utcMs = msg.Int("utcMs", 0);
        std::thread(HandleSyncClockWorker, utcMs).detach();
    } else if (type == "set-dpi") {
        int dpi = (int)msg.Int("dpi", 0);
        HandleSetDpi(dpi);
    } else if (type == "set-mouse-accel") {
        bool enabled = msg.Bool("enabled", true);
        bool ok = !g_serviceMode.load() && ApplyGuestMouseAccel(enabled);
        EnqueueMessage("{\"type\":\"mouse-accel-updated\",\"ok\":" + std::string(ok ? "true" : "false") +
                       ",\"enabled\":" + std::string(enabled ? "true" : "false") + "}");
    } else if (type == "set-display-mode") {
        std::string id = msg.Str("id");
        int w = (int)msg.Int("width", 0);
        int h = (int)msg.Int("height", 0);
        int bpp = (int)msg.Int("bpp", 32);
        std::thread(HandleSetDisplayMode, std::move(id), w, h, bpp).detach();
    } else if (type == "logoff") {
        EnqueueMessage("{\"type\":\"logoff-ack\",\"ok\":true}");
        std::thread(HandleLogoffWorker).detach();
    } else if (type == "apply-tls-fix") {
        std::thread(HandleApplyTlsFixWorker).detach();
    } else if (type == "drop-cancel") {
        HandleDropCancel(msg.Str("id"));
    } else if (type == "drop-files") {
        std::string id = msg.Str("id");
        std::string baseUrl = msg.Str("baseUrl");
        std::vector<DropManifestItem> items;
        const JsonValue* arr = msg.Get("files");
        if (arr && arr->type == JsonValue::JArray) {
            for (const auto& item : arr->arrVal) {
                DropManifestItem di;
                di.rel = item.Str("rel");
                di.isDir = item.Bool("dir", false);
                int64_t sz = item.Int("size", 0);
                di.size = sz > 0 ? (uint64_t)sz : 0ULL;
                if (!di.rel.empty()) items.push_back(std::move(di));
            }
        }
        std::thread(HandleDropFilesWorker, std::move(id), std::move(baseUrl), std::move(items)).detach();
    } else if (type == "drop-inline-begin" || type == "drop-inline-chunk" || type == "drop-inline-end") {
        HandleInlineDropMessage(type, msg);
    } else if (type == "exec" || type == "dev-exec" || type == "stage_http" ||
               type == "query_events" || type == "install_driver") {
        std::string id = msg.Str("id");
        if (!IsDevRpcEnabled()) {
            EnqueueMessage("{\"type\":\"rpc-result\",\"id\":" + JsonEscape(id) +
                           ",\"cmd\":" + JsonEscape(type) +
                           ",\"ok\":false,\"error\":\"dev-rpc-disabled\"}");
            return true;
        }
        if (type == "exec" || type == "dev-exec") {
            std::string cmd = msg.Str("command");
            if (cmd.empty()) cmd = msg.Str("cmdLine");
            std::string cwd = msg.Str("cwd");
            bool shell = msg.Bool("shell", true);
            bool elevated = msg.Bool("elevated", false);
            int64_t timeoutMs = msg.Int("timeoutMs", 60000);
            std::thread(HandleDevExecWorker, std::move(id), std::move(cmd), std::move(cwd), shell, elevated, timeoutMs).detach();
        } else if (type == "stage_http") {
            std::string url = msg.Str("url");
            std::string dest = msg.Str("dest");
            std::string sha256 = msg.Str("sha256");
            std::thread(HandleStageHttpWorker, std::move(id), std::move(url), std::move(dest), std::move(sha256)).detach();
        } else if (type == "query_events") {
            std::string logName = msg.Str("log");
            int maxCount = (int)msg.Int("maxCount", 20);
            std::thread(HandleQueryEventsWorker, std::move(id), std::move(logName), maxCount).detach();
        } else if (type == "install_driver") {
            std::string inf = msg.Str("inf");
            std::string cert = msg.Str("cert");
            bool elevated = msg.Bool("elevated", true);
            std::thread(HandleInstallDriverWorker, std::move(id), std::move(inf), std::move(cert), elevated).detach();
        }
    } else {
        return false;
    }
    return true;
}

// ---------------- Express Phase Reporting, Aero Setup & Finalization ----------------

void AppendExpressLogLine(const std::wstring& logFileName, const std::string& line) {
    std::wstring vagDir = GetVagRootDir();
    std::wstring logDir = vagDir + L"\\logs";
    CreateDirectoryW(vagDir.c_str(), nullptr);
    CreateDirectoryW(logDir.c_str(), nullptr);
    std::wstring fullPath = logDir + L"\\" + logFileName;

    HANDLE hf = CreateFileW(fullPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st = {};
    GetLocalTime(&st);
    char prefix[64] = {};
    std::snprintf(prefix, sizeof(prefix), "[%04u-%02u-%02u %02u:%02u:%02u] ",
                  (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                  (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    std::string rec = std::string(prefix) + line + "\r\n";
    DWORD written = 0;
    WriteFile(hf, rec.data(), (DWORD)rec.size(), &written, nullptr);
    CloseHandle(hf);
}

// Non-purging COM2 open for one-shot express-event writes.
// Explicitly OMITS PurgeComm so buffered traffic or resident services are never disrupted.
HANDLE OpenCom2ForOneShotWrite() {
    HANDLE h = CreateFileW(L"\\\\.\\COM2", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;

    DCB dcb = {};
    dcb.DCBlength = sizeof(dcb);
    if (GetCommState(h, &dcb)) {
        dcb.BaudRate = CBR_115200;
        dcb.ByteSize = 8;
        dcb.Parity = NOPARITY;
        dcb.StopBits = ONESTOPBIT;
        dcb.fBinary = TRUE;
        dcb.fParity = FALSE;
        dcb.fOutxCtsFlow = FALSE;
        dcb.fOutxDsrFlow = FALSE;
        dcb.fDtrControl = DTR_CONTROL_ENABLE;
        dcb.fRtsControl = RTS_CONTROL_ENABLE;
        dcb.fOutX = FALSE;
        dcb.fInX = FALSE;
        dcb.fNull = FALSE;
        SetCommState(h, &dcb);
    }
    COMMTIMEOUTS to = {};
    to.ReadIntervalTimeout = 10;
    to.ReadTotalTimeoutMultiplier = 0;
    to.ReadTotalTimeoutConstant = 100;
    to.WriteTotalTimeoutMultiplier = 0;
    to.WriteTotalTimeoutConstant = 1000;
    SetCommTimeouts(h, &to);
    return h;
}

bool TryWriteOneShotCom2Line(const std::string& jsonLine) {
    // Do not contend with a live interactive resident agent; it watches Global\VAGExpressProgressEvent
    // and polls express-progress.json every 2 seconds.
    HANDLE hMutex = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kGlobalInteractiveMutexName);
    if (hMutex) {
        DWORD w = WaitForSingleObject(hMutex, 0);
        if (w == WAIT_TIMEOUT) {
            CloseHandle(hMutex);
            return false;
        }
        if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) {
            ReleaseMutex(hMutex);
        }
        CloseHandle(hMutex);
    }

    HANDLE hCom = OpenCom2ForOneShotWrite();
    if (hCom == INVALID_HANDLE_VALUE) {
        return false;
    }

    HANDLE hWriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hWriteEvent) {
        CloseHandle(hCom);
        return false;
    }

    std::string wire = jsonLine + "\n";
    size_t offset = 0;
    bool ok = true;
    while (offset < wire.size()) {
        OVERLAPPED ov = {};
        ov.hEvent = hWriteEvent;
        ResetEvent(hWriteEvent);
        DWORD toWrite = (DWORD)std::min<size_t>(wire.size() - offset, 4096);
        DWORD written = 0;
        if (!WriteFile(hCom, wire.data() + offset, toWrite, &written, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                ok = false;
                break;
            }
            DWORD w = WaitForSingleObject(hWriteEvent, 1000);
            if (w != WAIT_OBJECT_0) {
                CancelIo(hCom);
                DWORD ignored = 0;
                GetOverlappedResult(hCom, &ov, &ignored, TRUE);
                ok = false;
                break;
            }
            if (!GetOverlappedResult(hCom, &ov, &written, FALSE)) {
                ok = false;
                break;
            }
        }
        if (written == 0) {
            ok = false;
            break;
        }
        offset += written;
    }
    if (ok) {
        FlushFileBuffers(hCom);
    }
    CloseHandle(hWriteEvent);
    CloseHandle(hCom);
    return ok;
}

bool RunReportExpressPhase(int argc, LPWSTR* argv) {
    if (argc < 3 || !argv[2] || !argv[2][0]) return false;
    std::string phase = WideToUtf8(argv[2]);
    std::string detail;
    int64_t step = 0;
    int64_t total = 0;
    bool staged = false;
    std::string error;

    for (int i = 3; i < argc; ++i) {
        std::wstring arg = argv[i] ? argv[i] : L"";
        if (arg == L"--detail" && i + 1 < argc) {
            detail = WideToUtf8(argv[++i]);
        } else if (arg.rfind(L"--detail=", 0) == 0) {
            detail = WideToUtf8(arg.substr(9));
        } else if (arg == L"--step" && i + 1 < argc) {
            step = _wcstoi64(argv[++i], nullptr, 10);
        } else if (arg.rfind(L"--step=", 0) == 0) {
            step = _wcstoi64(arg.substr(7).c_str(), nullptr, 10);
        } else if (arg == L"--total" && i + 1 < argc) {
            total = _wcstoi64(argv[++i], nullptr, 10);
        } else if (arg.rfind(L"--total=", 0) == 0) {
            total = _wcstoi64(arg.substr(8).c_str(), nullptr, 10);
        } else if (arg == L"--staged") {
            staged = true;
        } else if (arg.rfind(L"--staged=", 0) == 0) {
            std::wstring v = arg.substr(9);
            staged = (v == L"1" || _wcsicmp(v.c_str(), L"true") == 0);
        } else if (arg == L"--error" && i + 1 < argc) {
            error = WideToUtf8(argv[++i]);
        } else if (arg.rfind(L"--error=", 0) == 0) {
            error = WideToUtf8(arg.substr(8));
        }
    }
    if (step < 0) step = 0;
    if (total < 0) total = 0;

    std::wstring vagDir = GetVagRootDir();
    CreateDirectoryW(vagDir.c_str(), nullptr);
    std::wstring progressPath = vagDir + L"\\express-progress.json";

    std::string json = "{\"type\":\"express-event\",\"phase\":" + JsonEscape(phase) +
                       ",\"detail\":" + JsonEscape(detail) +
                       ",\"step\":" + std::to_string(step) +
                       ",\"total\":" + std::to_string(total) +
                       ",\"staged\":" + std::string(staged ? "true" : "false") +
                       ",\"error\":" + JsonEscape(error) + "}";

    bool written = WriteUtf8FileAtomic(progressPath, json + "\n");

    HANDLE hEvt = CreateOrOpenGlobalExpressProgressEvent(true);
    if (hEvt) {
        SetEvent(hEvt);
        CloseHandle(hEvt);
    }

    TryWriteOneShotCom2Line(json);
    return written;
}

bool EnsureServiceRunning(const wchar_t* serviceName, bool restartIfRunning, DWORD waitMs) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, serviceName,
                                 SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG |
                                 SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    // Re-enable service if somehow disabled.
    DWORD needed = 0;
    QueryServiceConfigW(svc, nullptr, 0, &needed);
    if (needed > 0 && needed <= 65536) {
        std::vector<BYTE> cfgBuf(needed);
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
        if (QueryServiceConfigW(svc, cfg, needed, &needed) && cfg->dwStartType == SERVICE_DISABLED) {
            ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        }
    }

    auto queryState = [&](DWORD& outState) -> bool {
        SERVICE_STATUS_PROCESS ssp = {};
        DWORD cb = 0;
        if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &cb)) {
            return false;
        }
        outState = ssp.dwCurrentState;
        return true;
    };

    DWORD state = 0;
    if (restartIfRunning && queryState(state) && state == SERVICE_RUNNING) {
        SERVICE_STATUS ss = {};
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        DWORD startTick = GetTickCount();
        DWORD stopBudget = waitMs / 2;
        while (GetTickCount() - startTick < stopBudget) {
            if (queryState(state) && state == SERVICE_STOPPED) break;
            Sleep(250);
        }
    }

    if (!queryState(state) || state != SERVICE_RUNNING) {
        StartServiceW(svc, 0, nullptr);
        DWORD startTick = GetTickCount();
        while (GetTickCount() - startTick < waitMs) {
            if (queryState(state) && state == SERVICE_RUNNING) break;
            Sleep(250);
        }
    }

    bool running = (queryState(state) && state == SERVICE_RUNNING);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return running;
}

bool HasWinSatFormalAssessment() {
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

bool RunWinSatFormalWithTimeout(DWORD timeoutMs, DWORD* outExitCode) {
    if (outExitCode) *outExitCode = 0;
    std::wstring winsatExe = GetNativeSystem32Path(L"winsat.exe");
    if (!FileExistsNormal(winsatExe)) {
        AppendExpressLogLine(L"express-aero.log", "winsat.exe not found in System32");
        return false;
    }

    std::wstring vagDir = GetVagRootDir();
    std::wstring logDir = vagDir + L"\\logs";
    CreateDirectoryW(vagDir.c_str(), nullptr);
    CreateDirectoryW(logDir.c_str(), nullptr);
    std::wstring logPath = logDir + L"\\winsat-express.log";

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hLog = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    BOOL inheritHandles = FALSE;
    if (hLog != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = INVALID_HANDLE_VALUE;
        si.hStdOutput = hLog;
        si.hStdError = hLog;
        inheritHandles = TRUE;
    }

    std::wstring cmd = L"\"" + winsatExe + L"\" formal";
    PROCESS_INFORMATION pi = {};
    // Use CREATE_NO_WINDOW without STARTF_USESHOWWINDOW/SW_HIDE so D3D assessment windows show normally.
    BOOL ok = CreateProcessW(winsatExe.c_str(), &cmd[0], nullptr, nullptr, inheritHandles,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (hLog != INVALID_HANDLE_VALUE) CloseHandle(hLog);
    if (!ok) {
        AppendExpressLogLine(L"express-aero.log",
                             "CreateProcessW(winsat formal) failed: err=" + std::to_string(GetLastError()));
        return false;
    }

    DWORD w = WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD rc = 0;
    bool completed = false;
    if (w == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &rc);
        completed = true;
    } else {
        AppendExpressLogLine(L"express-aero.log", "winsat formal timed out after " + std::to_string(timeoutMs) + "ms; terminating");
        TerminateProcess(pi.hProcess, 1460u);
        WaitForSingleObject(pi.hProcess, 5000);
        rc = 1460u;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (outExitCode) *outExitCode = rc;
    return completed;
}

bool LaunchInActiveConsoleSession(DWORD consoleSessionId,
                                  const std::wstring& exePath,
                                  const std::wstring& arguments,
                                  bool elevateLinkedToken,
                                  DWORD waitTimeoutMs,
                                  DWORD* outExitCode) {
    if (outExitCode) *outExitCode = 1;
    EnablePrivilegeByName(SE_TCB_NAME);
    EnablePrivilegeByName(SE_ASSIGNPRIMARYTOKEN_NAME);
    EnablePrivilegeByName(SE_INCREASE_QUOTA_NAME);
    EnablePrivilegeByName(SE_DEBUG_NAME);

    HMODULE hWts = LoadLibraryW(L"wtsapi32.dll");
    if (!hWts) {
        AppendExpressLogLine(L"express-aero.log", "LoadLibraryW(wtsapi32.dll) failed");
        return false;
    }
    typedef BOOL(WINAPI* PFN_WTSQueryUserToken)(ULONG, PHANDLE);
    auto fnQueryUserToken = reinterpret_cast<PFN_WTSQueryUserToken>(
        GetProcAddress(hWts, "WTSQueryUserToken"));
    if (!fnQueryUserToken) {
        FreeLibrary(hWts);
        AppendExpressLogLine(L"express-aero.log", "WTSQueryUserToken not exported");
        return false;
    }

    HANDLE hUserToken = nullptr;
    if (!fnQueryUserToken(consoleSessionId, &hUserToken) || !hUserToken) {
        DWORD err = GetLastError();
        FreeLibrary(hWts);
        AppendExpressLogLine(L"express-aero.log",
                             "WTSQueryUserToken(session=" + std::to_string(consoleSessionId) +
                             ") failed: err=" + std::to_string(err));
        return false;
    }
    FreeLibrary(hWts);

    HANDLE hLinkedToken = nullptr;
    HANDLE hSourceToken = hUserToken;
    if (elevateLinkedToken) {
        TOKEN_ELEVATION_TYPE elevType = TokenElevationTypeDefault;
        DWORD cb = 0;
        if (GetTokenInformation(hUserToken, TokenElevationType, &elevType, sizeof(elevType), &cb) &&
            elevType == TokenElevationTypeLimited) {
            TOKEN_LINKED_TOKEN linked = {};
            cb = 0;
            if (GetTokenInformation(hUserToken, TokenLinkedToken, &linked, sizeof(linked), &cb) &&
                linked.LinkedToken) {
                hLinkedToken = linked.LinkedToken;
                hSourceToken = hLinkedToken;
            }
        }
    }

    HANDLE hPrimary = nullptr;
    if (!DuplicateTokenEx(hSourceToken, MAXIMUM_ALLOWED, nullptr,
                          SecurityImpersonation, TokenPrimary, &hPrimary)) {
        DWORD err = GetLastError();
        if (hLinkedToken) CloseHandle(hLinkedToken);
        CloseHandle(hUserToken);
        AppendExpressLogLine(L"express-aero.log", "DuplicateTokenEx failed: err=" + std::to_string(err));
        return false;
    }
    SetTokenInformation(hPrimary, TokenSessionId, &consoleSessionId, sizeof(consoleSessionId));

    // Dynamically resolve userenv.dll so vag_agent stays inside the 14-DLL whitelist.
    HMODULE hUserEnv = LoadLibraryW(L"userenv.dll");
    LPVOID envBlock = nullptr;
    typedef BOOL(WINAPI* PFN_CreateEnvironmentBlock)(LPVOID*, HANDLE, BOOL);
    typedef BOOL(WINAPI* PFN_DestroyEnvironmentBlock)(LPVOID);
    PFN_DestroyEnvironmentBlock fnDestroyEnv = nullptr;
    if (hUserEnv) {
        auto fnCreateEnv = reinterpret_cast<PFN_CreateEnvironmentBlock>(
            GetProcAddress(hUserEnv, "CreateEnvironmentBlock"));
        fnDestroyEnv = reinterpret_cast<PFN_DestroyEnvironmentBlock>(
            GetProcAddress(hUserEnv, "DestroyEnvironmentBlock"));
        if (fnCreateEnv) {
            if (!fnCreateEnv(&envBlock, hPrimary, FALSE)) {
                envBlock = nullptr;
            }
        }
    }

    wchar_t winDir[MAX_PATH] = {};
    const wchar_t* workDir = (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) ? winDir : nullptr;

    std::wstring cmdLine = L"\"" + exePath + L"\"";
    if (!arguments.empty()) {
        cmdLine += L" " + arguments;
    }
    wchar_t desktopBuf[] = L"winsta0\\default";
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.lpDesktop = desktopBuf;
    PROCESS_INFORMATION pi = {};
    DWORD creationFlags = envBlock ? CREATE_UNICODE_ENVIRONMENT : 0;

    BOOL started = CreateProcessAsUserW(hPrimary, exePath.c_str(), &cmdLine[0],
                                        nullptr, nullptr, FALSE, creationFlags,
                                        envBlock, workDir, &si, &pi);
    DWORD startErr = started ? 0 : GetLastError();

    if (envBlock && fnDestroyEnv) fnDestroyEnv(envBlock);
    if (hUserEnv) FreeLibrary(hUserEnv);
    CloseHandle(hPrimary);
    if (hLinkedToken) CloseHandle(hLinkedToken);
    CloseHandle(hUserToken);

    if (!started) {
        AppendExpressLogLine(L"express-aero.log",
                             "CreateProcessAsUserW failed: err=" + std::to_string(startErr));
        return false;
    }

    bool ok = true;
    if (waitTimeoutMs > 0) {
        DWORD w = WaitForSingleObject(pi.hProcess, waitTimeoutMs);
        DWORD rc = 1;
        if (w == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &rc);
            if (outExitCode) *outExitCode = rc;
            ok = (rc == 0);
        } else {
            AppendExpressLogLine(L"express-aero.log", "Session-1 child timed out; terminating");
            TerminateProcess(pi.hProcess, 1460u);
            WaitForSingleObject(pi.hProcess, 5000);
            if (outExitCode) *outExitCode = 1460u;
            ok = false;
        }
    } else {
        if (outExitCode) *outExitCode = 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ok;
}

int RunAeroSetupInUserSession() {
    std::wstring vagDir = GetVagRootDir();
    CreateDirectoryW(vagDir.c_str(), nullptr);
    std::wstring aeroStatusPath = vagDir + L"\\express-aero.status";

    std::string reason;
    if (!IsAeroGlassSupportedOnCurrentOs(&reason)) {
        AppendExpressLogLine(L"express-aero.log", "RunAeroSetupInUserSession: skipped (" + reason + ")");
        WriteUtf8FileAtomic(aeroStatusPath, "skipped\n");
        return 0;
    }

    DWORD mySid = 0xFFFFFFFFu;
    QueryProcessSessionIdDynamic(GetCurrentProcessId(), mySid);
    AppendExpressLogLine(L"express-aero.log",
                         "RunAeroSetupInUserSession started (session=" + std::to_string(mySid) + ")");

    bool themesOk = EnsureServiceRunning(L"Themes", false, 15000);
    bool uxsmsOk = EnsureServiceRunning(L"UxSms", false, 15000);
    AppendExpressLogLine(L"express-aero.log",
                         "Services: Themes=" + std::string(themesOk ? "running" : "not-running") +
                         " UxSms=" + std::string(uxsmsOk ? "running" : "not-running"));

    if (HasWinSatFormalAssessment() && QueryDwmCompositionEnabled()) {
        AppendExpressLogLine(L"express-aero.log",
                             "Existing WinSAT formal assessment and DwmIsCompositionEnabled=TRUE; skipping winsat");
        WriteUtf8FileAtomic(aeroStatusPath, "enabled\n");
        return 0;
    }

    DWORD winsatRc = 0;
    bool winsatDone = RunWinSatFormalWithTimeout(300000u, &winsatRc);
    AppendExpressLogLine(L"express-aero.log",
                         "winsat formal completed=" + std::string(winsatDone ? "true" : "false") +
                         " rc=" + std::to_string(winsatRc));

    if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) {
        AppendExpressLogLine(L"express-aero.log",
                             "System shutdown in progress after winsat; deferring Aero setup to next boot");
        return ERROR_SHUTDOWN_IN_PROGRESS;
    }

    // Poll dynamic DwmIsCompositionEnabled for up to 10 seconds.
    for (int i = 0; i < 20; ++i) {
        if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) {
            AppendExpressLogLine(L"express-aero.log",
                                 "System shutdown in progress during DWM poll; deferring Aero setup");
            return ERROR_SHUTDOWN_IN_PROGRESS;
        }
        if (QueryDwmCompositionEnabled()) {
            AppendExpressLogLine(L"express-aero.log", "Aero Glass verified (DwmIsCompositionEnabled=TRUE)");
            WriteUtf8FileAtomic(aeroStatusPath, "enabled\n");
            return 0;
        }
        Sleep(500);
    }

    // Recovery step 1: request DWM composition enablement via official dwmapi.dll call.
    AppendExpressLogLine(L"express-aero.log",
                         "DwmIsCompositionEnabled still FALSE after 10s; attempting DwmEnableComposition(1)");
    TryEnableDwmComposition();
    for (int i = 0; i < 6; ++i) {
        if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) return ERROR_SHUTDOWN_IN_PROGRESS;
        if (QueryDwmCompositionEnabled()) {
            AppendExpressLogLine(L"express-aero.log", "Aero Glass enabled after DwmEnableComposition(1)");
            WriteUtf8FileAtomic(aeroStatusPath, "enabled\n");
            return 0;
        }
        Sleep(500);
    }

    // Recovery step 2: restart UxSms service and re-request DwmEnableComposition(1).
    AppendExpressLogLine(L"express-aero.log", "Restarting UxSms service and re-checking DwmIsCompositionEnabled");
    EnsureServiceRunning(L"UxSms", true, 15000);
    if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) return ERROR_SHUTDOWN_IN_PROGRESS;
    TryEnableDwmComposition();
    for (int i = 0; i < 16; ++i) {
        if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) return ERROR_SHUTDOWN_IN_PROGRESS;
        if (QueryDwmCompositionEnabled()) {
            AppendExpressLogLine(L"express-aero.log", "Aero Glass enabled after UxSms restart");
            WriteUtf8FileAtomic(aeroStatusPath, "enabled\n");
            return 0;
        }
        Sleep(500);
    }

    if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) return ERROR_SHUTDOWN_IN_PROGRESS;
    AppendExpressLogLine(L"express-aero.log", "Aero Glass verification failed (DwmIsCompositionEnabled remained FALSE)");
    WriteUtf8FileAtomic(aeroStatusPath, "unavailable\n");
    return 1;
}

int RunAeroSetupFromSystem() {
    std::wstring vagDir = GetVagRootDir();
    CreateDirectoryW(vagDir.c_str(), nullptr);
    std::wstring aeroStatusPath = vagDir + L"\\express-aero.status";

    std::string cfgEnableAero;
    if (ReadExpressCfgValue("VAG_ENABLE_AERO", cfgEnableAero) && cfgEnableAero == "0") {
        AppendExpressLogLine(L"express-aero.log", "RunAeroSetupFromSystem: VAG_ENABLE_AERO=0; skipping");
        WriteUtf8FileAtomic(aeroStatusPath, "skipped\n");
        return 0;
    }

    std::string reason;
    if (!IsAeroGlassSupportedOnCurrentOs(&reason)) {
        AppendExpressLogLine(L"express-aero.log", "RunAeroSetupFromSystem: skipped (" + reason + ")");
        WriteUtf8FileAtomic(aeroStatusPath, "skipped\n");
        return 0;
    }

    AppendExpressLogLine(L"express-aero.log", "RunAeroSetupFromSystem: waiting up to 45s for active console explorer.exe");
    DWORD consoleSessionId = 0xFFFFFFFFu;
    bool foundExplorer = false;
    DWORD waitStart = GetTickCount();
    while (GetTickCount() - waitStart < 45000u) {
        if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) {
            AppendExpressLogLine(L"express-aero.log", "RunAeroSetupFromSystem: system shutting down; deferring");
            return ERROR_SHUTDOWN_IN_PROGRESS;
        }
        if (IsExplorerRunningInActiveConsoleSession(&consoleSessionId)) {
            foundExplorer = true;
            break;
        }
        Sleep(500);
    }
    if (!foundExplorer) {
        AppendExpressLogLine(L"express-aero.log", "RunAeroSetupFromSystem: timed out waiting for explorer.exe");
        WriteUtf8FileAtomic(aeroStatusPath, "unavailable\n");
        return 1;
    }

    // Brief settle pause so Explorer finishes desktop/taskbar initialization before WinSAT starts.
    Sleep(2000);
    if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) return ERROR_SHUTDOWN_IN_PROGRESS;

    wchar_t selfPath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, selfPath, MAX_PATH) == 0) {
        AppendExpressLogLine(L"express-aero.log", "GetModuleFileNameW failed");
        WriteUtf8FileAtomic(aeroStatusPath, "unavailable\n");
        return 1;
    }

    AppendExpressLogLine(L"express-aero.log",
                         "RunAeroSetupFromSystem: launching elevated --run-aero-setup in session " +
                         std::to_string(consoleSessionId));
    DWORD childRc = 1;
    bool ok = LaunchInActiveConsoleSession(consoleSessionId, selfPath, L"--run-aero-setup",
                                           /*elevateLinkedToken=*/true, 330000u, &childRc);
    AppendExpressLogLine(L"express-aero.log",
                         "RunAeroSetupFromSystem: child ok=" + std::string(ok ? "true" : "false") +
                         " rc=" + std::to_string(childRc));
    if (childRc == ERROR_SHUTDOWN_IN_PROGRESS || GetSystemMetrics(SM_SHUTTINGDOWN) != 0) {
        AppendExpressLogLine(L"express-aero.log",
                             "RunAeroSetupFromSystem: interrupted by system shutdown; deferring");
        return ERROR_SHUTDOWN_IN_PROGRESS;
    }
    if (!ok && ReadExpressAeroStatusFile().empty()) {
        WriteUtf8FileAtomic(aeroStatusPath, "unavailable\n");
    }
    return ok ? 0 : 1;
}

int RunCheckOobeReady() {
    std::string reason;
    if (IsWindowsOobeOrSetupActive(&reason)) {
        AppendExpressLogLine(L"express-oobe.log", "OOBE/Setup active: " + reason);
        return 2;
    }
    return 0;
}

bool RunLaunchInteractiveAgentFromSystem() {
    WindowsNTVersion nt = GetWindowsNTVersion();
    if (!HasVistaKernel(nt)) return false;
    DWORD mySid = 0xFFFFFFFFu;
    if (!QueryProcessSessionIdDynamic(GetCurrentProcessId(), mySid) || mySid != 0) {
        return false;
    }
    DWORD consoleSid = QueryActiveConsoleSessionIdDynamic();
    if (consoleSid == 0xFFFFFFFFu || consoleSid == 0) {
        return false;
    }
    wchar_t selfPath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, selfPath, MAX_PATH) == 0) {
        return false;
    }
    DWORD ignoredRc = 0;
    // Launch resident interactive agent with standard (non-elevated) user token matching VAGGuestAgent RunLevel=0.
    return LaunchInActiveConsoleSession(consoleSid, selfPath, L"", /*elevateLinkedToken=*/false, 0u, &ignoredRc);
}

bool StoreOrDeleteLsaDefaultPassword(const std::wstring* passwordOrNull) {
    LSA_OBJECT_ATTRIBUTES attrs = {};
    attrs.Length = sizeof(attrs);
    LSA_HANDLE hPolicy = nullptr;
    NTSTATUS st = LsaOpenPolicy(nullptr, &attrs, POLICY_CREATE_SECRET, &hPolicy);
    if (st != 0 || !hPolicy) {
        AppendExpressLogLine(L"express-finalize.log",
                             "LsaOpenPolicy failed: status=" + std::to_string((long)st));
        return false;
    }

    wchar_t keyBuf[] = L"DefaultPassword";
    LSA_UNICODE_STRING keyName = {};
    keyName.Buffer = keyBuf;
    keyName.Length = (USHORT)(wcslen(keyBuf) * sizeof(wchar_t));
    keyName.MaximumLength = (USHORT)((wcslen(keyBuf) + 1) * sizeof(wchar_t));

    if (passwordOrNull == nullptr) {
        // P0-3: pass nullptr (never empty LSA_UNICODE_STRING) to delete the LSA secret cleanly.
        st = LsaStorePrivateData(hPolicy, &keyName, nullptr);
    } else {
        std::wstring copy = *passwordOrNull;
        LSA_UNICODE_STRING privData = {};
        privData.Buffer = copy.empty() ? nullptr : &copy[0];
        privData.Length = (USHORT)(copy.size() * sizeof(wchar_t));
        privData.MaximumLength = (USHORT)((copy.size() + 1) * sizeof(wchar_t));
        st = LsaStorePrivateData(hPolicy, &keyName, &privData);
        if (!copy.empty()) {
            SecureZeroMemory(&copy[0], copy.size() * sizeof(wchar_t));
        }
    }

    LsaClose(hPolicy);
    constexpr NTSTATUS kStatusObjectNameNotFound = static_cast<NTSTATUS>(0xC0000034L);
    if (passwordOrNull == nullptr && st == kStatusObjectNameNotFound) {
        AppendExpressLogLine(L"express-finalize.log",
                             "LsaStorePrivateData(delete): DefaultPassword secret already absent");
        return true;
    }
    if (st != 0) {
        AppendExpressLogLine(L"express-finalize.log",
                             "LsaStorePrivateData(" + std::string(passwordOrNull ? "migrate" : "delete") +
                             ") failed: status=" + std::to_string((long)st));
        return false;
    }
    return true;
}

void ScrubUnattendXmlFile(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return;
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    BOOL ok = DeleteFileW(path.c_str());
    AppendExpressLogLine(L"express-finalize.log",
                         "Scrub " + WideToUtf8(path) + ": " + (ok ? "deleted" : ("failed err=" + std::to_string(GetLastError()))));
}

bool ScrubDirectoryTreeRecursive(const std::wstring& path, int depth) {
    if (path.size() < 4 || depth > 16) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    // Never follow junctions/symlinks out of the target directory.
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            return RemoveDirectoryW(path.c_str()) != FALSE;
        }
        return DeleteFileW(path.c_str()) != FALSE;
    }
    if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        return DeleteFileW(path.c_str()) != FALSE;
    }

    bool allOk = true;
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((path + L"\\*").c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring child = path + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                BOOL ok = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                              ? RemoveDirectoryW(child.c_str())
                              : DeleteFileW(child.c_str());
                if (!ok) allOk = false;
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!ScrubDirectoryTreeRecursive(child, depth + 1)) allOk = false;
            } else {
                SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (!DeleteFileW(child.c_str())) allOk = false;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!RemoveDirectoryW(path.c_str())) allOk = false;
    return allOk;
}

void ScrubDirectoryTree(const std::wstring& dirPath) {
    if (dirPath.size() < 4) return;
    DWORD attr = GetFileAttributesW(dirPath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return;
    bool ok = ScrubDirectoryTreeRecursive(dirPath, 0);
    AppendExpressLogLine(L"express-finalize.log",
                         "ScrubDir " + WideToUtf8(dirPath) + ": " +
                             (ok ? "deleted" : ("partial err=" + std::to_string(GetLastError()))));
}

bool RunFinalizeExpress(int argc, LPWSTR* argv) {
    bool hasKeepFlag = false;
    bool keepAutoLogon = true;

    for (int i = 2; i < argc; ++i) {
        std::wstring arg = argv[i] ? argv[i] : L"";
        if (arg == L"--keep-autologon" && i + 1 < argc) {
            std::wstring v = argv[++i];
            keepAutoLogon = !(v == L"0" || _wcsicmp(v.c_str(), L"false") == 0);
            hasKeepFlag = true;
        } else if (arg.rfind(L"--keep-autologon=", 0) == 0) {
            std::wstring v = arg.substr(17);
            keepAutoLogon = !(v == L"0" || _wcsicmp(v.c_str(), L"false") == 0);
            hasKeepFlag = true;
        }
    }
    if (!hasKeepFlag) {
        std::string cfgVal;
        if (ReadExpressCfgValue("VAG_KEEP_AUTOLOGON", cfgVal) && !cfgVal.empty()) {
            keepAutoLogon = !(cfgVal == "0" || _stricmp(cfgVal.c_str(), "false") == 0);
            hasKeepFlag = true;
        }
    }
    if (!hasKeepFlag) {
        wchar_t envVal[32] = {};
        if (GetEnvironmentVariableW(L"VAG_KEEP_AUTOLOGON", envVal, 32) > 0 && envVal[0]) {
            keepAutoLogon = !(wcscmp(envVal, L"0") == 0 || _wcsicmp(envVal, L"false") == 0);
        }
    }

    AppendExpressLogLine(L"express-finalize.log",
                         "RunFinalizeExpress started (keepAutoLogon=" + std::string(keepAutoLogon ? "1" : "0") + ")");

    const wchar_t* kWinlogonKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    HKEY hWinlogon = nullptr;
    LONG openRc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kWinlogonKey, 0,
                                KEY_READ | KEY_SET_VALUE | Native64RegFlag(), &hWinlogon);
    if (openRc == ERROR_SUCCESS && hWinlogon) {
        if (keepAutoLogon) {
            // P1-4: Migrate Winlogon\DefaultPassword to LSA Secret ONLY if registry value exists and is non-empty.
            // Never overwrite an existing Win10 LSA Secret when DefaultPassword is already absent/empty!
            DWORD type = 0, cb = 0;
            LONG qrc = RegQueryValueExW(hWinlogon, L"DefaultPassword", nullptr, &type, nullptr, &cb);
            if (qrc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t) && cb <= 4096) {
                std::wstring regPw(cb / sizeof(wchar_t), L'\0');
                if (RegQueryValueExW(hWinlogon, L"DefaultPassword", nullptr, &type,
                                     reinterpret_cast<LPBYTE>(&regPw[0]), &cb) == ERROR_SUCCESS) {
                    size_t nul = regPw.find(L'\0');
                    if (nul != std::wstring::npos) regPw.resize(nul);
                    if (!regPw.empty()) {
                        if (StoreOrDeleteLsaDefaultPassword(&regPw)) {
                            RegDeleteValueW(hWinlogon, L"DefaultPassword");
                            AppendExpressLogLine(L"express-finalize.log",
                                                 "Migrated non-empty Winlogon\\DefaultPassword to LSA Secret and deleted plaintext value");
                        }
                    } else {
                        AppendExpressLogLine(L"express-finalize.log",
                                             "Winlogon\\DefaultPassword empty; leaving LSA Secret untouched");
                    }
                    if (!regPw.empty()) {
                        SecureZeroMemory(&regPw[0], regPw.size() * sizeof(wchar_t));
                    }
                }
            } else {
                AppendExpressLogLine(L"express-finalize.log",
                                     "Winlogon\\DefaultPassword absent; leaving LSA Secret untouched");
            }
        } else {
            const wchar_t zeroStr[] = L"0";
            RegSetValueExW(hWinlogon, L"AutoAdminLogon", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(zeroStr), sizeof(zeroStr));
            RegDeleteValueW(hWinlogon, L"DefaultPassword");
            RegDeleteValueW(hWinlogon, L"ForceAutoLogon");
            RegDeleteValueW(hWinlogon, L"AutoLogonCount");
            bool lsaCleared = StoreOrDeleteLsaDefaultPassword(nullptr);
            AppendExpressLogLine(L"express-finalize.log",
                                 "Disabled AutoAdminLogon, cleared Winlogon values, LSA delete=" +
                                 std::string(lsaCleared ? "ok" : "failed"));
        }
        RegCloseKey(hWinlogon);
    } else {
        AppendExpressLogLine(L"express-finalize.log",
                             "Failed to open Winlogon key: rc=" + std::to_string(openRc));
    }

    // Always scrub cached unattend.xml artifacts across Panther, Sysprep, and ConfigSetRoot.
    wchar_t winDir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
        std::wstring winRoot(winDir);
        ScrubUnattendXmlFile(winRoot + L"\\Panther\\unattend.xml");
        ScrubUnattendXmlFile(winRoot + L"\\Panther\\Unattend\\unattend.xml");
        ScrubUnattendXmlFile(winRoot + L"\\Panther\\autounattend.xml");
        ScrubUnattendXmlFile(winRoot + L"\\Panther\\Unattend\\autounattend.xml");
        ScrubDirectoryTree(winRoot + L"\\ConfigSetRoot");
        if (winRoot.size() >= 2 && winRoot[1] == L':') {
            ScrubDirectoryTree(winRoot.substr(0, 2) + L"\\ConfigSetRoot");
        }
    }
    ScrubUnattendXmlFile(GetNativeSystem32Path(L"Sysprep\\unattend.xml"));
    return true;
}

// ---------------- COM2 Serial Transport Thread ----------------

HANDLE OpenCom2Port() {
    HANDLE h = CreateFileW(L"\\\\.\\COM2", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    SetupComm(h, 65536, 65536);
    PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR | PURGE_RXABORT | PURGE_TXABORT);

    DCB dcb = {};
    dcb.DCBlength = sizeof(dcb);
    if (GetCommState(h, &dcb)) {
        dcb.BaudRate = CBR_115200;
        dcb.ByteSize = 8;
        dcb.Parity = NOPARITY;
        dcb.StopBits = ONESTOPBIT;
        dcb.fBinary = TRUE;
        dcb.fParity = FALSE;
        dcb.fOutxCtsFlow = FALSE;
        dcb.fOutxDsrFlow = FALSE;
        dcb.fDtrControl = DTR_CONTROL_ENABLE;
        dcb.fRtsControl = RTS_CONTROL_ENABLE;
        dcb.fOutX = FALSE;
        dcb.fInX = FALSE;
        dcb.fNull = FALSE;
        SetCommState(h, &dcb);
    }
    COMMTIMEOUTS to = {};
    to.ReadIntervalTimeout = 10;
    to.ReadTotalTimeoutMultiplier = 0;
    to.ReadTotalTimeoutConstant = 100;
    to.WriteTotalTimeoutMultiplier = 0;
    to.WriteTotalTimeoutConstant = 5000;
    SetCommTimeouts(h, &to);
    return h;
}

bool WriteAllOverlapped(HANDLE hCom, HANDLE hWriteEvent, const std::string& data) {
    size_t offset = 0;
    while (offset < data.size() && !g_stopping.load()) {
        if (g_serviceMode.load() && g_yieldToInteractiveEvent &&
            WaitForSingleObject(g_yieldToInteractiveEvent, 0) == WAIT_OBJECT_0) {
            return false;
        }
        OVERLAPPED ov = {};
        ov.hEvent = hWriteEvent;
        ResetEvent(hWriteEvent);
        DWORD toWrite = (DWORD)std::min<size_t>(data.size() - offset, 4096);
        DWORD written = 0;
        if (!WriteFile(hCom, data.data() + offset, toWrite, &written, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) return false;
            HANDLE waits[3] = {hWriteEvent, g_stopEvent, g_yieldToInteractiveEvent};
            DWORD waitCount = (g_serviceMode.load() && g_yieldToInteractiveEvent) ? 3 : 2;
            DWORD w = WaitForMultipleObjects(waitCount, waits, FALSE, 10000);
            if (w != WAIT_OBJECT_0) {
                CancelIo(hCom);
                DWORD ignored = 0;
                GetOverlappedResult(hCom, &ov, &ignored, TRUE);
                return false;
            }
            if (!GetOverlappedResult(hCom, &ov, &written, FALSE)) return false;
        }
        offset += written;
    }
    return offset == data.size();
}

void Com2TransportLoop() {
    HANDLE hReadEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE hWriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE hExpressEvent = CreateOrOpenGlobalExpressProgressEvent(false);
    std::vector<uint8_t> rxChunk(16384);
    const std::wstring vagDir = GetVagRootDir();
    const std::wstring expressProgressPath = vagDir + L"\\express-progress.json";
    const std::wstring expressCompletePath = vagDir + L"\\express-complete.txt";

    if (!g_serviceMode.load()) {
        AcquireInteractiveCom2Priority();
    }

    while (!g_stopping.load()) {
        if (g_serviceMode.load() && g_interactiveMutex) {
            // Park with 0% CPU while an interactive session agent holds COM2 priority.
            HANDLE ownerWaits[2] = {g_stopEvent, g_interactiveMutex};
            DWORD ow = WaitForMultipleObjects(2, ownerWaits, FALSE, INFINITE);
            if (ow == WAIT_OBJECT_0 || g_stopping.load()) break;
            if (ow == WAIT_OBJECT_0 + 1 || ow == WAIT_ABANDONED_0 + 1) {
                if (g_yieldToInteractiveEvent) ResetEvent(g_yieldToInteractiveEvent);
                ReleaseMutex(g_interactiveMutex);
            }
        } else if (!g_serviceMode.load() && !g_ownsInteractiveMutex) {
            AcquireInteractiveCom2Priority();
        }

        HANDLE hCom = OpenCom2Port();
        if (hCom == INVALID_HANDLE_VALUE) {
            g_comConnected.store(false);
            WaitForSingleObject(g_stopEvent, g_serviceMode.load() ? 2000 : 250);
            continue;
        }

        bool yieldedToInteractive = false;
        if (g_serviceMode.load() && g_yieldToInteractiveEvent &&
            WaitForSingleObject(g_yieldToInteractiveEvent, 0) == WAIT_OBJECT_0) {
            yieldedToInteractive = true;
        }

        bool lastExpressComplete = FileExistsNormal(expressCompletePath);
        FILETIME lastExpressMtime = {};
        bool hasLastExpressMtime = false;
        std::string lastExpressRawJson;
        if (lastExpressComplete) {
            // Already completed before this connection: seed baseline so normal VM boots do not re-emit old events.
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (GetFileAttributesExW(expressProgressPath.c_str(), GetFileExInfoStandard, &fad)) {
                lastExpressMtime = fad.ftLastWriteTime;
                hasLastExpressMtime = true;
            }
            lastExpressRawJson = TrimAsciiWhitespace(ReadSmallUtf8File(expressProgressPath, 16384));
        }

        if (!yieldedToInteractive) {
            g_hostSeenOnCom2.store(false);
            g_comConnected.store(true);
            {
                std::lock_guard<std::mutex> lock(g_sendMutex);
                g_sendQueue.clear();
            }
            SendHelloAndStatus(true);
            if (!lastExpressComplete) {
                // Relay current express-progress.json immediately on connect if Express is still in progress.
                WIN32_FILE_ATTRIBUTE_DATA fad = {};
                if (GetFileAttributesExW(expressProgressPath.c_str(), GetFileExInfoStandard, &fad)) {
                    lastExpressMtime = fad.ftLastWriteTime;
                    hasLastExpressMtime = true;
                    std::string raw = TrimAsciiWhitespace(ReadSmallUtf8File(expressProgressPath, 16384));
                    if (!raw.empty()) {
                        JsonValue obj;
                        JsonParser parser(raw);
                        if (parser.Parse(obj) && obj.type == JsonValue::JObject) {
                            lastExpressRawJson = raw;
                            EnqueueMessage(raw);
                        }
                    }
                }
            }
        }

        std::string rxBuffer;
        OVERLAPPED readOv = {};
        readOv.hEvent = hReadEvent;
        bool readPending = false;
        DWORD lastStatusCheck = GetTickCount();
        DWORD lastExpressPoll = lastStatusCheck;
        DWORD lastHelloBeacon = lastStatusCheck;
        // First retry after 5s handles short startup/socket attach races; subsequent retries
        // use 12s (> host's 10s ping keepalive interval) so repeated hello beacons cannot
        // starve a host that only replies via its periodic ping timer.
        DWORD helloBeaconIntervalMs = 5000;
        bool prevHostSeen = false;

        while (!g_stopping.load() && !yieldedToInteractive) {
            if (g_serviceMode.load() && g_yieldToInteractiveEvent &&
                WaitForSingleObject(g_yieldToInteractiveEvent, 0) == WAIT_OBJECT_0) {
                yieldedToInteractive = true;
                break;
            }
            // Drain outgoing queue
            while (!g_stopping.load()) {
                std::string outgoing;
                {
                    std::lock_guard<std::mutex> lock(g_sendMutex);
                    if (g_sendQueue.empty()) break;
                    outgoing = std::move(g_sendQueue.front());
                    g_sendQueue.pop_front();
                }
                if (!WriteAllOverlapped(hCom, hWriteEvent, outgoing)) {
                    if (g_serviceMode.load() && g_yieldToInteractiveEvent &&
                        WaitForSingleObject(g_yieldToInteractiveEvent, 0) == WAIT_OBJECT_0) {
                        yieldedToInteractive = true;
                    }
                    g_comConnected.store(false);
                    break;
                }
            }
            if (!g_comConnected.load() || yieldedToInteractive) break;

            // Issue overlapped read if none active
            if (!readPending) {
                ResetEvent(hReadEvent);
                readOv = {};
                readOv.hEvent = hReadEvent;
                DWORD bytesRead = 0;
                if (ReadFile(hCom, rxChunk.data(), (DWORD)rxChunk.size(), &bytesRead, &readOv)) {
                    if (bytesRead > 0) {
                        rxBuffer.append(reinterpret_cast<const char*>(rxChunk.data()), bytesRead);
                    }
                } else {
                    DWORD err = GetLastError();
                    if (err == ERROR_IO_PENDING) {
                        readPending = true;
                    } else {
                        break;
                    }
                }
            }

            bool expressWake = false;
            if (readPending) {
                HANDLE waits[5] = {};
                DWORD waitCount = 0;
                DWORD idxRead = waitCount++;    waits[idxRead] = hReadEvent;
                DWORD idxSend = waitCount++;    waits[idxSend] = g_sendEvent;
                DWORD idxStop = waitCount++;    waits[idxStop] = g_stopEvent;
                DWORD idxYield = (DWORD)-1;
                if (g_serviceMode.load() && g_yieldToInteractiveEvent) {
                    idxYield = waitCount++;
                    waits[idxYield] = g_yieldToInteractiveEvent;
                }
                DWORD idxExpress = (DWORD)-1;
                if (hExpressEvent) {
                    idxExpress = waitCount++;
                    waits[idxExpress] = hExpressEvent;
                }
                DWORD w = WaitForMultipleObjects(waitCount, waits, FALSE, 1000);
                if (w == WAIT_OBJECT_0 + idxStop) break;
                if (idxYield != (DWORD)-1 && w == WAIT_OBJECT_0 + idxYield) {
                    yieldedToInteractive = true;
                    break;
                }
                if (w == WAIT_OBJECT_0 + idxRead) {
                    DWORD bytesRead = 0;
                    if (!GetOverlappedResult(hCom, &readOv, &bytesRead, FALSE)) break;
                    readPending = false;
                    if (bytesRead > 0) {
                        rxBuffer.append(reinterpret_cast<const char*>(rxChunk.data()), bytesRead);
                    }
                } else if (idxExpress != (DWORD)-1 && w == WAIT_OBJECT_0 + idxExpress) {
                    expressWake = true;
                } else if (w == WAIT_FAILED) {
                    break;
                }
            }

            if (rxBuffer.size() > kMaxIncomingLineBytes) {
                rxBuffer.clear();
            }
            size_t nl = std::string::npos;
            while ((nl = rxBuffer.find('\n')) != std::string::npos) {
                std::string line = rxBuffer.substr(0, nl);
                rxBuffer.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (DispatchIncomingLine(line)) {
                    g_hostSeenOnCom2.store(true);
                }
            }

            DWORD now = GetTickCount();
            bool hostSeen = g_hostSeenOnCom2.load();
            bool sentHelloBeacon = false;
            if (hostSeen) {
                prevHostSeen = true;
            } else {
                bool resumed = prevHostSeen;
                prevHostSeen = false;
                if (resumed || (now - lastHelloBeacon >= helloBeaconIntervalMs)) {
                    lastHelloBeacon = now;
                    helloBeaconIntervalMs = resumed ? 5000 : 12000;
                    SendHelloAndStatus(false);
                    sentHelloBeacon = true;
                }
            }

            bool pollExpressNow = expressWake || (!lastExpressComplete && (now - lastExpressPoll >= 2000));
            if (pollExpressNow) {
                lastExpressPoll = now;
                if (!hExpressEvent) {
                    // Retry opening Global\VAGExpressProgressEvent once SYSTEM has created it.
                    hExpressEvent = CreateOrOpenGlobalExpressProgressEvent(false);
                }
                bool nowComplete = FileExistsNormal(expressCompletePath);
                bool fileChanged = expressWake || (nowComplete != lastExpressComplete);
                WIN32_FILE_ATTRIBUTE_DATA fad = {};
                if (GetFileAttributesExW(expressProgressPath.c_str(), GetFileExInfoStandard, &fad)) {
                    if (!hasLastExpressMtime ||
                        fad.ftLastWriteTime.dwLowDateTime != lastExpressMtime.dwLowDateTime ||
                        fad.ftLastWriteTime.dwHighDateTime != lastExpressMtime.dwHighDateTime) {
                        lastExpressMtime = fad.ftLastWriteTime;
                        hasLastExpressMtime = true;
                        fileChanged = true;
                    }
                }
                if (fileChanged) {
                    std::string raw = TrimAsciiWhitespace(ReadSmallUtf8File(expressProgressPath, 16384));
                    if (!raw.empty() && raw != lastExpressRawJson) {
                        JsonValue obj;
                        JsonParser parser(raw);
                        if (parser.Parse(obj) && obj.type == JsonValue::JObject) {
                            lastExpressRawJson = raw;
                            EnqueueMessage(raw);
                        }
                    }
                    lastExpressComplete = nowComplete;
                }
                bool changed = false;
                std::string st = BuildStatusJson(changed);
                if (changed) EnqueueMessage(st);
            }

            if (now - lastStatusCheck >= 5000) {
                lastStatusCheck = now;
                if (!g_serviceMode.load() && !g_ownsInteractiveMutex) {
                    AcquireInteractiveCom2Priority();
                }
                if (!sentHelloBeacon) {
                    bool changed = false;
                    std::string st = BuildStatusJson(changed);
                    if (changed) EnqueueMessage(st);
                }
            }
        }

        if (readPending) {
            CancelIo(hCom);
            DWORD ignored = 0;
            GetOverlappedResult(hCom, &readOv, &ignored, TRUE);
        }
        g_hostSeenOnCom2.store(false);
        g_comConnected.store(false);
        CloseHandle(hCom);
        if (!g_stopping.load() && !yieldedToInteractive) {
            WaitForSingleObject(g_stopEvent, 1000);
        }
    }

    if (!g_serviceMode.load()) {
        ReleaseInteractiveCom2Priority();
    }
    if (hExpressEvent) CloseHandle(hExpressEvent);
    CloseHandle(hReadEvent);
    CloseHandle(hWriteEvent);
}

// ---------------- Hidden Clipboard Window ----------------

static constexpr UINT_PTR kClipDebounceTimerId = 1;
static constexpr UINT kClipDebounceDelayMs = 60;

LRESULT CALLBACK AgentWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CLIPBOARDUPDATE:
            if (!g_applyingClipboard.load()) {
                SetTimer(hwnd, kClipDebounceTimerId, kClipDebounceDelayMs, nullptr);
            }
            return 0;
        case WM_DRAWCLIPBOARD:
            if (g_clipViewerReady && !g_applyingClipboard.load()) {
                SetTimer(hwnd, kClipDebounceTimerId, kClipDebounceDelayMs, nullptr);
            }
            if (g_nextClipboardViewer && IsWindow(g_nextClipboardViewer)) {
                SendMessageW(g_nextClipboardViewer, msg, wParam, lParam);
            }
            return 0;
        case WM_CHANGECBCHAIN:
            if (reinterpret_cast<HWND>(wParam) == g_nextClipboardViewer) {
                g_nextClipboardViewer = reinterpret_cast<HWND>(lParam);
            } else if (g_nextClipboardViewer && IsWindow(g_nextClipboardViewer)) {
                SendMessageW(g_nextClipboardViewer, msg, wParam, lParam);
            }
            return 0;
        case WM_TIMER:
            if (wParam == kClipDebounceTimerId) {
                KillTimer(hwnd, kClipDebounceTimerId);
                HandleGuestClipboardUpdate(hwnd);
                return 0;
            }
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        case WM_APP_APPLY_CLIPBOARD:
            ApplyHostClipboardOnWindowThread(hwnd, reinterpret_cast<ClipboardApplyPayload*>(lParam));
            return 0;
        case WM_POWERBROADCAST:
            if (wParam == PBT_APMRESUMEAUTOMATIC || wParam == PBT_APMRESUMESUSPEND) {
                // Re-enable the COM2 hello beacon after sleep/hibernate resume so a
                // newly attached host discovers this resident agent without probing.
                g_hostSeenOnCom2.store(false);
            }
            return TRUE;
        case WM_APP_QUIT_AGENT:
            PostQuitMessage(0);
            return 0;
        case WM_ENDSESSION:
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void RegisterClipboardListenerCompat(HWND hwnd) {
    if (!hwnd) return;
    typedef BOOL(WINAPI* PFN_AddClipboardFormatListener)(HWND);
    HMODULE hUser = GetModuleHandleW(L"user32.dll");
    auto fnAdd = hUser ? reinterpret_cast<PFN_AddClipboardFormatListener>(
                             GetProcAddress(hUser, "AddClipboardFormatListener"))
                       : nullptr;
    if (fnAdd && fnAdd(hwnd)) {
        g_usingClipboardViewer = false;
        return;
    }
    // Windows XP SP3 fallback: SetClipboardViewer chain
    g_clipViewerReady = false;
    g_nextClipboardViewer = SetClipboardViewer(hwnd);
    g_clipViewerReady = true;
    g_usingClipboardViewer = true;
}

void UnregisterClipboardListenerCompat(HWND hwnd) {
    if (!hwnd) return;
    if (g_usingClipboardViewer) {
        ChangeClipboardChain(hwnd, g_nextClipboardViewer);
        g_nextClipboardViewer = nullptr;
        g_usingClipboardViewer = false;
        g_clipViewerReady = false;
        return;
    }
    typedef BOOL(WINAPI* PFN_RemoveClipboardFormatListener)(HWND);
    HMODULE hUser = GetModuleHandleW(L"user32.dll");
    auto fnRemove = hUser ? reinterpret_cast<PFN_RemoveClipboardFormatListener>(
                                GetProcAddress(hUser, "RemoveClipboardFormatListener"))
                          : nullptr;
    if (fnRemove) fnRemove(hwnd);
}

// ---------------- Native Installer CLI Helpers ----------------

bool WriteBytesToPathOrStdout(const wchar_t* outPath, const std::string& data) {
    if (outPath && outPath[0] && wcscmp(outPath, L"-") != 0) {
        HANDLE hf = CreateFileW(outPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) return false;
        size_t off = 0;
        bool ok = true;
        while (off < data.size()) {
            DWORD chunk = (DWORD)std::min<size_t>(data.size() - off, 65536);
            DWORD written = 0;
            if (!WriteFile(hf, data.data() + off, chunk, &written, nullptr) || written == 0) {
                ok = false;
                break;
            }
            off += written;
        }
        CloseHandle(hf);
        return ok;
    }
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    bool attachedConsole = false;
    if (!hOut || hOut == INVALID_HANDLE_VALUE || GetFileType(hOut) == FILE_TYPE_UNKNOWN) {
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            attachedConsole = true;
            hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        }
    }
    if (!hOut || hOut == INVALID_HANDLE_VALUE || GetFileType(hOut) == FILE_TYPE_UNKNOWN) {
        if (attachedConsole) FreeConsole();
        return true;
    }
    size_t off = 0;
    bool ok = true;
    while (off < data.size()) {
        DWORD chunk = (DWORD)std::min<size_t>(data.size() - off, 65536);
        DWORD written = 0;
        if (!WriteFile(hOut, data.data() + off, chunk, &written, nullptr) || written == 0) {
            ok = false;
            break;
        }
        off += written;
    }
    if (attachedConsole) FreeConsole();
    return ok;
}

std::string WideToCodePage(const std::wstring& w, UINT cp) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(cp, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(cp, 0, w.data(), (int)w.size(), &out[0], n, nullptr, nullptr);
    return out;
}

bool ContainsInsensitiveWide(const std::wstring& hay, const wchar_t* needle) {
    if (!needle || !needle[0]) return true;
    size_t nlen = wcslen(needle);
    if (nlen > hay.size()) return false;
    for (size_t i = 0; i + nlen <= hay.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < nlen; ++j) {
            if (vag_driver_verify::AsciiLower(hay[i + j]) != vag_driver_verify::AsciiLower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

std::wstring ReadRegStringCli(HKEY k, const wchar_t* name) {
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

std::vector<uint8_t> ReadFileBytesLimitedCli(const std::wstring& path, size_t maxBytes) {
    std::vector<uint8_t> out;
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return out;
    LARGE_INTEGER sz = {};
    if (GetFileSizeEx(hf, &sz) && sz.QuadPart > 0) {
        size_t toRead = (size_t)std::min<LONGLONG>(sz.QuadPart, (LONGLONG)maxBytes);
        out.resize(toRead);
        size_t off = 0;
        while (off < toRead) {
            DWORD chunk = (DWORD)std::min<size_t>(toRead - off, 65536);
            DWORD got = 0;
            if (!ReadFile(hf, out.data() + off, chunk, &got, nullptr) || got == 0) break;
            off += got;
        }
        out.resize(off);
    }
    CloseHandle(hf);
    return out;
}

int RunElevateCli(int argc, LPWSTR* argv) {
    if (argc < 3 || !argv[2] || !argv[2][0]) return 1;
    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = argv[2];
    sei.lpParameters = (argc >= 4 && argv[3] && argv[3][0]) ? argv[3] : nullptr;
    sei.nShow = SW_SHOWNORMAL;
    BOOL ok = ShellExecuteExW(&sei);
    if (SUCCEEDED(hrCo)) CoUninitialize();
    return ok ? 0 : 1;
}

int RunResolveAdminGroupCli(int argc, LPWSTR* argv) {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &adminSid) || !adminSid) {
        return 1;
    }
    wchar_t nameBuf[256] = {};
    wchar_t domBuf[256] = {};
    DWORD nameLen = 256, domLen = 256;
    SID_NAME_USE use = SidTypeUnknown;
    BOOL ok = LookupAccountSidW(nullptr, adminSid, nameBuf, &nameLen, domBuf, &domLen, &use);
    FreeSid(adminSid);
    if (!ok || !nameBuf[0]) return 1;
    // Emit in active console / OEM codepage so cmd.exe `for /f` + `net localgroup` preserves localized names on XP..Win11.
    UINT cp = GetConsoleOutputCP();
    if (cp == 0) cp = GetOEMCP();
    std::string encoded = WideToCodePage(nameBuf, cp);
    if (encoded.empty() && cp != GetOEMCP()) encoded = WideToCodePage(nameBuf, GetOEMCP());
    if (encoded.empty()) encoded = WideToCodePage(nameBuf, CP_ACP);
    if (encoded.empty()) return 1;
    encoded += "\r\n";
    const wchar_t* outPath = (argc >= 3 && argv[2] && argv[2][0]) ? argv[2] : nullptr;
    return WriteBytesToPathOrStdout(outPath, encoded) ? 0 : 1;
}

int RunFileVersionCli(int argc, LPWSTR* argv) {
    if (argc < 3 || !argv[2] || !argv[2][0]) return 1;
    std::wstring path(argv[2]);
    // Normalize System32 / Sysnative symmetrically so callers work identically under native x64 and WOW64.
    wchar_t winDirBuf[MAX_PATH] = {};
    std::wstring winDir = (GetWindowsDirectoryW(winDirBuf, MAX_PATH) > 0) ? std::wstring(winDirBuf) : L"C:\\Windows";
    while (!winDir.empty() && (winDir.back() == L'\\' || winDir.back() == L'/')) winDir.pop_back();
    std::wstring sysnativePrefix = winDir + L"\\Sysnative\\";
    std::wstring system32Prefix = winDir + L"\\System32\\";
#if defined(_WIN64)
    if (vag_driver_verify::StartsWithInsensitiveAscii(path, sysnativePrefix.c_str())) {
        path = system32Prefix + path.substr(sysnativePrefix.size());
    }
#else
    if (Is64BitWindows() && vag_driver_verify::StartsWithInsensitiveAscii(path, system32Prefix.c_str())) {
        std::wstring candidate = sysnativePrefix + path.substr(system32Prefix.size());
        if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
            path = candidate;
        }
    }
#endif
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (sz == 0 || sz > 2 * 1024 * 1024) return 1;
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return 1;
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &len) ||
        !ffi || len < sizeof(VS_FIXEDFILEINFO)) {
        return 1;
    }
    char line[64];
    std::snprintf(line, sizeof(line), "%u.%u.%u.%u\r\n",
                  (unsigned)HIWORD(ffi->dwFileVersionMS),
                  (unsigned)LOWORD(ffi->dwFileVersionMS),
                  (unsigned)HIWORD(ffi->dwFileVersionLS),
                  (unsigned)LOWORD(ffi->dwFileVersionLS));
    const wchar_t* outPath = (argc >= 4 && argv[3] && argv[3][0]) ? argv[3] : nullptr;
    return WriteBytesToPathOrStdout(outPath, line) ? 0 : 1;
}

std::vector<vag_driver_verify::VirtioGpuDeviceInfo> InspectPresentVirtioGpuDevicesCli() {
    std::vector<vag_driver_verify::VirtioGpuDeviceInfo> result;
    const REGSAM regRead = KEY_READ | Native64RegFlag();

    struct CliSpDevInfoData {
        DWORD cbSize;
        GUID ClassGuid;
        DWORD DevInst;
        ULONG_PTR Reserved;
    };
    static_assert(sizeof(CliSpDevInfoData) == (sizeof(void*) == 8 ? 32 : 28),
                  "SP_DEVINFO_DATA ABI mismatch");

    typedef HANDLE(WINAPI* PFN_SetupDiGetClassDevsW)(const GUID*, PCWSTR, HWND, DWORD);
    typedef BOOL(WINAPI* PFN_SetupDiEnumDeviceInfo)(HANDLE, DWORD, CliSpDevInfoData*);
    typedef BOOL(WINAPI* PFN_SetupDiGetDeviceRegistryPropertyW)(
        HANDLE, const CliSpDevInfoData*, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
    typedef BOOL(WINAPI* PFN_SetupDiGetDeviceInstanceIdW)(
        HANDLE, const CliSpDevInfoData*, PWSTR, DWORD, PDWORD);
    typedef BOOL(WINAPI* PFN_SetupDiDestroyDeviceInfoList)(HANDLE);
    typedef DWORD(WINAPI* PFN_CM_Get_DevNode_Status)(PULONG, PULONG, DWORD, ULONG);

    HMODULE hSetup = LoadLibraryW(L"setupapi.dll");
    HMODULE hCfg = LoadLibraryW(L"cfgmgr32.dll");
    auto fnGetClassDevs = hSetup ? reinterpret_cast<PFN_SetupDiGetClassDevsW>(
                                       GetProcAddress(hSetup, "SetupDiGetClassDevsW")) : nullptr;
    auto fnEnumDev = hSetup ? reinterpret_cast<PFN_SetupDiEnumDeviceInfo>(
                                  GetProcAddress(hSetup, "SetupDiEnumDeviceInfo")) : nullptr;
    auto fnGetRegProp = hSetup ? reinterpret_cast<PFN_SetupDiGetDeviceRegistryPropertyW>(
                                     GetProcAddress(hSetup, "SetupDiGetDeviceRegistryPropertyW")) : nullptr;
    auto fnGetInstId = hSetup ? reinterpret_cast<PFN_SetupDiGetDeviceInstanceIdW>(
                                    GetProcAddress(hSetup, "SetupDiGetDeviceInstanceIdW")) : nullptr;
    auto fnDestroyList = hSetup ? reinterpret_cast<PFN_SetupDiDestroyDeviceInfoList>(
                                      GetProcAddress(hSetup, "SetupDiDestroyDeviceInfoList")) : nullptr;
    auto fnGetStatus = hCfg ? reinterpret_cast<PFN_CM_Get_DevNode_Status>(
                                  GetProcAddress(hCfg, "CM_Get_DevNode_Status")) : nullptr;

    auto populateFromRegistry = [&](vag_driver_verify::VirtioGpuDeviceInfo& info) {
        if ((info.service.empty() || info.driverKey.empty()) && !info.instanceId.empty()) {
            HKEY hEnum = nullptr;
            std::wstring enumPath = L"SYSTEM\\CurrentControlSet\\Enum\\" + info.instanceId;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enumPath.c_str(), 0, regRead, &hEnum) == ERROR_SUCCESS) {
                if (info.service.empty()) info.service = ReadRegStringCli(hEnum, L"Service");
                if (info.driverKey.empty()) info.driverKey = ReadRegStringCli(hEnum, L"Driver");
                RegCloseKey(hEnum);
            }
        }
        if (!info.driverKey.empty()) {
            HKEY hClass = nullptr;
            std::wstring classPath = L"SYSTEM\\CurrentControlSet\\Control\\Class\\" + info.driverKey;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, classPath.c_str(), 0, regRead, &hClass) == ERROR_SUCCESS) {
                info.infPath = ReadRegStringCli(hClass, L"InfPath");
                info.infSection = ReadRegStringCli(hClass, L"InfSection");
                info.driverVersion = ReadRegStringCli(hClass, L"DriverVersion");
                info.matchingDeviceId = ReadRegStringCli(hClass, L"MatchingDeviceId");
                RegCloseKey(hClass);
            }
        }
    };

    bool setupOk = false;
    if (fnGetClassDevs && fnEnumDev && fnGetRegProp && fnDestroyList) {
        constexpr DWORD kDigcfPresent = 0x00000002u;
        constexpr DWORD kDigcfAllClasses = 0x00000004u;
        constexpr DWORD kSpdrpHardwareId = 1u;
        constexpr DWORD kSpdrpService = 4u;
        constexpr DWORD kSpdrpDriver = 9u;

        HANDLE hDevInfo = fnGetClassDevs(nullptr, L"PCI", nullptr, kDigcfAllClasses | kDigcfPresent);
        if (hDevInfo != INVALID_HANDLE_VALUE) {
            setupOk = true;
            auto getPropStr = [&](const CliSpDevInfoData& d, DWORD prop) -> std::wstring {
                DWORD type = 0, needed = 0;
                fnGetRegProp(hDevInfo, &d, prop, &type, nullptr, 0, &needed);
                if (needed < sizeof(wchar_t) || needed > 16384) return L"";
                std::vector<BYTE> buf(needed + sizeof(wchar_t), 0);
                if (!fnGetRegProp(hDevInfo, &d, prop, &type, buf.data(), needed, &needed)) return L"";
                return std::wstring(reinterpret_cast<const wchar_t*>(buf.data()));
            };
            auto getPropMultiSz = [&](const CliSpDevInfoData& d, DWORD prop) -> std::vector<std::wstring> {
                std::vector<std::wstring> vals;
                DWORD type = 0, needed = 0;
                fnGetRegProp(hDevInfo, &d, prop, &type, nullptr, 0, &needed);
                if (needed < sizeof(wchar_t) || needed > 65536) return vals;
                std::vector<BYTE> buf(needed + 2 * sizeof(wchar_t), 0);
                if (!fnGetRegProp(hDevInfo, &d, prop, &type, buf.data(), needed, &needed)) return vals;
                const wchar_t* p = reinterpret_cast<const wchar_t*>(buf.data());
                while (*p) {
                    vals.emplace_back(p);
                    p += wcslen(p) + 1;
                }
                return vals;
            };

            CliSpDevInfoData devData = {};
            devData.cbSize = sizeof(devData);
            for (DWORD idx = 0; fnEnumDev(hDevInfo, idx, &devData); ++idx) {
                std::wstring instId;
                if (fnGetInstId) {
                    wchar_t instBuf[512] = {};
                    if (fnGetInstId(hDevInfo, &devData, instBuf, 512, nullptr)) {
                        instId = instBuf;
                    }
                }
                bool matched = ContainsInsensitiveWide(instId, L"ven_1af4&dev_1050");
                if (!matched) {
                    auto hwIds = getPropMultiSz(devData, kSpdrpHardwareId);
                    for (const auto& id : hwIds) {
                        if (ContainsInsensitiveWide(id, L"ven_1af4&dev_1050")) {
                            matched = true;
                            break;
                        }
                    }
                }
                if (!matched) continue;

                vag_driver_verify::VirtioGpuDeviceInfo info;
                info.instanceId = instId;
                info.service = getPropStr(devData, kSpdrpService);
                info.driverKey = getPropStr(devData, kSpdrpDriver);
                populateFromRegistry(info);
                if (fnGetStatus) {
                    ULONG status = 0, problem = 0;
                    if (fnGetStatus(&status, &problem, devData.DevInst, 0) == 0) {
                        info.devNodeStatus = static_cast<uint32_t>(status);
                        info.problemNumber = static_cast<uint32_t>(problem);
                        info.hasStatus = true;
                    }
                }
                result.push_back(std::move(info));
            }
            fnDestroyList(hDevInfo);
        }
    }

    if (!setupOk) {
        // Fallback: enumerate volatile live PnP service Enum bindings (never raw Enum\PCI\VEN_1AF4*).
        static const wchar_t* const kSvcNames[] = { L"VioGpu3D", L"vga", L"VgaSave", L"BasicDisplay" };
        for (const wchar_t* svcName : kSvcNames) {
            std::wstring enumPath = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + svcName + L"\\Enum";
            HKEY hSvcEnum = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enumPath.c_str(), 0, regRead, &hSvcEnum) != ERROR_SUCCESS) {
                continue;
            }
            DWORD count = 0, type = 0, cb = sizeof(count);
            if (RegQueryValueExW(hSvcEnum, L"Count", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(&count), &cb) == ERROR_SUCCESS &&
                type == REG_DWORD) {
                if (count > 32) count = 32;
                for (DWORD i = 0; i < count; ++i) {
                    wchar_t idxName[16] = {};
                    swprintf(idxName, 16, L"%lu", (unsigned long)i);
                    std::wstring inst = ReadRegStringCli(hSvcEnum, idxName);
                    if (!ContainsInsensitiveWide(inst, L"ven_1af4&dev_1050")) continue;
                    bool dup = false;
                    for (const auto& existing : result) {
                        if (vag_driver_verify::EqualsInsensitiveAscii(existing.instanceId, inst.c_str())) {
                            dup = true;
                            break;
                        }
                    }
                    if (dup) continue;
                    vag_driver_verify::VirtioGpuDeviceInfo info;
                    info.instanceId = inst;
                    info.service = svcName;
                    populateFromRegistry(info);
                    result.push_back(std::move(info));
                }
            }
            RegCloseKey(hSvcEnum);
        }
    }

    if (hCfg) FreeLibrary(hCfg);
    if (hSetup) FreeLibrary(hSetup);
    return result;
}

std::wstring FindStagedVioGpu3dVersionCli(bool is64, const vag_driver_verify::QuadVersion& minVer) {
    std::wstring repoDir = GetNativeSystem32Path(L"DriverStore\\FileRepository");
    // Win7+ uses viogpu3d.inf_amd64_* / viogpu3d.inf_x86_*; Vista uses viogpu3d.inf_<hash>.
    const wchar_t* patterns[] = {
        is64 ? L"\\viogpu3d.inf_amd64_*" : L"\\viogpu3d.inf_x86_*",
        L"\\viogpu3d.inf_*",
    };
    const wchar_t* oppositeArch = is64 ? L"_x86_" : L"_amd64_";

    vag_driver_verify::QuadVersion bestQuad;
    std::wstring bestStr;
    for (const wchar_t* suffix : patterns) {
        std::wstring pattern = repoDir + suffix;
        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring dirName(fd.cFileName);
            if (ContainsInsensitiveWide(dirName, oppositeArch)) continue;
            std::wstring pkgDir = repoDir + L"\\" + dirName;
            std::wstring infFile = pkgDir + L"\\viogpu3d.inf";
            std::wstring catFile = pkgDir + L"\\viogpu3d.cat";
            if (!FileExistsNormal(infFile) || !FileExistsNormal(catFile)) continue;
            auto raw = ReadFileBytesLimitedCli(infFile, 2 * 1024 * 1024);
            std::wstring verStr = vag_driver_verify::ParseDriverVersionFromInfText(
                vag_driver_verify::DecodeInfBytesToWide(raw));
            vag_driver_verify::QuadVersion q = vag_driver_verify::ParseQuadVersion(verStr);
            if (!q.valid) continue;
            if (!bestQuad.valid || vag_driver_verify::CompareQuadVersion(q, bestQuad) > 0) {
                bestQuad = q;
                bestStr = verStr;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
    if (!bestQuad.valid) return L"";
    if (minVer.valid && vag_driver_verify::CompareQuadVersion(bestQuad, minVer) < 0) return L"";
    return bestStr;
}

int RunVerifyVioGpu3dCli(int argc, LPWSTR* argv) {
    if (argc < 6) return 1;
    std::wstring infPath = argv[2];
    std::wstring arch = argv[3];
    bool testSigningActive = (wcscmp(argv[4], L"1") == 0);
    std::wstring pnpRc = argv[5];
    const wchar_t* outPath = (argc >= 7 && argv[6] && argv[6][0]) ? argv[6] : nullptr;

    bool is64 = !vag_driver_verify::EqualsInsensitiveAscii(arch, L"x86");
    std::wstring log;
    auto appendLine = [&](const std::wstring& s) {
        log += s;
        log += L"\r\n";
    };

    auto rawInf = ReadFileBytesLimitedCli(infPath, 2 * 1024 * 1024);
    std::wstring targetVer = vag_driver_verify::ParseDriverVersionFromInfText(
        vag_driver_verify::DecodeInfBytesToWide(rawInf));
    vag_driver_verify::QuadVersion targetQuad = vag_driver_verify::ParseQuadVersion(targetVer);
    appendLine(L"      Target INF: " + infPath + L" (DriverVer " + targetVer + L")");

    auto devices = InspectPresentVirtioGpuDevicesCli();
    if (!devices.empty()) {
        bool failed = false;
        bool needReboot = false;
        for (const auto& d : devices) {
            wchar_t stHex[32] = {};
            swprintf(stHex, 32, L"0x%08X", (unsigned)d.devNodeStatus);
            std::wstring errStr = d.hasStatus ? std::to_wstring(d.problemNumber) : L"-1";
            appendLine(L"      Present VirtIO GPU: " + d.instanceId +
                       L" | Service=" + d.service +
                       L" | InfPath=" + d.infPath +
                       L" | InfSection=" + d.infSection +
                       L" | DriverVersion=" + d.driverVersion +
                       L" | Status=" + stHex +
                       L" | Problem=" + errStr);

            auto ev = vag_driver_verify::EvaluateVirtioGpuDevice(d, targetQuad, testSigningActive);
            switch (ev.verdict) {
                case vag_driver_verify::BindingVerdict::NotBound:
                    appendLine(L"ERROR: Display driver viogpu3d did not bind to " + d.instanceId +
                               L" (currently Service=" + d.service + L", InfPath=" + d.infPath +
                               L"; pnputil exit code " + pnpRc + L").");
                    failed = true;
                    break;
                case vag_driver_verify::BindingVerdict::VersionTooOld:
                    appendLine(L"ERROR: Display driver update did not apply to " + d.instanceId +
                               L": bound VioGpu3D " + d.driverVersion + L" is older than package " +
                               targetVer + L" (pnputil exit code " + pnpRc + L").");
                    failed = true;
                    break;
                case vag_driver_verify::BindingVerdict::UnsignedDriverInTestMode:
                    appendLine(L"ERROR: VioGpu3D bound to " + d.instanceId +
                               L" but Windows rejected its signature (Code 52) even though Test Mode is active.");
                    failed = true;
                    break;
                case vag_driver_verify::BindingVerdict::FatalProblemCode:
                    appendLine(L"ERROR: VioGpu3D device " + d.instanceId +
                               L" reported fatal configuration error (Code " + std::to_wstring(ev.problemNumber) + L").");
                    failed = true;
                    break;
                case vag_driver_verify::BindingVerdict::NeedsReboot:
                    needReboot = true;
                    if (ev.problemNumber == vag_driver_verify::kCmProbUnsignedDriver) {
                        appendLine(L"      Device reported Code 52 before reboot (expected until Test Mode activates after restart).");
                    } else {
                        appendLine(L"      Device requires a reboot to activate VioGpu3D (Code " +
                                   std::to_wstring(ev.problemNumber) + L").");
                    }
                    break;
                case vag_driver_verify::BindingVerdict::Ok:
                    break;
            }
        }
        if (failed) {
            WriteBytesToPathOrStdout(outPath, WideToCodePage(log, CP_ACP));
            return 1;
        }
        appendLine(L"      Verified VioGpu3D bound to " + std::to_wstring(devices.size()) +
                   L" present PCI\\VEN_1AF4&DEV_1050 device(s).");
        WriteBytesToPathOrStdout(outPath, WideToCodePage(log, CP_ACP));
        return needReboot ? 2 : 0;
    }

    std::wstring stagedVer = FindStagedVioGpu3dVersionCli(is64, targetQuad);
    if (!stagedVer.empty()) {
        appendLine(L"      [WARN] No PCI\\VEN_1AF4&DEV_1050 device is currently attached; verified viogpu3d v" +
                   stagedVer + L" is staged in Driver Store.");
        WriteBytesToPathOrStdout(outPath, WideToCodePage(log, CP_ACP));
        return 0;
    }
    appendLine(L"ERROR: No PCI\\VEN_1AF4&DEV_1050 device is present and viogpu3d v" + targetVer +
               L" was not staged in the Windows Driver Store (pnputil exit code " + pnpRc + L").");
    WriteBytesToPathOrStdout(outPath, WideToCodePage(log, CP_ACP));
    return 1;
}

int RunSetupApiTailCli(int argc, LPWSTR* argv) {
    if (argc < 3 || !argv[2] || !argv[2][0]) return 0;
    std::wstring logPath(argv[2]);
    const wchar_t* outPath = (argc >= 4 && argv[3] && argv[3][0]) ? argv[3] : nullptr;

    HANDLE hf = CreateFileW(logPath.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0) {
        CloseHandle(hf);
        return 0;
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
    if (!ok || got == 0) return 0;
    raw.resize(got);

    int wlen = MultiByteToWideChar(CP_ACP, 0, raw.data(), (int)raw.size(), nullptr, 0);
    if (wlen <= 0) return 0;
    std::wstring wide((size_t)wlen, L'\0');
    MultiByteToWideChar(CP_ACP, 0, raw.data(), (int)raw.size(), &wide[0], wlen);

    std::vector<std::wstring> lines;
    size_t pos = 0;
    while (pos < wide.size()) {
        size_t nl = wide.find(L'\n', pos);
        std::wstring line = vag_driver_verify::TrimWide(
            nl == std::wstring::npos ? wide.substr(pos) : wide.substr(pos, nl - pos));
        if (!line.empty()) lines.push_back(std::move(line));
        if (nl == std::wstring::npos) break;
        pos = nl + 1;
    }
    if (lines.empty()) return 0;

    size_t minIdx = (lines.size() > 200) ? (lines.size() - 200) : 0;
    size_t startIdx = minIdx;
    int sectionsFound = 0;
    for (size_t i = lines.size(); i > minIdx; --i) {
        if (vag_driver_verify::StartsWithInsensitiveAscii(lines[i - 1], L">>>  [")) {
            startIdx = i - 1;
            if (++sectionsFound >= 3) break;
        }
    }

    std::wstring out = L"  --- Recent setupapi.dev.log diagnostics (" + logPath + L") ---\r\n";
    int emitted = 0;
    for (size_t i = startIdx; i < lines.size() && emitted < 45; ++i) {
        const std::wstring& ln = lines[i];
        bool interesting =
            vag_driver_verify::StartsWithInsensitiveAscii(ln, L">>>") ||
            vag_driver_verify::StartsWithInsensitiveAscii(ln, L"<<<") ||
            ContainsInsensitiveWide(ln, L"!!!") ||
            ContainsInsensitiveWide(ln, L"0x800") ||
            ContainsInsensitiveWide(ln, L"0xe00") ||
            ContainsInsensitiveWide(ln, L"signer score") ||
            ContainsInsensitiveWide(ln, L"failure(") ||
            ContainsInsensitiveWide(ln, L"verifying") ||
            ContainsInsensitiveWide(ln, L"catalog") ||
            ContainsInsensitiveWide(ln, L"viogpu3d");
        if (interesting) {
            out += L"  [setupapi.dev.log] " + ln + L"\r\n";
            ++emitted;
        }
    }
    WriteBytesToPathOrStdout(outPath, WideToCodePage(out, CP_ACP));
    return 0;
}

// Dynamic oleaut32.dll wrappers keep oleaut32.dll out of vag-agent's static PE import allowlist.
struct DynOleAutFns {
    typedef BSTR(WINAPI* PFN_SysAllocString)(const OLECHAR*);
    typedef void(WINAPI* PFN_SysFreeString)(BSTR);
    typedef HRESULT(WINAPI* PFN_VariantClear)(VARIANTARG*);

    HMODULE hMod = nullptr;
    PFN_SysAllocString sysAllocString = nullptr;
    PFN_SysFreeString sysFreeString = nullptr;
    PFN_VariantClear variantClear = nullptr;

    bool Load() {
        hMod = LoadLibraryW(L"oleaut32.dll");
        if (!hMod) return false;
        sysAllocString = reinterpret_cast<PFN_SysAllocString>(GetProcAddress(hMod, "SysAllocString"));
        sysFreeString = reinterpret_cast<PFN_SysFreeString>(GetProcAddress(hMod, "SysFreeString"));
        variantClear = reinterpret_cast<PFN_VariantClear>(GetProcAddress(hMod, "VariantClear"));
        return sysAllocString && sysFreeString && variantClear;
    }
    ~DynOleAutFns() {
        if (hMod) FreeLibrary(hMod);
    }
};

struct DynBstr {
    const DynOleAutFns* api = nullptr;
    BSTR val = nullptr;
    DynBstr(const DynOleAutFns& a, const wchar_t* s) : api(&a) {
        if (s && api->sysAllocString) val = api->sysAllocString(s);
    }
    DynBstr(const DynOleAutFns& a, const std::wstring& s) : DynBstr(a, s.c_str()) {}
    ~DynBstr() {
        if (val && api && api->sysFreeString) api->sysFreeString(val);
    }
    DynBstr(const DynBstr&) = delete;
    DynBstr& operator=(const DynBstr&) = delete;
    BSTR Get() const { return val; }
};

struct DynVar {
    const DynOleAutFns* api = nullptr;
    VARIANT v = {};
    explicit DynVar(const DynOleAutFns& a) : api(&a) {
        v.vt = VT_EMPTY;
    }
    DynVar(const DynOleAutFns& a, const wchar_t* s) : api(&a) {
        v.vt = VT_EMPTY;
        Set(s);
    }
    DynVar(const DynOleAutFns& a, const std::wstring& s) : DynVar(a, s.c_str()) {}
    ~DynVar() {
        if (api && api->variantClear) api->variantClear(&v);
    }
    DynVar(const DynVar&) = delete;
    DynVar& operator=(const DynVar&) = delete;
    void Set(const wchar_t* s) {
        if (api && api->variantClear) api->variantClear(&v);
        v.vt = VT_EMPTY;
        if (s && api && api->sysAllocString) {
            v.vt = VT_BSTR;
            v.bstrVal = api->sysAllocString(s);
        }
    }
    const VARIANT& Get() const { return v; }
};

template <typename T>
struct CliComPtr {
    T* p = nullptr;
    CliComPtr() = default;
    ~CliComPtr() { Reset(); }
    CliComPtr(const CliComPtr&) = delete;
    CliComPtr& operator=(const CliComPtr&) = delete;
    void Reset() {
        if (p) {
            p->Release();
            p = nullptr;
        }
    }
    T** Put() {
        Reset();
        return &p;
    }
    T* Get() const { return p; }
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

// Inline Task Scheduler 2.0 GUIDs (avoids static taskschd.lib / uuid.lib dependencies).
static const GUID kClsidTaskScheduler =
    { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID kIidTaskService =
    { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static const GUID kIidLogonTrigger =
    { 0x72dade38, 0xfae4, 0x4b3e, { 0xba, 0xf4, 0x5d, 0x00, 0x9a, 0xf0, 0x2b, 0x1c } };
static const GUID kIidExecAction =
    { 0x4c3d624d, 0xfd6b, 0x49a3, { 0xb9, 0xb7, 0x09, 0xcb, 0x3c, 0xd3, 0xf0, 0x47 } };

std::wstring CurrentProcessUserSidStringCli() {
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

bool ConfigureBatterySafeTaskSettingsCli(const DynOleAutFns& oa, ITaskDefinition* td,
                                         const wchar_t* execLimit, TASK_INSTANCES_POLICY policy) {
    CliComPtr<ITaskSettings> settings;
    if (FAILED(td->get_Settings(settings.Put())) || !settings) return false;
    settings->put_Enabled(VARIANT_TRUE);
    settings->put_AllowDemandStart(VARIANT_TRUE);
    settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
    settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
    settings->put_MultipleInstances(policy);
    if (execLimit && execLimit[0]) {
        settings->put_ExecutionTimeLimit(DynBstr(oa, execLimit).Get());
    }
    return true;
}

bool AddExecActionCli(const DynOleAutFns& oa, ITaskDefinition* td,
                      const std::wstring& exePath, const std::wstring& args) {
    CliComPtr<IActionCollection> actions;
    if (FAILED(td->get_Actions(actions.Put())) || !actions) return false;
    CliComPtr<IAction> action;
    if (FAILED(actions->Create(TASK_ACTION_EXEC, action.Put())) || !action) return false;
    CliComPtr<IExecAction> execAction;
    if (FAILED(action->QueryInterface(kIidExecAction, reinterpret_cast<void**>(execAction.Put()))) || !execAction) {
        return false;
    }
    if (FAILED(execAction->put_Path(DynBstr(oa, exePath).Get()))) return false;
    if (!args.empty()) {
        if (FAILED(execAction->put_Arguments(DynBstr(oa, args).Get()))) return false;
    }
    return true;
}

int RunRegisterLogonTaskCli(int argc, LPWSTR* argv) {
    // Args: --register-logon-task <name> <exe> <args> <run_level_0_1> <time_limit> <all_users_0_1>
    if (argc < 8) return 1;
    std::wstring taskName = argv[2];
    std::wstring exePath = argv[3];
    std::wstring taskArgs = argv[4];
    TASK_RUNLEVEL_TYPE runLevel = (wcscmp(argv[5], L"1") == 0) ? TASK_RUNLEVEL_HIGHEST : TASK_RUNLEVEL_LUA;
    std::wstring timeLimit = argv[6];
    bool allUsers = (wcscmp(argv[7], L"1") == 0);

    DynOleAutFns oa;
    if (!oa.Load()) return 1;

    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (hrCo == RPC_E_CHANGED_MODE) {
        hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    }
    bool needUninit = SUCCEEDED(hrCo);
    int rc = 1;
    {
        CliComPtr<ITaskService> svc;
        HRESULT hr = CoCreateInstance(kClsidTaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                      kIidTaskService, reinterpret_cast<void**>(svc.Put()));
        if (SUCCEEDED(hr) && svc) {
            hr = svc->Connect(DynVar(oa).Get(), DynVar(oa).Get(), DynVar(oa).Get(), DynVar(oa).Get());
        }
        CliComPtr<ITaskFolder> rootFolder;
        if (SUCCEEDED(hr) && svc) {
            hr = svc->GetFolder(DynBstr(oa, L"\\").Get(), rootFolder.Put());
        }
        CliComPtr<ITaskDefinition> td;
        if (SUCCEEDED(hr) && rootFolder) {
            hr = svc->NewTask(0, td.Put());
        }
        if (SUCCEEDED(hr) && td) {
            CliComPtr<IRegistrationInfo> regInfo;
            if (SUCCEEDED(td->get_RegistrationInfo(regInfo.Put())) && regInfo) {
                regInfo->put_Author(DynBstr(oa, L"Virtual Aero Glass").Get());
            }
            CliComPtr<ITriggerCollection> triggers;
            CliComPtr<ITrigger> trigger;
            bool trigOk = SUCCEEDED(td->get_Triggers(triggers.Put())) && triggers &&
                          SUCCEEDED(triggers->Create(TASK_TRIGGER_LOGON, trigger.Put())) && trigger;
            if (trigOk) {
                CliComPtr<ILogonTrigger> logonTrig;
                if (SUCCEEDED(trigger->QueryInterface(kIidLogonTrigger, reinterpret_cast<void**>(logonTrig.Put()))) && logonTrig) {
                    logonTrig->put_Enabled(VARIANT_TRUE);
                } else {
                    trigger->put_Enabled(VARIANT_TRUE);
                }
            }
            bool cfgOk = trigOk &&
                         ConfigureBatterySafeTaskSettingsCli(oa, td.Get(), timeLimit.c_str(), TASK_INSTANCES_IGNORE_NEW) &&
                         AddExecActionCli(oa, td.Get(), exePath, taskArgs);
            CliComPtr<IPrincipal> principal;
            if (cfgOk && SUCCEEDED(td->get_Principal(principal.Put())) && principal) {
                principal->put_RunLevel(runLevel);
                CliComPtr<IRegisteredTask> regTask;
                HRESULT regHr = E_FAIL;
                if (allUsers) {
                    const wchar_t* groupSid = (runLevel == TASK_RUNLEVEL_HIGHEST) ? L"S-1-5-32-544" : L"S-1-5-4";
                    principal->put_GroupId(DynBstr(oa, groupSid).Get());
                    principal->put_LogonType(TASK_LOGON_GROUP);
                    regHr = rootFolder->RegisterTaskDefinition(
                        DynBstr(oa, taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
                        DynVar(oa, groupSid).Get(), DynVar(oa).Get(),
                        TASK_LOGON_GROUP, DynVar(oa).Get(), regTask.Put());
                }
                if (FAILED(regHr)) {
                    std::wstring userSid = CurrentProcessUserSidStringCli();
                    principal->put_GroupId(nullptr);
                    if (!userSid.empty()) {
                        principal->put_UserId(DynBstr(oa, userSid).Get());
                    }
                    principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
                    DynVar userVar(oa);
                    if (!userSid.empty()) userVar.Set(userSid.c_str());
                    regHr = rootFolder->RegisterTaskDefinition(
                        DynBstr(oa, taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
                        userVar.Get(), DynVar(oa).Get(),
                        TASK_LOGON_INTERACTIVE_TOKEN, DynVar(oa).Get(), regTask.Put());
                }
                rc = SUCCEEDED(regHr) ? 0 : 3;
            } else {
                rc = 2;
            }
        }
    }
    if (needUninit) CoUninitialize();
    return rc;
}

int RunRegisterSystemTaskCli(int argc, LPWSTR* argv) {
    // Args: --register-system-task <name> <exe> <args> <time_limit>
    if (argc < 6) return 1;
    std::wstring taskName = argv[2];
    std::wstring exePath = argv[3];
    std::wstring taskArgs = argv[4];
    std::wstring timeLimit = argv[5];

    DynOleAutFns oa;
    if (!oa.Load()) return 1;

    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (hrCo == RPC_E_CHANGED_MODE) {
        hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    }
    bool needUninit = SUCCEEDED(hrCo);
    int rc = 1;
    {
        CliComPtr<ITaskService> svc;
        HRESULT hr = CoCreateInstance(kClsidTaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                      kIidTaskService, reinterpret_cast<void**>(svc.Put()));
        if (SUCCEEDED(hr) && svc) {
            hr = svc->Connect(DynVar(oa).Get(), DynVar(oa).Get(), DynVar(oa).Get(), DynVar(oa).Get());
        }
        CliComPtr<ITaskFolder> rootFolder;
        if (SUCCEEDED(hr) && svc) {
            hr = svc->GetFolder(DynBstr(oa, L"\\").Get(), rootFolder.Put());
        }
        CliComPtr<ITaskDefinition> td;
        if (SUCCEEDED(hr) && rootFolder) {
            hr = svc->NewTask(0, td.Put());
        }
        if (SUCCEEDED(hr) && td) {
            CliComPtr<IRegistrationInfo> regInfo;
            if (SUCCEEDED(td->get_RegistrationInfo(regInfo.Put())) && regInfo) {
                regInfo->put_Author(DynBstr(oa, L"Virtual Aero Glass").Get());
            }
            CliComPtr<IPrincipal> principal;
            bool cfgOk = SUCCEEDED(td->get_Principal(principal.Put())) && principal;
            if (cfgOk) {
                principal->put_UserId(DynBstr(oa, L"S-1-5-18").Get());
                principal->put_LogonType(TASK_LOGON_SERVICE_ACCOUNT);
                principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
                cfgOk = ConfigureBatterySafeTaskSettingsCli(oa, td.Get(), timeLimit.c_str(), TASK_INSTANCES_PARALLEL) &&
                        AddExecActionCli(oa, td.Get(), exePath, taskArgs);
            }
            if (cfgOk) {
                static const wchar_t* kSddl = L"D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)";
                CliComPtr<IRegisteredTask> regTask;
                HRESULT regHr = rootFolder->RegisterTaskDefinition(
                    DynBstr(oa, taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
                    DynVar(oa, L"S-1-5-18").Get(), DynVar(oa).Get(),
                    TASK_LOGON_SERVICE_ACCOUNT, DynVar(oa, kSddl).Get(), regTask.Put());
                if (FAILED(regHr)) {
                    regHr = rootFolder->RegisterTaskDefinition(
                        DynBstr(oa, taskName).Get(), td.Get(), TASK_CREATE_OR_UPDATE,
                        DynVar(oa, L"S-1-5-18").Get(), DynVar(oa).Get(),
                        TASK_LOGON_SERVICE_ACCOUNT, DynVar(oa).Get(), regTask.Put());
                    if (SUCCEEDED(regHr) && regTask) {
                        regTask->SetSecurityDescriptor(DynBstr(oa, kSddl).Get(), 0);
                    }
                }
                rc = SUCCEEDED(regHr) ? 0 : 3;
            } else {
                rc = 2;
            }
        }
    }
    if (needUninit) CoUninitialize();
    return rc;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    // Lightweight elevated helper modes (run before single-instance mutex so VAGClockSync never collides with session agent).
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool runAsService = false;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            if (wcscmp(argv[i], L"--dev-rpc") == 0 || wcscmp(argv[i], L"--enable-dev-rpc") == 0) {
                g_devRpcCliFlag.store(true);
            } else if (wcscmp(argv[i], L"--service") == 0) {
                runAsService = true;
            }
        }
        if (runAsService) {
            bool ok = RunAgentService();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--dpi-service") == 0) {
            bool ok = RunPreLogonDpiService();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--prelogon-dpi") == 0) {
            bool ok = ApplyPreLogonDpiFromSmbios();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--apply-clock-file") == 0) {
            bool ok = ApplyClockSyncFile();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--apply-tls-fix") == 0) {
            bool ok = ApplyTlsFixElevated();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--install-updates") == 0) {
            bool ok = RunInstallUpdatesElevated();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 3 && wcscmp(argv[1], L"--report-express-phase") == 0) {
            bool ok = RunReportExpressPhase(argc, argv);
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--run-aero-setup-from-system") == 0) {
            int rc = RunAeroSetupFromSystem();
            LocalFree(argv);
            return rc;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--run-aero-setup") == 0) {
            int rc = RunAeroSetupInUserSession();
            LocalFree(argv);
            return rc;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--check-oobe-ready") == 0) {
            int rc = RunCheckOobeReady();
            LocalFree(argv);
            return rc;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--launch-interactive-agent") == 0) {
            bool ok = RunLaunchInteractiveAgentFromSystem();
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--finalize-express") == 0) {
            bool ok = RunFinalizeExpress(argc, argv);
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 3 && wcscmp(argv[1], L"--set-clock-utc") == 0) {
            int64_t utcMs = _wcstoi64(argv[2], nullptr, 10);
            DWORD err = 0;
            bool ok = TrySetSystemTimeFromUtcMs(utcMs, err);
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        if (argc >= 3 && wcscmp(argv[1], L"--elevate") == 0) {
            int rc = RunElevateCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--resolve-admin-group") == 0) {
            int rc = RunResolveAdminGroupCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 3 && wcscmp(argv[1], L"--file-version") == 0) {
            int rc = RunFileVersionCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 6 && wcscmp(argv[1], L"--verify-viogpu3d") == 0) {
            int rc = RunVerifyVioGpu3dCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 3 && wcscmp(argv[1], L"--setupapi-tail") == 0) {
            int rc = RunSetupApiTailCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 8 && wcscmp(argv[1], L"--register-logon-task") == 0) {
            int rc = RunRegisterLogonTaskCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 6 && wcscmp(argv[1], L"--register-system-task") == 0) {
            int rc = RunRegisterSystemTaskCli(argc, argv);
            LocalFree(argv);
            return rc;
        }
        if (argc >= 2 && wcscmp(argv[1], L"--check-kb4474419") == 0) {
            bool ok = IsKB4474419Present(true);
            LocalFree(argv);
            return ok ? 0 : 1;
        }
        LocalFree(argv);
    }

    EnableProcessDpiAwareness();

    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\VAGGuestAgentSingleInstance");
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (mutex) CloseHandle(mutex);
        return 0;
    }

    int desiredMouseAccel = ReadSmbiosDesiredMouseAccel();
    if (desiredMouseAccel == 0 || desiredMouseAccel == 1) {
        ApplyGuestMouseAccel(desiredMouseAccel != 0);
    }

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    // Delay-loaded gdiplus.dll guard: safe on XP SP3 even if WinSxS GdiPlus assembly is absent.
    ULONG_PTR gdiToken = 0;
    HMODULE hGdip = LoadLibraryW(L"gdiplus.dll");
    if (hGdip) {
        Gdiplus::GdiplusStartupInput gdiInput;
        if (Gdiplus::GdiplusStartup(&gdiToken, &gdiInput, nullptr) == Gdiplus::Ok) {
            g_gdiplusReady.store(true);
        }
    }

    g_pngFormat = RegisterClipboardFormatW(L"PNG");
    g_sendEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    WNDCLASSW wc = {};
    wc.lpfnWndProc = AgentWndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"VAGGuestAgentWindowClass";
    RegisterClassW(&wc);

    g_hwnd = CreateWindowExW(0, wc.lpszClassName, L"VAGGuestAgent", 0, 0, 0, 0, 0,
                             HWND_MESSAGE, nullptr, hInstance, nullptr);
    if (g_hwnd) {
        RegisterClipboardListenerCompat(g_hwnd);
    }

    std::thread comThread(Com2TransportLoop);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_stopping.store(true);
    if (g_stopEvent) SetEvent(g_stopEvent);
    if (g_hwnd) UnregisterClipboardListenerCompat(g_hwnd);
    if (comThread.joinable()) comThread.join();

    if (g_hwnd) DestroyWindow(g_hwnd);
    CloseHandle(g_sendEvent);
    CloseHandle(g_stopEvent);
    if (g_gdiplusReady.load()) {
        Gdiplus::GdiplusShutdown(gdiToken);
        g_gdiplusReady.store(false);
    }
    if (hGdip) FreeLibrary(hGdip);
    WSACleanup();
    CoUninitialize();
    CloseHandle(mutex);
    return 0;
}
