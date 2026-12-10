#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <gdiplus.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <winhttp.h>
#include <winnetwk.h>
#include <iphlpapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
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
    std::wstring targetPath;
    HANDLE file = INVALID_HANDLE_VALUE;
    bool active = false;
};

std::mutex g_sendMutex;
std::deque<std::string> g_sendQueue;
HANDLE g_sendEvent = nullptr;
HANDLE g_stopEvent = nullptr;
std::atomic<bool> g_stopping{false};
std::atomic<bool> g_comConnected{false};
HWND g_hwnd = nullptr;

UINT g_pngFormat = 0;
DWORD g_lastAppliedSeq = 0;
std::atomic<bool> g_applyingClipboard{false};
std::atomic<uint64_t> g_clipSeq{0};

std::string g_lastStatusSignature;
std::mutex g_inlineDropMutex;
InlineDropState g_inlineDrop;

void EnqueueMessage(const std::string& jsonLine) {
    if (!g_comConnected.load()) return;
    {
        std::lock_guard<std::mutex> lock(g_sendMutex);
        if (g_sendQueue.size() >= 64) {
            // Keep control responses; avoid unbounded memory growth if host stops reading.
            g_sendQueue.pop_front();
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

std::string CurrentMountedDrive() {
    wchar_t remote[1024] = {};
    DWORD len = 1024;
    DWORD rc = WNetGetConnectionW(L"Z:", remote, &len);
    if (rc == NO_ERROR || rc == ERROR_CONNECTION_UNAVAIL) return "Z:";
    if (GetDriveTypeW(L"Z:\\") == DRIVE_REMOTE) return "Z:";
    return "";
}

std::string BuildStatusJson(bool& outChanged) {
    auto ips = CollectGuestIPv4s();
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    std::string drive = CurrentMountedDrive();
    std::string sig;
    for (const auto& ip : ips) { sig += ip; sig.push_back(','); }
    sig += "|" + std::to_string(w) + "x" + std::to_string(h) + "|" + drive;
    outChanged = (sig != g_lastStatusSignature);
    if (outChanged) g_lastStatusSignature = sig;

    std::string j = "{\"type\":\"status\",\"ips\":[";
    for (size_t i = 0; i < ips.size(); ++i) {
        if (i) j.push_back(',');
        j += JsonEscape(ips[i]);
    }
    j += "],\"screen\":[" + std::to_string(w) + "," + std::to_string(h) + "]";
    j += ",\"mountedDrive\":" + JsonEscape(drive) + "}";
    return j;
}

void SendHelloAndStatus() {
    g_lastStatusSignature.clear();
    wchar_t host[256] = {}, user[256] = {};
    DWORD hLen = 256, uLen = 256;
    GetComputerNameW(host, &hLen);
    GetUserNameW(user, &uLen);
    OSVERSIONINFOW osv = {};
    osv.dwOSVersionInfoSize = sizeof(osv);
#pragma warning(push)
#pragma warning(disable : 4996)
    GetVersionExW(&osv);
#pragma warning(pop)
    std::string osName = "Windows";
    if (osv.dwMajorVersion == 6 && osv.dwMinorVersion == 1) osName = "Windows 7";
    else if (osv.dwMajorVersion == 6 && osv.dwMinorVersion == 0) osName = "Windows Vista";
    else if (osv.dwMajorVersion >= 10) osName = "Windows 10/11";
    else if (osv.dwMajorVersion == 6) osName = "Windows 8";

    std::string hello = "{\"type\":\"hello\",\"protocol\":1,\"version\":\"1.0\",\"os\":" +
        JsonEscape(osName) + ",\"hostname\":" + JsonEscape(WideToUtf8(host)) +
        ",\"user\":" + JsonEscape(WideToUtf8(user)) + "}";
    EnqueueMessage(hello);
    bool dummy = false;
    EnqueueMessage(BuildStatusJson(dummy));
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
            // Convert PNG to bottom-up 32bpp CF_DIB for universal Win7 app compatibility (Paint, WordPad, etc.)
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
        DWORD rc = WNetCancelConnection2W(L"Z:", CONNECT_UPDATE_PROFILE, TRUE);
        if (rc != NO_ERROR && rc != ERROR_NOT_CONNECTED) {
            rc = WNetCancelConnection2W(L"Z:", 0, TRUE);
        }
        if (rc != NO_ERROR && rc != ERROR_NOT_CONNECTED) {
            ok = false;
            errMsg = "WNetCancelConnection2W error " + std::to_string(rc);
        } else {
            for (int i = 0; i < 10 && !CurrentMountedDrive().empty(); ++i) {
                Sleep(30);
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

// ---------------- Desktop Drop Helpers (U10) ----------------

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

bool SplitSafeRelativePath(const std::string& relUtf8, std::vector<std::wstring>& parts) {
    parts.clear();
    if (relUtf8.empty() || relUtf8[0] == '/' || relUtf8[0] == '\\') return false;
    if (relUtf8.find(':') != std::string::npos) return false;
    std::string cur;
    auto flushPart = [&]() -> bool {
        if (cur.empty()) return true;
        if (cur == "." || cur == "..") return false;
        std::wstring w = Utf8ToWide(cur);
        if (w.empty()) return false;
        parts.push_back(std::move(w));
        cur.clear();
        return true;
    };
    for (char c : relUtf8) {
        if (c == '/' || c == '\\') {
            if (!flushPart()) return false;
        } else {
            if ((unsigned char)c < 0x20 || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*')
                return false;
            cur.push_back(c);
        }
    }
    if (!flushPart()) return false;
    return !parts.empty();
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
                                  bool leafIsDir, std::map<std::wstring, std::wstring>& topMap) {
    auto it = topMap.find(parts[0]);
    if (it == topMap.end()) {
        bool topIsDir = (parts.size() > 1) || leafIsDir;
        std::wstring resolved = UniqueChildName(desktop, parts[0], topIsDir);
        it = topMap.emplace(parts[0], resolved).first;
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

bool DownloadHttpFileToDisk(HINTERNET hConnect, const std::wstring& basePath, const std::string& relUtf8,
                            const std::wstring& destPath, std::string& errOut) {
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
        errOut = "WinHttpSendRequest/ReceiveResponse failed (" + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(hReq);
        return false;
    }
    DWORD status = 0, statusSize = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
    if (status < 200 || status >= 300) {
        errOut = "HTTP " + std::to_string(status);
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
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) {
            errOut = "WinHttpQueryDataAvailable failed";
            ok = false;
            break;
        }
        if (avail == 0) break;
        DWORD toRead = (DWORD)std::min<size_t>(avail, buf.size());
        DWORD readBytes = 0;
        if (!WinHttpReadData(hReq, buf.data(), toRead, &readBytes)) {
            errOut = "WinHttpReadData failed";
            ok = false;
            break;
        }
        if (readBytes == 0) break;
        DWORD written = 0;
        if (!WriteFile(hFile, buf.data(), readBytes, &written, nullptr) || written != readBytes) {
            errOut = "WriteFile failed";
            ok = false;
            break;
        }
    }
    CloseHandle(hFile);
    WinHttpCloseHandle(hReq);
    if (!ok) DeleteFileW(destPath.c_str());
    return ok;
}

void HandleDropFilesWorker(std::string dropId, std::string baseUrlUtf8, std::vector<std::pair<std::string, bool>> items) {
    std::wstring baseUrlW = Utf8ToWide(baseUrlUtf8);
    URL_COMPONENTSW uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {}, path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1024;
    bool ok = true;
    std::string err;
    std::vector<std::string> savedNames;

    if (!WinHttpCrackUrl(baseUrlW.c_str(), (DWORD)baseUrlW.size(), 0, &uc) || !host[0]) {
        ok = false;
        err = "Invalid drop baseUrl";
    } else {
        HINTERNET hSession = WinHttpOpen(L"VAGGuestAgent/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        HINTERNET hConnect = hSession ? WinHttpConnect(hSession, host, uc.nPort, 0) : nullptr;
        if (!hSession || !hConnect) {
            ok = false;
            err = "WinHttpConnect failed";
        } else {
            std::wstring desktop = GetDesktopDir();
            std::map<std::wstring, std::wstring> topMap;
            for (const auto& entry : items) {
                std::vector<std::wstring> parts;
                if (!SplitSafeRelativePath(entry.first, parts)) {
                    ok = false;
                    err = "Unsafe relative path: " + entry.first;
                    break;
                }
                std::wstring destPath = ResolveDesktopTarget(desktop, parts, entry.second, topMap);
                if (entry.second) {
                    EnsureDirectories(destPath);
                } else {
                    if (!DownloadHttpFileToDisk(hConnect, path, entry.first, destPath, err)) {
                        ok = false;
                        break;
                    }
                }
            }
            for (const auto& kv : topMap) savedNames.push_back(WideToUtf8(kv.second));
            SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW, desktop.c_str(), nullptr);
        }
        if (hConnect) WinHttpCloseHandle(hConnect);
        if (hSession) WinHttpCloseHandle(hSession);
    }

    std::string reply = "{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) +
                        ",\"ok\":" + (ok ? "true" : "false") + ",\"saved\":[";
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
        std::vector<std::wstring> parts;
        if (!SplitSafeRelativePath(msg.Str("rel"), parts)) {
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"saved\":[],\"error\":\"Unsafe path\"}");
            return;
        }
        std::wstring desktop = GetDesktopDir();
        std::map<std::wstring, std::wstring> topMap;
        std::wstring destPath = ResolveDesktopTarget(desktop, parts, false, topMap);
        size_t slash = destPath.rfind(L'\\');
        if (slash != std::wstring::npos) EnsureDirectories(destPath.substr(0, slash));
        HANDLE hFile = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) {
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"saved\":[],\"error\":\"CreateFileW failed\"}");
            return;
        }
        g_inlineDrop.dropId = dropId;
        g_inlineDrop.destDir = desktop;
        g_inlineDrop.targetPath = destPath;
        g_inlineDrop.file = hFile;
        g_inlineDrop.active = true;
    } else if (type == "drop-inline-chunk") {
        if (!g_inlineDrop.active || g_inlineDrop.dropId != dropId || g_inlineDrop.file == INVALID_HANDLE_VALUE) return;
        std::vector<uint8_t> raw;
        if (!Base64Decode(msg.Str("data"), raw)) {
            CloseHandle(g_inlineDrop.file);
            g_inlineDrop.file = INVALID_HANDLE_VALUE;
            g_inlineDrop.active = false;
            DeleteFileW(g_inlineDrop.targetPath.c_str());
            EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"saved\":[],\"error\":\"Invalid base64 chunk\"}");
            return;
        }
        if (!raw.empty()) {
            DWORD written = 0;
            if (!WriteFile(g_inlineDrop.file, raw.data(), (DWORD)raw.size(), &written, nullptr) || written != raw.size()) {
                CloseHandle(g_inlineDrop.file);
                g_inlineDrop.file = INVALID_HANDLE_VALUE;
                g_inlineDrop.active = false;
                DeleteFileW(g_inlineDrop.targetPath.c_str());
                EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":false,\"saved\":[],\"error\":\"WriteFile failed\"}");
            }
        }
    } else if (type == "drop-inline-end") {
        if (!g_inlineDrop.active || g_inlineDrop.dropId != dropId) return;
        if (g_inlineDrop.file != INVALID_HANDLE_VALUE) {
            CloseHandle(g_inlineDrop.file);
            g_inlineDrop.file = INVALID_HANDLE_VALUE;
        }
        g_inlineDrop.active = false;
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW, g_inlineDrop.destDir.c_str(), nullptr);
        std::wstring fileName = PathFindFileNameW(g_inlineDrop.targetPath.c_str());
        EnqueueMessage("{\"type\":\"drop-result\",\"id\":" + JsonEscape(dropId) + ",\"ok\":true,\"saved\":[" +
                       JsonEscape(WideToUtf8(fileName)) + "],\"error\":\"\"}");
    }
}

// ---------------- Host JSON message dispatch ----------------

void DispatchIncomingLine(const std::string& line) {
    if (line.empty()) return;
    JsonValue msg;
    JsonParser parser(line);
    if (!parser.Parse(msg) || msg.type != JsonValue::JObject) return;
    std::string type = msg.Str("type");
    if (type == "ping") {
        EnqueueMessage("{\"type\":\"pong\",\"seq\":" + std::to_string(msg.Int("seq", 0)) + "}");
    } else if (type == "query-status") {
        g_lastStatusSignature.clear();
        bool ch = false;
        EnqueueMessage(BuildStatusJson(ch));
    } else if (type == "shutdown") {
        EnqueueMessage("{\"type\":\"shutdown-ack\",\"ok\":true}");
        std::thread([]() { Sleep(100); ExecuteGuestShutdown(); }).detach();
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
    } else if (type == "drop-files") {
        std::string id = msg.Str("id");
        std::string baseUrl = msg.Str("baseUrl");
        std::vector<std::pair<std::string, bool>> items;
        const JsonValue* arr = msg.Get("files");
        if (arr && arr->type == JsonValue::JArray) {
            for (const auto& item : arr->arrVal) {
                std::string rel = item.Str("rel");
                bool isDir = item.Bool("dir", false);
                if (!rel.empty()) items.emplace_back(std::move(rel), isDir);
            }
        }
        std::thread(HandleDropFilesWorker, std::move(id), std::move(baseUrl), std::move(items)).detach();
    } else if (type == "drop-inline-begin" || type == "drop-inline-chunk" || type == "drop-inline-end") {
        HandleInlineDropMessage(type, msg);
    }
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
        OVERLAPPED ov = {};
        ov.hEvent = hWriteEvent;
        ResetEvent(hWriteEvent);
        DWORD toWrite = (DWORD)std::min<size_t>(data.size() - offset, 4096);
        DWORD written = 0;
        if (!WriteFile(hCom, data.data() + offset, toWrite, &written, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) return false;
            HANDLE waits[2] = {hWriteEvent, g_stopEvent};
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, 10000);
            if (w != WAIT_OBJECT_0) return false;
            if (!GetOverlappedResult(hCom, &ov, &written, FALSE)) return false;
        }
        offset += written;
    }
    return offset == data.size();
}

void Com2TransportLoop() {
    HANDLE hReadEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE hWriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::vector<uint8_t> rxChunk(16384);

    while (!g_stopping.load()) {
        HANDLE hCom = OpenCom2Port();
        if (hCom == INVALID_HANDLE_VALUE) {
            g_comConnected.store(false);
            WaitForSingleObject(g_stopEvent, 2000);
            continue;
        }

        g_comConnected.store(true);
        {
            std::lock_guard<std::mutex> lock(g_sendMutex);
            g_sendQueue.clear();
        }
        SendHelloAndStatus();

        std::string rxBuffer;
        OVERLAPPED readOv = {};
        readOv.hEvent = hReadEvent;
        bool readPending = false;
        DWORD lastStatusCheck = GetTickCount();

        while (!g_stopping.load()) {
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
                    g_comConnected.store(false);
                    break;
                }
            }
            if (!g_comConnected.load()) break;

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

            if (readPending) {
                HANDLE waits[3] = {hReadEvent, g_sendEvent, g_stopEvent};
                DWORD w = WaitForMultipleObjects(3, waits, FALSE, 1000);
                if (w == WAIT_OBJECT_0 + 2) break;
                if (w == WAIT_OBJECT_0) {
                    DWORD bytesRead = 0;
                    if (!GetOverlappedResult(hCom, &readOv, &bytesRead, FALSE)) break;
                    readPending = false;
                    if (bytesRead > 0) {
                        rxBuffer.append(reinterpret_cast<const char*>(rxChunk.data()), bytesRead);
                    }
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
                DispatchIncomingLine(line);
            }

            DWORD now = GetTickCount();
            if (now - lastStatusCheck >= 5000) {
                lastStatusCheck = now;
                bool changed = false;
                std::string st = BuildStatusJson(changed);
                if (changed) EnqueueMessage(st);
            }
        }

        if (readPending) CancelIo(hCom);
        g_comConnected.store(false);
        CloseHandle(hCom);
        if (!g_stopping.load()) WaitForSingleObject(g_stopEvent, 1000);
    }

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

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\VAGGuestAgentSingleInstance");
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (mutex) CloseHandle(mutex);
        return 0;
    }

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    ULONG_PTR gdiToken = 0;
    Gdiplus::GdiplusStartupInput gdiInput;
    Gdiplus::GdiplusStartup(&gdiToken, &gdiInput, nullptr);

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
        AddClipboardFormatListener(g_hwnd);
    }

    std::thread comThread(Com2TransportLoop);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_stopping.store(true);
    if (g_stopEvent) SetEvent(g_stopEvent);
    if (g_hwnd) RemoveClipboardFormatListener(g_hwnd);
    if (comThread.joinable()) comThread.join();

    if (g_hwnd) DestroyWindow(g_hwnd);
    CloseHandle(g_sendEvent);
    CloseHandle(g_stopEvent);
    Gdiplus::GdiplusShutdown(gdiToken);
    WSACleanup();
    CoUninitialize();
    CloseHandle(mutex);
    return 0;
}
