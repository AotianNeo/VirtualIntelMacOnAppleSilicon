#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vag_driver_verify {

inline constexpr uint32_t kDnNeedRestart = 0x00000400u;
inline constexpr uint32_t kCmProbNeedRestart = 14u;
inline constexpr uint32_t kCmProbFailedInstall = 28u;
inline constexpr uint32_t kCmProbDriverBlocked = 48u;
inline constexpr uint32_t kCmProbUnsignedDriver = 52u;

inline wchar_t AsciiLower(wchar_t ch) {
    return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch - L'A' + L'a') : ch;
}

inline std::wstring TrimWide(const std::wstring& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

inline bool EqualsInsensitiveAscii(const std::wstring& a, const wchar_t* b) {
    if (!b) return a.empty();
    size_t i = 0;
    while (i < a.size() && b[i] != L'\0') {
        if (AsciiLower(a[i]) != AsciiLower(b[i])) return false;
        ++i;
    }
    return i == a.size() && b[i] == L'\0';
}

inline bool StartsWithInsensitiveAscii(const std::wstring& s, const wchar_t* prefix) {
    if (!prefix) return true;
    size_t i = 0;
    while (prefix[i] != L'\0') {
        if (i >= s.size() || AsciiLower(s[i]) != AsciiLower(prefix[i])) return false;
        ++i;
    }
    return true;
}

struct QuadVersion {
    uint32_t p[4] = {0, 0, 0, 0};
    bool valid = false;
};

inline QuadVersion ParseQuadVersion(const std::wstring& s) {
    QuadVersion v;
    std::wstring t = TrimWide(s);
    if (t.empty() || t.back() == L'.') return v;
    size_t pos = 0;
    int parts = 0;
    while (pos < t.size() && parts < 4) {
        size_t dot = t.find(L'.', pos);
        std::wstring seg = TrimWide(dot == std::wstring::npos ? t.substr(pos) : t.substr(pos, dot - pos));
        if (seg.empty()) return QuadVersion{};
        uint64_t num = 0;
        for (wchar_t ch : seg) {
            if (ch < L'0' || ch > L'9') return QuadVersion{};
            num = num * 10 + static_cast<uint64_t>(ch - L'0');
            if (num > 0xFFFFFFFFull) return QuadVersion{};
        }
        v.p[parts++] = static_cast<uint32_t>(num);
        if (dot == std::wstring::npos) {
            pos = t.size();
            break;
        }
        pos = dot + 1;
    }
    if (parts == 0 || pos < t.size()) return QuadVersion{};
    v.valid = true;
    return v;
}

inline int CompareQuadVersion(const QuadVersion& a, const QuadVersion& b) {
    for (int i = 0; i < 4; ++i) {
        if (a.p[i] < b.p[i]) return -1;
        if (a.p[i] > b.p[i]) return 1;
    }
    return 0;
}

inline std::wstring DecodeInfBytesToWide(const std::vector<uint8_t>& raw) {
    if (raw.empty()) return L"";
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t chars = (raw.size() - 2) / 2;
        std::wstring w;
        w.reserve(chars);
        for (size_t i = 0; i < chars; ++i) {
            uint16_t codeUnit = static_cast<uint16_t>(raw[2 + i * 2]) |
                                (static_cast<uint16_t>(raw[2 + i * 2 + 1]) << 8);
            w.push_back(static_cast<wchar_t>(codeUnit));
        }
        return w;
    }
    size_t offset = 0;
    if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        offset = 3;
    }
    // INF directives and DriverVer are ASCII; widen bytes cleanly for cross-platform parsing.
    std::wstring w;
    w.reserve(raw.size() - offset);
    for (size_t i = offset; i < raw.size(); ++i) {
        w.push_back(static_cast<wchar_t>(raw[i]));
    }
    return w;
}

inline std::wstring ParseDriverVersionFromInfText(const std::wstring& text) {
    if (text.empty()) return L"";
    bool inVersionSection = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find(L'\n', pos);
        std::wstring line = (nl == std::wstring::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        size_t semi = line.find(L';');
        if (semi != std::wstring::npos) line.resize(semi);
        line = TrimWide(line);
        if (line.size() >= 2 && line.front() == L'[' && line.back() == L']') {
            std::wstring sec = TrimWide(line.substr(1, line.size() - 2));
            inVersionSection = EqualsInsensitiveAscii(sec, L"Version");
        } else if (inVersionSection && !line.empty()) {
            size_t eq = line.find(L'=');
            if (eq != std::wstring::npos) {
                std::wstring key = TrimWide(line.substr(0, eq));
                if (EqualsInsensitiveAscii(key, L"DriverVer")) {
                    std::wstring val = TrimWide(line.substr(eq + 1));
                    size_t comma = val.find(L',');
                    std::wstring ver = TrimWide(comma == std::wstring::npos ? val : val.substr(comma + 1));
                    if (ParseQuadVersion(ver).valid) {
                        return ver;
                    }
                }
            }
        }
        if (nl == std::wstring::npos) break;
        pos = nl + 1;
    }
    return L"";
}

struct VirtioGpuDeviceInfo {
    std::wstring instanceId;
    std::wstring service;
    std::wstring driverKey;
    std::wstring infPath;
    std::wstring infSection;
    std::wstring driverVersion;
    std::wstring matchingDeviceId;
    uint32_t devNodeStatus = 0;
    uint32_t problemNumber = 0;
    bool hasStatus = false;
};

inline bool IsVioGpu3dBoundDevice(const VirtioGpuDeviceInfo& d) {
    if (!EqualsInsensitiveAscii(d.service, L"VioGpu3D")) return false;
    if (d.infPath.empty() ||
        EqualsInsensitiveAscii(d.infPath, L"display.inf") ||
        EqualsInsensitiveAscii(d.infPath, L"basicdisplay.inf")) {
        return false;
    }
    if (!StartsWithInsensitiveAscii(d.infSection, L"VioGpu3D_Inst")) return false;
    return ParseQuadVersion(d.driverVersion).valid;
}

enum class BindingVerdict {
    Ok,
    NeedsReboot,
    NotBound,
    VersionTooOld,
    UnsignedDriverInTestMode,
    FatalProblemCode,
};

struct DeviceEvalResult {
    BindingVerdict verdict = BindingVerdict::Ok;
    uint32_t problemNumber = 0;
};

inline DeviceEvalResult EvaluateVirtioGpuDevice(const VirtioGpuDeviceInfo& d,
                                                const QuadVersion& targetQuad,
                                                bool testSigningActive) {
    if (!IsVioGpu3dBoundDevice(d)) {
        return {BindingVerdict::NotBound, d.problemNumber};
    }
    QuadVersion boundQuad = ParseQuadVersion(d.driverVersion);
    if (targetQuad.valid && CompareQuadVersion(boundQuad, targetQuad) < 0) {
        return {BindingVerdict::VersionTooOld, d.problemNumber};
    }
    if (d.hasStatus) {
        if (d.problemNumber == kCmProbUnsignedDriver) {
            if (!testSigningActive) {
                return {BindingVerdict::NeedsReboot, d.problemNumber};
            }
            return {BindingVerdict::UnsignedDriverInTestMode, d.problemNumber};
        }
        if (d.problemNumber == kCmProbFailedInstall || d.problemNumber == kCmProbDriverBlocked) {
            return {BindingVerdict::FatalProblemCode, d.problemNumber};
        }
        if ((d.devNodeStatus & kDnNeedRestart) != 0 || d.problemNumber == kCmProbNeedRestart) {
            return {BindingVerdict::NeedsReboot, d.problemNumber};
        }
    }
    return {BindingVerdict::Ok, d.problemNumber};
}

} // namespace vag_driver_verify
