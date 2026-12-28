"""Unit and static checks for Windows Guest Tools installers (InstallTools.bat & Setup.exe)."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
TOOLS_DIR = SOURCE / 'tools' / 'WinGuestTools'
INSTALL_BAT = TOOLS_DIR / 'InstallTools.bat'
INSTALL_TLS_BAT = TOOLS_DIR / 'InstallTLSFix.bat'
README_TXT = TOOLS_DIR / 'README.txt'
SETUP_DIR = TOOLS_DIR / 'Setup'
SETUP_CPP = SETUP_DIR / 'setup.cpp'
SETUP_CMD = SETUP_DIR / 'build-setup.cmd'
AGENT_CPP = SOURCE / 'tools' / 'WinGuestAgent' / 'vag_agent.cpp'
AGENT_CMD = SOURCE / 'tools' / 'WinGuestAgent' / 'build-agent.cmd'
EXPRESS_DIR = SOURCE / 'tools' / 'ExpressInstall'
STAGE_EXPRESS_CMD = EXPRESS_DIR / 'stage-express.cmd'
POST_INSTALL_CMD = EXPRESS_DIR / 'post-install.cmd'
XP_POST_INSTALL_CMD = EXPRESS_DIR / 'xp-post-install.cmd'
VERIFY_HDR = SETUP_DIR / 'driver_verify_logic.h'
INF_X64 = SOURCE / 'vendor' / 'win7-drivers' / 'viogpu3d.inf'
INF_X86 = SOURCE / 'vendor' / 'win7-drivers' / 'viogpu3d_x86.inf'
INF_VISTA_X64 = SOURCE / 'vendor' / 'win7-drivers' / 'viogpu3d_vista.inf'
INF_VISTA_X86 = SOURCE / 'vendor' / 'win7-drivers' / 'viogpu3d_vista_x86.inf'
KMD_PATCH = SOURCE / 'vendor' / 'patches' / 'viogpu-wddm-win7-wddm11.patch'
UMD_PATCH = SOURCE / 'vendor' / 'patches' / 'mesa-triton-win7-ddi.patch'


ZERO_VBS_FORBIDDEN_RE = re.compile(
    r'\.vbs\b|\bcscript\b|\bwscript\b|vbscript|createobject|mshta|jscript|Schedule\.Service|Shell\.Application',
    re.IGNORECASE,
)


class InstallToolsBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bat_text = INSTALL_BAT.read_text(encoding='utf-8')

    def test_zero_vbscript_and_native_agent_cli_helpers(self) -> None:
        # Permanent repo-wide zero-VBScript regression guard across all guest/host tools in Source/tools/.
        tools_root = SOURCE / 'tools'
        hits: list[str] = []
        for path in sorted(tools_root.rglob('*')):
            if not path.is_file():
                continue
            if path.suffix.lower() in ('.exe', '.dll', '.sys', '.cat', '.msi', '.iso', '.img', '.pyc', '.ico', '.png'):
                continue
            try:
                text = path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                m = ZERO_VBS_FORBIDDEN_RE.search(line)
                if m:
                    rel = path.relative_to(SOURCE)
                    # NT5 setup copies this IE8 localization resource, never the script host.
                    if (rel == Path('tools/ntdeploy/nt5.c') and
                            line.strip() == '{"I386/mshta.mui",    "$WIN_NT$.~LS/I386/mshta.mu_"},'):
                        continue
                    hits.append(f'{rel}:{lineno}: matched {m.group(0)!r}: {line.strip()}')
        self.assertEqual(hits, [], 'Forbidden VBScript/WSH references found in Source/tools/:\n' + '\n'.join(hits))

        # Guest batch scripts delegate all formerly-VBScript actions to native vag-agent*.exe CLI helpers.
        tls_text = INSTALL_TLS_BAT.read_text(encoding='utf-8')
        xp_post_text = XP_POST_INSTALL_CMD.read_text(encoding='utf-8')
        for flag in (
            '--elevate',
            '--verify-viogpu3d',
            '--setupapi-tail',
            '--register-logon-task',
            '--register-system-task',
            '--check-kb4474419',
        ):
            self.assertIn(flag, self.bat_text, f'InstallTools.bat must invoke {flag}')
        self.assertIn('--elevate', tls_text)
        self.assertIn('--file-version', tls_text)
        self.assertIn('--resolve-admin-group', xp_post_text)

        # Upgrade-path guard: InstallTLSFix.bat must prefer co-located media/sibling agent BEFORE
        # previously installed Program Files agent (which may predate --elevate / --file-version),
        # and :get_sys_dll_version must fall through to PowerShell/WMIC when agent leaves GSV_VAL unset.
        self.assertLess(
            tls_text.index(r'%ELEV_ROOT%agent\vag-agent.exe'),
            tls_text.index(r'%ELEV_PF%\Virtual Aero Glass\vag-agent.exe'),
            'InstallTLSFix.bat elevation must check co-located media agent before Program Files',
        )
        self.assertLess(
            tls_text.index(r'%ROOT%agent\vag-agent.exe'),
            tls_text.index(r'%NATIVE_PF%\Virtual Aero Glass\vag-agent.exe'),
            'InstallTLSFix.bat must check co-located media agent before Program Files',
        )
        self.assertIn('call :gsv_read_file "%GSV_OUT%" GSV_VAL', tls_text)
        self.assertIn('if defined GSV_VAL goto :gsv_done', tls_text)

        # vag_agent.cpp implements all 8 pre-mutex CLI subcommands reusing driver_verify_logic.h
        # while keeping setupapi.dll, cfgmgr32.dll, and oleaut32.dll dynamically loaded.
        agent_src = AGENT_CPP.read_text(encoding='utf-8')
        self.assertIn('#include "../WinGuestTools/Setup/driver_verify_logic.h"', agent_src)
        for cli_flag in (
            'L"--elevate"',
            'L"--resolve-admin-group"',
            'L"--file-version"',
            'L"--verify-viogpu3d"',
            'L"--setupapi-tail"',
            'L"--register-logon-task"',
            'L"--register-system-task"',
            'L"--check-kb4474419"',
        ):
            self.assertIn(cli_flag, agent_src, f'vag_agent.cpp missing CLI dispatch for {cli_flag}')
        for dyn_dll in ('LoadLibraryW(L"setupapi.dll")', 'LoadLibraryW(L"cfgmgr32.dll")', 'LoadLibraryW(L"oleaut32.dll")'):
            self.assertIn(dyn_dll, agent_src, f'vag_agent.cpp must dynamically load {dyn_dll}')
        self.assertIn('VEN_1AF4&DEV_1050', agent_src)
        self.assertIn('FindStagedVioGpu3dVersionCli', agent_src)

    def test_sysnative_wow64_hygiene(self) -> None:
        self.assertIn(
            'if defined PROCESSOR_ARCHITEW6432 if exist "%SystemRoot%\\Sysnative\\cmd.exe" set "SYSNATIVE=%SystemRoot%\\Sysnative"',
            self.bat_text,
        )
        # Must never probe Sysnative virtual alias directly as a directory
        self.assertNotIn('Sysnative\\"', self.bat_text)

        # Avoid cmd /c quote-stripping & pipe-splitting bugs inside for /f ('...') / (`...`)
        for lineno, line in enumerate(self.bat_text.splitlines(), 1):
            if re.search(r'\bfor\s+/f\b', line, re.IGNORECASE):
                self.assertIsNone(
                    re.search(r"\(\s*'[^']*'\s*\)", line),
                    f'InstallTools.bat:{lineno}: avoid for /f command-execution subshell (use temp file + usebackq): {line!r}',
                )
                self.assertIsNone(
                    re.search(r"\(\s*`[^`]*`\s*\)", line),
                    f'InstallTools.bat:{lineno}: avoid for /f backtick command-execution subshell (use temp file + usebackq): {line!r}',
                )

        bare_tool_pat = re.compile(
            r'^\s*(pnputil|bcdedit|certutil|reg|sc|schtasks|icacls|cscript|shutdown|net|fltmc|taskkill|attrib)(\.exe)?\b',
            re.IGNORECASE,
        )
        for lineno, line in enumerate(self.bat_text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.lower().startswith('rem ') or stripped.startswith('echo '):
                continue
            self.assertIsNone(
                bare_tool_pat.match(line),
                f'InstallTools.bat:{lineno} invokes system binary without %SYSNATIVE%: {line!r}',
            )

    def test_cert_contract_and_no_blind_259_success(self) -> None:
        # Mode 2 chain dirs and Mode 1 fallback
        self.assertIn('cert\\root\\', self.bat_text)
        self.assertIn('cert\\publisher\\', self.bat_text)
        self.assertIn('cert\\ca\\', self.bat_text)
        self.assertIn('call :import_cert_dir "%ROOT%cert\\root" "Root"', self.bat_text)
        self.assertIn('call :import_cert_dir "%ROOT%cert\\ca" "CA"', self.bat_text)
        self.assertIn('call :import_cert_dir "%ROOT%cert\\publisher" "TrustedPublisher"', self.bat_text)
        self.assertIn('call :import_cert_dir "%ROOT%cert" "Root"', self.bat_text)
        self.assertIn('call :import_cert_dir "%ROOT%cert" "TrustedPublisher"', self.bat_text)

        # pnputil 259 must always go through :verify_viogpu3d_driver
        pnp_idx = self.bat_text.index('pnputil.exe" -i -a')
        verify_idx = self.bat_text.index('call :verify_viogpu3d_driver')
        ok_idx = self.bat_text.index('[OK] Verified viogpu3d driver installation')
        self.assertLess(pnp_idx, verify_idx)
        self.assertLess(verify_idx, ok_idx)
        self.assertIn('call :log_setupapi_tail', self.bat_text)

        # /quiet without elevation fails immediately with exit /b 1
        self.assertIn('Administrator privileges are required to run InstallTools.bat in /quiet mode.', self.bat_text)

        # ISO read-only attribute clearing and service stops before replacing vag-agent.exe
        self.assertIn('"%SYSNATIVE%\\sc.exe" stop VAGPreLogonDPI', self.bat_text)
        self.assertIn('"%SYSNATIVE%\\sc.exe" stop VAGGuestAgentService', self.bat_text)
        self.assertIn('"%SYSNATIVE%\\attrib.exe" -R "%AGENT_DIR%\\vag-agent.exe"', self.bat_text)
        self.assertIn('"%SYSNATIVE%\\attrib.exe" -R "%AGENT_DIR%\\InstallTLSFix.bat"', self.bat_text)
        self.assertIn('"%SYSNATIVE%\\attrib.exe" -R "%AGENT_DIR%\\certs\\*"', self.bat_text)

    def test_multi_os_driver_routing_and_dev_harness_contracts(self) -> None:
        # 4-era continuous NT driver routing preserving Win7 zero-regression track
        for expected in (
            r'drivers\viogpu3d\viogpu3d.inf',
            r'drivers\viogpu3d-x86\viogpu3d.inf',
            r'drivers\wddm-win8-%ARCH%\viogpu3d.inf',
            r'drivers\wddm-modern-%ARCH%\viogpu3d.inf',
            r'drivers\xp-%ARCH%\viogpu_xp.inf',
            r'drivers\vista-%ARCH%\viogpu3d.inf',
            '/nodriver',
            '/enable-dev-harness',
            'HAS_BCDEDIT',
            'HAS_PNPUTIL',
            'HAS_ICACLS',
            'HAS_CERTUTIL',
            'InstallHinfSection DefaultInstall 132',
            r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'VAGGuestAgentService',
            r'"%SYSNATIVE%\sc.exe" start VAGGuestAgentService',
        ):
            self.assertIn(expected, self.bat_text)

        # Ensure batch/cmd scripts remain pure ASCII for legacy cmd.exe codepage safety
        for script_path in (INSTALL_BAT, SETUP_CMD, AGENT_CMD):
            raw = script_path.read_bytes()
            non_ascii = [b for b in raw if b >= 0x80]
            self.assertEqual(non_ascii, [], f'{script_path.name} contains non-ASCII bytes')


class SetupCppLogicAndBuildTests(unittest.TestCase):
    def test_setup_cpp_and_build_cmd_contracts(self) -> None:
        cmd_text = SETUP_CMD.read_text(encoding='utf-8')
        self.assertIn('setupapi.lib', cmd_text)
        self.assertIn('cfgmgr32.lib', cmd_text)
        self.assertTrue(cmd_text.rstrip().endswith('exit /b 0'))

        cpp_text = SETUP_CPP.read_text(encoding='utf-8')
        self.assertIn('#include "driver_verify_logic.h"', cpp_text)
        self.assertIn('#pragma comment(lib, "setupapi.lib")', cpp_text)
        self.assertIn('#pragma comment(lib, "cfgmgr32.lib")', cpp_text)
        self.assertIn('L"\\\\Sysnative"', cpp_text)
        self.assertIn('L"\\\\cmd.exe"', cpp_text)
        self.assertIn('viogpu3d.inf_amd64_*', cpp_text)
        self.assertIn('viogpu3d.inf_x86_*', cpp_text)
        self.assertIn('LogSetupApiDevLogTail()', cpp_text)
        self.assertIn('DriverVerX86', cpp_text)
        self.assertIn('L"CA"', cpp_text)
        self.assertIn('L"TrustedPublisher"', cpp_text)
        self.assertIn('StopServiceIfRunning(L"VAGPreLogonDPI")', cpp_text)
        self.assertIn('StopServiceIfRunning(L"VAGGuestAgentService")', cpp_text)
        self.assertIn('CopyFileOverwriteWritable', cpp_text)
        self.assertIn('SetFileAttributesW(dst.c_str(), FILE_ATTRIBUTE_NORMAL)', cpp_text)

    def test_multi_os_setup_and_xp_build_script_contracts(self) -> None:
        cpp_text = SETUP_CPP.read_text(encoding='utf-8')
        for expected in (
            'ResolveDriverInfPath',
            'wddm-win8-x64',
            'wddm-modern-x64',
            'xp-x86',
            'vista-x64',
            'ApplyWellKnownProgramDataAcl',
            'RegisterGuestAgentService',
            'RegisterAgentRunKey',
            'InstallLegacyPnPDisplayDriver',
            'L"/nodriver"',
            'L"/enable-dev-harness"',
        ):
            self.assertIn(expected, cpp_text)

        for script_path, role in ((SETUP_CMD, '--role setup'), (AGENT_CMD, '--role vag_agent')):
            text = script_path.read_text(encoding='utf-8')
            self.assertIn('YY_Thunks_for_WinXP.obj', text)
            self.assertIn('5.01', text)
            self.assertIn('win7_pe_validation.py', text)
            self.assertIn(role, text)
            self.assertIn(':check_forbidden', text)
            self.assertIn('VCRUNTIME', text)
            self.assertIn('api-ms-win-', text)
            self.assertTrue(text.rstrip().endswith('exit /b 0'))

    def test_com2_hello_retry_and_power_resume(self) -> None:
        """Run the actual beacon and both Windows resume handlers with a fake DWORD clock."""
        src = AGENT_CPP.read_text(encoding='ascii')
        self.assertIn('SERVICE_ACCEPT_POWEREVENT', src)
        self.assertRegex(src, r'if \(DispatchIncomingLine\(line\)\)\s*\{\s*g_hostSeenOnCom2.store\(true\)')

        def section(start: str, end: str) -> str:
            pos = src.index(start)
            return src[pos:src.index(end, pos)]

        service = section('if (ctrlCode == SERVICE_CONTROL_POWEREVENT)', 'if (ctrlCode == SERVICE_CONTROL_INTERROGATE)')
        window = section('case WM_POWERBROADCAST:', 'case WM_APP_QUIT_AGENT:')
        init = section('DWORD lastHelloBeacon =', 'while (!g_stopping.load()')
        tick = section('bool hostSeen = g_hostSeenOnCom2.load();', 'bool pollExpressNow =')
        harness = f'''
#include <atomic>
#include <cassert>
#include <cstdint>
#include <initializer_list>
using DWORD = uint32_t;
enum {{ NO_ERROR, TRUE, WM_POWERBROADCAST, SERVICE_CONTROL_POWEREVENT,
       PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND }};
std::atomic<bool> g_hostSeenOnCom2{{false}};
int sends = 0;
void SendHelloAndStatus(bool refresh) {{ assert(!refresh); ++sends; }}
int service(int ctrlCode, int eventType) {{ {service} return -1; }}
int window(int msg, int wParam) {{ switch (msg) {{ {window} default: return -1; }} }}
int main() {{
    DWORD lastStatusCheck = 0xfffff000u;  // first retry crosses GetTickCount rollover
    {init}
    auto advance = [&](DWORD now) {{ {tick} return sentHelloBeacon; }};
    assert(!advance(lastStatusCheck + 4999));
    assert(advance(lastStatusCheck + 5000));
    assert(!advance(lastStatusCheck + 16999));
    assert(advance(lastStatusCheck + 17000));
    DWORD now = lastStatusCheck + 30000;
    for (auto handler : {{service, window}}) {{
        int code = handler == service ? SERVICE_CONTROL_POWEREVENT : WM_POWERBROADCAST;
        for (int resume : {{PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND}}) {{
            g_hostSeenOnCom2.store(true);
            assert(!advance(now));
            handler(code, 999);
            assert(!advance(now + 30000));
            handler(code, resume);
            assert(advance(now + 30001));
            assert(!advance(now + 35000));
            assert(advance(now + 35001));
            assert(!advance(now + 47000));
            assert(advance(now + 47001));
            now += 120000;
        }}
    }}
    assert(sends == 14);
}}
'''
        compiler = shutil.which('clang++') or shutil.which('c++')
        if not compiler:
            self.skipTest('No host C++ compiler available')
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'hello'
            subprocess.run([compiler, '-std=c++17', '-x', 'c++', '-', '-o', str(exe)],
                           input=harness, text=True, check=True)
            subprocess.run([str(exe)], timeout=10, check=True)

    def test_driver_verify_logic_cpp_unit_suite(self) -> None:
        compiler = shutil.which('clang++') or shutil.which('c++')
        if not compiler:
            self.skipTest('No host C++ compiler available')

        harness = r'''
#include <cassert>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include "driver_verify_logic.h"

using namespace vag_driver_verify;

static std::vector<uint8_t> readFile(const char* path) {
    std::ifstream f(path, std::ios::binary);
    assert(f.good());
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

int main(int argc, char** argv) {
    assert(argc == 5);

    // 1. QuadVersion parsing & numeric (not lexicographic!) comparison
    QuadVersion v9 = ParseQuadVersion(L"8.17.1.9");
    QuadVersion v10 = ParseQuadVersion(L"8.17.1.10");
    QuadVersion v58153 = ParseQuadVersion(L"8.17.1.58153");
    QuadVersion v58000 = ParseQuadVersion(L"8.17.1.58000");
    assert(v9.valid && v10.valid && v58153.valid && v58000.valid);
    assert(CompareQuadVersion(v9, v10) < 0);
    assert(CompareQuadVersion(v58000, v58153) < 0);
    assert(CompareQuadVersion(v58153, v58153) == 0);
    assert(!ParseQuadVersion(L"").valid);
    assert(!ParseQuadVersion(L"8.17.1.").valid);
    assert(!ParseQuadVersion(L"8.17.1.2.3").valid);
    assert(!ParseQuadVersion(L"8.17.foo.1").valid);

    // 2. Real repo INF files (Win7 x64/x86 & Vista WDDM 1.0 x64/x86)
    std::wstring verX64 = ParseDriverVersionFromInfText(DecodeInfBytesToWide(readFile(argv[1])));
    std::wstring verX86 = ParseDriverVersionFromInfText(DecodeInfBytesToWide(readFile(argv[2])));
    std::wstring verVistaX64 = ParseDriverVersionFromInfText(DecodeInfBytesToWide(readFile(argv[3])));
    std::wstring verVistaX86 = ParseDriverVersionFromInfText(DecodeInfBytesToWide(readFile(argv[4])));
    assert(ParseQuadVersion(verX64).valid);
    assert(ParseQuadVersion(verX86).valid);
    assert(ParseQuadVersion(verVistaX64).valid);
    assert(ParseQuadVersion(verVistaX86).valid);

    // 3. Synthetic INF with whitespace, inline comments, non-Version section decoy, and UTF-16 LE BOM
    std::string asciiInf =
        "[OtherSection]\r\n"
        "DriverVer = 01/01/2000, 1.0.0.1\r\n"
        "[Version] ; comment\r\n"
        "  DriverVer = 12/17/2026 , 8.17.1.58153 ; trailing comment\r\n";
    std::vector<uint8_t> utf16Inf = {0xFF, 0xFE};
    for (unsigned char c : asciiInf) {
        utf16Inf.push_back(c);
        utf16Inf.push_back(0x00);
    }
    assert(ParseDriverVersionFromInfText(DecodeInfBytesToWide(utf16Inf)) == L"8.17.1.58153");

    // UTF-8 BOM right before [Version]
    std::vector<uint8_t> utf8BomInf = {0xEF, 0xBB, 0xBF};
    std::string bomBody = "[Version]\r\nDriverVer=12/17/2026,8.17.1.58159\r\n";
    utf8BomInf.insert(utf8BomInf.end(), bomBody.begin(), bomBody.end());
    assert(ParseDriverVersionFromInfText(DecodeInfBytesToWide(utf8BomInf)) == L"8.17.1.58159");

    // 4. Issue #21 failure case: PCI\VEN_1AF4&DEV_1050 fell back to inbox display.inf [vga]
    VirtioGpuDeviceInfo vgaFallback;
    vgaFallback.instanceId = L"PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01\\3&13c0b0c5&0&20";
    vgaFallback.service = L"vga";
    vgaFallback.infPath = L"display.inf";
    vgaFallback.infSection = L"vga";
    vgaFallback.driverVersion = L"6.1.7600.16385";
    assert(!IsVioGpu3dBoundDevice(vgaFallback));
    assert(EvaluateVirtioGpuDevice(vgaFallback, v58153, true).verdict == BindingVerdict::NotBound);

    // Also reject BasicDisplay fallback (Win8/10/11)
    VirtioGpuDeviceInfo basicDisp = vgaFallback;
    basicDisp.service = L"BasicDisplay";
    basicDisp.infPath = L"basicdisplay.inf";
    basicDisp.infSection = L"MSBDD_Fallback";
    assert(EvaluateVirtioGpuDevice(basicDisp, v58153, true).verdict == BindingVerdict::NotBound);

    // 5. Failed upgrade case (pnputil=259 while older VioGpu3D stays bound)
    VirtioGpuDeviceInfo oldVio;
    oldVio.instanceId = vgaFallback.instanceId;
    oldVio.service = L"VioGpu3D";
    oldVio.infPath = L"oem2.inf";
    oldVio.infSection = L"VioGpu3D_Inst";
    oldVio.driverVersion = L"8.17.1.58000";
    oldVio.hasStatus = true;
    assert(IsVioGpu3dBoundDevice(oldVio));
    assert(EvaluateVirtioGpuDevice(oldVio, v58153, true).verdict == BindingVerdict::VersionTooOld);

    // 6. Legitimate idempotent reinstall / newer already bound (pnputil=259)
    VirtioGpuDeviceInfo goodVio = oldVio;
    goodVio.driverVersion = L"8.17.1.58153";
    assert(EvaluateVirtioGpuDevice(goodVio, v58153, true).verdict == BindingVerdict::Ok);
    goodVio.driverVersion = L"8.17.1.58200";
    goodVio.infSection = L"VioGpu3D_Inst.NTamd64";
    assert(EvaluateVirtioGpuDevice(goodVio, v58153, true).verdict == BindingVerdict::Ok);

    // 7. Reboot detection: DN_NEED_RESTART (status bit with problem==0) and CM_PROB_NEED_RESTART (14)
    VirtioGpuDeviceInfo needRestartBit = goodVio;
    needRestartBit.devNodeStatus = kDnNeedRestart;
    needRestartBit.problemNumber = 0;
    assert(EvaluateVirtioGpuDevice(needRestartBit, v58153, true).verdict == BindingVerdict::NeedsReboot);

    VirtioGpuDeviceInfo prob14 = goodVio;
    prob14.devNodeStatus = 0;
    prob14.problemNumber = kCmProbNeedRestart;
    assert(EvaluateVirtioGpuDevice(prob14, v58153, true).verdict == BindingVerdict::NeedsReboot);

    // 8. Code 52 (CM_PROB_UNSIGNED_DRIVER): expected pre-reboot when TestMode OFF, FATAL when TestMode ON
    //    MUST take precedence even when DN_NEED_RESTART is simultaneously set!
    VirtioGpuDeviceInfo prob52 = goodVio;
    prob52.devNodeStatus = 0;
    prob52.problemNumber = kCmProbUnsignedDriver;
    assert(EvaluateVirtioGpuDevice(prob52, v58153, false).verdict == BindingVerdict::NeedsReboot);
    assert(EvaluateVirtioGpuDevice(prob52, v58153, true).verdict == BindingVerdict::UnsignedDriverInTestMode);

    VirtioGpuDeviceInfo prob52WithRestart = prob52;
    prob52WithRestart.devNodeStatus = kDnNeedRestart;
    assert(EvaluateVirtioGpuDevice(prob52WithRestart, v58153, true).verdict == BindingVerdict::UnsignedDriverInTestMode);
    assert(EvaluateVirtioGpuDevice(prob52WithRestart, v58153, false).verdict == BindingVerdict::NeedsReboot);

    // 9. Fatal problem codes 28 & 48 MUST also beat DN_NEED_RESTART
    VirtioGpuDeviceInfo prob28 = goodVio;
    prob28.devNodeStatus = kDnNeedRestart;
    prob28.problemNumber = kCmProbFailedInstall;
    assert(EvaluateVirtioGpuDevice(prob28, v58153, true).verdict == BindingVerdict::FatalProblemCode);

    VirtioGpuDeviceInfo prob48 = goodVio;
    prob48.devNodeStatus = kDnNeedRestart;
    prob48.problemNumber = kCmProbDriverBlocked;
    assert(EvaluateVirtioGpuDevice(prob48, v58153, false).verdict == BindingVerdict::FatalProblemCode);
    assert(EvaluateVirtioGpuDevice(prob48, v58153, true).verdict == BindingVerdict::FatalProblemCode);

    return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='vag-installer-test-') as tmp:
            src = Path(tmp) / 'test_verify.cpp'
            exe = Path(tmp) / 'test_verify'
            src.write_text(harness, encoding='utf-8')
            subprocess.run(
                [compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                 '-I', str(SETUP_DIR), str(src), '-o', str(exe)],
                check=True,
            )
            subprocess.run(
                [str(exe), str(INF_X64), str(INF_X86), str(INF_VISTA_X64), str(INF_VISTA_X86)],
                check=True,
                timeout=15,
            )

    def test_setup_cpp_mingw_cross_compile_and_win7_imports(self) -> None:
        mingw = shutil.which('i686-w64-mingw32-g++')
        objdump = shutil.which('i686-w64-mingw32-objdump')
        if not mingw or not objdump:
            self.skipTest('i686-w64-mingw32 toolchain not installed')

        with tempfile.TemporaryDirectory(prefix='vag-setup-mingw-') as tmp:
            out_exe = Path(tmp) / 'Setup.exe'
            proc = subprocess.run(
                [
                    mingw, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Wno-unknown-pragmas',
                    '-DUNICODE', '-D_UNICODE', '-D_WIN32_WINNT=0x0600',
                    '-mwindows', '-municode', '-static',
                    str(SETUP_CPP), '-o', str(out_exe),
                    '-luser32', '-lgdi32', '-lcomctl32', '-lshell32', '-ladvapi32',
                    '-lole32', '-loleaut32', '-ltaskschd', '-luuid', '-lcrypt32',
                    '-lversion', '-lshlwapi', '-lsetupapi', '-lcfgmgr32',
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            # Ensure zero unused-function or new warnings in driver_verify_logic.h
            self.assertNotIn('driver_verify_logic.h', proc.stderr)
            self.assertNotIn('-Wunused-function', proc.stderr)

            imports = subprocess.check_output([objdump, '-p', str(out_exe)], text=True)
            for sym in (
                'SetupDiGetClassDevsW',
                'SetupDiEnumDeviceInfo',
                'SetupDiGetDeviceInstanceIdW',
                'SetupDiGetDeviceRegistryPropertyW',
                'SetupDiDestroyDeviceInfoList',
                'CM_Get_DevNode_Status',
                'SetNamedSecurityInfoW',
            ):
                self.assertIn(sym, imports)
            for forbidden in (
                'GetTickCount64',
                'InitOnceExecuteOnce',
                'AcquireSRWLockExclusive',
                'SetProcessDPIAware',
            ):
                self.assertNotIn(forbidden, imports)

    def test_install_tools_virtiofs_winfsp_and_updates_contracts(self) -> None:
        text = INSTALL_BAT.read_text(encoding='ascii')
        self.assertIn(r'drivers\viofs-win7-%ARCH%\viofs.inf', text)
        self.assertIn(r'drivers\viofs-modern-%ARCH%\viofs.inf', text)
        self.assertIn(r'tools\virtiofs-%ARCH%\virtiofs.exe', text)
        self.assertIn(r'"%SYSNATIVE%\msiexec.exe" /i "%VF_MSI%" /qn /norestart', text)
        # Never install WinFsp Developer/SDK features (Level=1000) into user VMs.
        self.assertNotIn('INSTALLLEVEL=1000', text)
        self.assertIn('VirtioFsSvc', text)
        self.assertNotIn('depend= WinFsp.Launcher', text)
        self.assertIn('VAGInstallUpdates', text)
        self.assertIn('--install-updates', text)
        # Win7 SP1 KB4474419-v3 gate delegates to native vag-agent*.exe --check-kb4474419,
        # which requires CBS CurrentState=0x70 (112) + ci.dll >= 6.1.7601.24158 and
        # wintrust.dll >= 6.1.7601.24382 (official VS_FIXEDFILEINFO).
        self.assertIn('"%AGENT_HELPER%" --check-kb4474419', text)
        agent_src = AGENT_CPP.read_text(encoding='utf-8')
        self.assertIn('state == 0x70u', agent_src)
        self.assertIn('24158', agent_src)
        self.assertIn('24382', agent_src)
        self.assertNotIn('24499', agent_src)

    def test_setup_cpp_and_readme_virtiofs_and_winfsp_floss_contracts(self) -> None:
        cpp = SETUP_CPP.read_text(encoding='utf-8')
        readme = README_TXT.read_text(encoding='utf-8')
        floss_notice = 'WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos'
        floss_url = 'https://github.com/winfsp/winfsp'
        self.assertIn(floss_notice, cpp)
        self.assertIn(floss_url, cpp)
        self.assertIn(floss_notice, readme)
        self.assertIn(floss_url, readme)
        self.assertIn(r'\\drivers\\viofs-win7-x64\\viofs.inf', cpp)
        self.assertIn(r'\\drivers\\viofs-modern-x64\\viofs.inf', cpp)
        self.assertIn('msiexec.exe', cpp)
        self.assertIn('/qn /norestart', cpp)
        self.assertNotIn('INSTALLLEVEL=1000', cpp)
        self.assertIn('VirtioFsSvc', cpp)
        self.assertIn('VAGInstallUpdates', cpp)
        self.assertIn('--install-updates', cpp)
        self.assertIn('state == 0x70u', cpp)
        self.assertIn('24158', cpp)
        self.assertIn('24382', cpp)
        self.assertNotIn('24499', cpp)

    def test_express_install_two_phase_updates_state_machine(self) -> None:
        stage_raw = STAGE_EXPRESS_CMD.read_bytes()
        post_raw = POST_INSTALL_CMD.read_bytes()
        for label, raw in (('stage-express.cmd', stage_raw), ('post-install.cmd', post_raw)):
            self.assertTrue(all(b < 128 for b in raw), f'{label} must remain pure ASCII')
            lf_only = raw.count(b'\n') - raw.count(b'\r\n')
            self.assertEqual(lf_only, 0, f'{label} must use CRLF line endings')

        stage_txt = stage_raw.decode('ascii')
        self.assertIn(r'%MEDIA%\updates', stage_txt)
        self.assertIn(r'%VAG_ROOT%\updates', stage_txt)

        post_txt = post_raw.decode('ascii')
        self.assertIn('express-state.cfg', post_txt)
        self.assertIn('MAX_REBOOTS=3', post_txt)
        # OS-reaped file lock (never wedges across crash/hard-reboot during Phase 1 DISM).
        self.assertIn('9>>"%LOCK_FILE%"', post_txt)
        self.assertNotIn('mkdir "%LOCK_DIR%"', post_txt)
        self.assertIn(r'"%SYSNATIVE%\expand.exe" -F:Windows*.cab', post_txt)
        self.assertIn('WSUSSCAN.cab', post_txt)
        self.assertIn(r'"%SYSNATIVE%\dism.exe" /Online /Add-Package', post_txt)
        self.assertIn(r'drivers\viofs-win7-%RUNTIME_ARCH%\viofs.inf', post_txt)
        self.assertIn(r'drivers\wddm-win8-%RUNTIME_ARCH%\viogpu3d.inf', post_txt)
        self.assertIn(r'drivers\wddm-modern-%RUNTIME_ARCH%\viogpu3d.inf', post_txt)
        # Vista SP2 (6002) offline updates (pkgmgr.exe, no dism.exe) + WDDM 1.0 routing + reg.exe compat.
        self.assertIn('if %NT_BUILD_NUM% EQU 6002 set "IS_OFFLINE_UPDATES_OS=1"', post_txt)
        self.assertIn(r'start "" /wait "%SYSNATIVE%\pkgmgr.exe" /ip /m:"%%~fC" /quiet /norestart', post_txt)
        self.assertIn(r'drivers\vista-%RUNTIME_ARCH%\viogpu3d.inf', post_txt)
        self.assertIn('IS_VISTA_WDDM=1', post_txt)
        self.assertIn('if %NT_BUILD_NUM% GEQ 7000 if /I "%RUNTIME_ARCH%"=="x64" set "P_REG64=/reg:64"', post_txt)
        self.assertNotIn('/reg:32', post_txt, 'Vista reg.exe rejects /reg:32; write Wow6432Node instead')

        install_txt = INSTALL_BAT.read_text(encoding='ascii')
        self.assertIn('if %WIN_MAJOR_DEC% EQU 6 if %WIN_MINOR_DEC% GEQ 1 if /I "%ARCH%"=="x64" set "REG64_FLAG=/reg:64"', install_txt)
        self.assertNotIn('/reg:32', install_txt)

        # Vista WDDM 1.0 INF templates contract (pure NT 6.0 WDDM 1.0 FeatureScore=F9).
        vista64 = INF_VISTA_X64.read_text(encoding='ascii')
        vista86 = INF_VISTA_X86.read_text(encoding='ascii')
        for label, txt, sec in (
            ('viogpu3d_vista.inf', vista64, 'NTamd64.6.0'),
            ('viogpu3d_vista_x86.inf', vista86, 'NTx86.6.0'),
        ):
            self.assertIn(sec, txt, f'{label} missing {sec}')
            self.assertIn('VioGpu3D_Inst', txt, f'{label} missing VioGpu3D_Inst')
            self.assertIn('FeatureScore=F9', txt, f'{label} missing WDDM 1.0 FeatureScore=F9')
            self.assertIn('UserModeDriverName', txt, f'{label} missing UserModeDriverName')
            self.assertNotIn('NTamd64.6.1', txt, f'{label} must target NT 6.0, not 6.1')
            self.assertNotIn('NTx86.6.1', txt, f'{label} must target NT 6.0, not 6.1')
        self.assertIn('UserModeDriverNameWow', vista64)

        # Vista P0-A KMD regression guard: Vista dxgkrnl SaveInitialVidPnTopologyAsLkg
        # explicitly compares against STATUS_GRAPHICS_NO_RECOMMENDED_VIDPN_TOPOLOGY (0xC01E031A);
        # returning STATUS_GRAPHICS_NO_RECOMMENDED_FUNCTIONAL_VIDPN (0xC01E0323) causes Code 43.
        kmd_raw = KMD_PATCH.read_bytes()
        self.assertEqual(kmd_raw.count(b'\r'), 0, 'viogpu-wddm-win7-wddm11.patch must use LF-only line endings')
        kmd_txt = kmd_raw.decode('utf-8')
        rec_idx = kmd_txt.index('VioGpuVidPN::RecommendVidPnTopology')
        rec_window = kmd_txt[rec_idx:rec_idx + 1200]
        self.assertIn('+    return STATUS_GRAPHICS_NO_RECOMMENDED_VIDPN_TOPOLOGY;', rec_window)
        self.assertIn('-    return STATUS_GRAPHICS_NO_RECOMMENDED_FUNCTIONAL_VIDPN;', rec_window)
        # Vista/Win7 DWM-OFF legacy D3D8/D3D9 regression guard: SHAREDPRIMARYSURFACE must set
        # VIRGL_BIND_SHARED so virglrenderer allocates exportable SHM (vrend_resource_metal_init)
        # and OpenResource(SHAREDPRIMARYSURFACE) succeeds across Neptune contexts when DWM is off.
        sp_idx = kmd_txt.index('allocationExchange->Options3D.format = ColorFormat(surfaceData->Format);')
        sp_window = kmd_txt[sp_idx:sp_idx + 600]
        self.assertIn('+                allocationExchange->Options3D.bind |= VIRGL_BIND_SHARED;', sp_window)

        # Vista P0-C UMD regression guard: Vista Dwm.exe (D3D9Ex) creates flipping primary swapchains
        # with SurfCount >= 2 (res->arraySize >= 2). tr9_CreateResource must give res->pResource the
        # full array/mip/MSAA shape (never hardcode td.ArraySize = 1) and export a 1-slice linear-export
        # pPresentCompanion, and tr9_Present must copy pData->SrcSubResourceIndex (not hardcoded 0).
        umd_raw = UMD_PATCH.read_bytes()
        self.assertEqual(umd_raw.count(b'\r'), 0, 'mesa-triton-win7-ddi.patch must use LF-only line endings')
        umd_txt = umd_raw.decode('utf-8')
        self.assertIn('+static void tr9_sync_present_companion(', umd_txt)
        pri_idx = umd_txt.index('+    } else if (res->isPrimary) {')
        pri_window = umd_txt[pri_idx:pri_idx + 3000]
        self.assertIn('BOOL directPrimary = (res->mipLevels == 1 && res->arraySize == 1 && res->sampleCount <= 1);', pri_window)
        self.assertIn('td.ArraySize = res->arraySize;', pri_window)
        self.assertIn('res->pPresentCompanion = (ID3D11Resource *)comp;', pri_window)
        pres_idx = umd_txt.index('+static HRESULT APIENTRY tr9_Present(')
        pres_window = umd_txt[pres_idx:pres_idx + 1800]
        self.assertIn('pData->SrcSubResourceIndex < src->subresCount', pres_window)
        self.assertIn('tr9_sync_present_companion(dev, src, srcSub);', pres_window)

        # Vista P0-B pnputil & DriverStore regression guards (InstallTools.bat + Setup/setup.cpp).
        # Vista pnputil.exe (6.0.6002) returns exit code 1 for ERROR_NO_MORE_ITEMS (0x103) when already
        # installed; both installers must allow rc=1 ONLY on NT 6.0 into strict fail-closed verification
        # and support Vista's DriverStore viogpu3d.inf_<hash> layout (no _amd64_/_x86_ infix).
        self.assertIn('if "%WIN_VER%"=="6.0" if "%PNPRC%"=="1" set "PNPUTIL_OK=1"', install_txt)
        self.assertIn('"%AGENT_HELPER%" --verify-viogpu3d "%V_INF%" "%V_ARCH%" "%V_TESTSIGN%" "%V_PNPRC%" "%V_OUT%"', install_txt)
        agent_src = AGENT_CPP.read_text(encoding='utf-8')
        cli_find_start = agent_src.index('std::wstring FindStagedVioGpu3dVersionCli(')
        cli_find_end = agent_src.index('\n}\n', cli_find_start)
        cli_find_body = agent_src[cli_find_start:cli_find_end]
        self.assertIn('L"\\\\viogpu3d.inf_*"', cli_find_body)
        self.assertIn('oppositeArch', cli_find_body)
        setup_src = SETUP_CPP.read_text(encoding='utf-8')
        self.assertIn('const bool isVistaPnputilAlreadyInstalled = (nt.major == 6 && nt.minor == 0 && rc == 1);', setup_src)
        self.assertIn('!isVistaPnputilAlreadyInstalled', setup_src)
        find_start = setup_src.index('std::wstring FindStagedVioGpu3dVersion(')
        find_end = setup_src.index('\n}\n', find_start)
        find_body = setup_src[find_start:find_end]
        self.assertIn('L"\\\\viogpu3d.inf_*"', find_body)
        self.assertIn('oppositeArch', find_body)

        # Critical bugfix guard: VAGExpressPostInstall MUST NOT be deleted before express-complete.txt is written!
        complete_idx = post_txt.index('express-complete.txt')
        # Find the write to express-complete.txt ("> \"%VAG_ROOT%\\express-complete.txt\"")
        write_complete_idx = post_txt.index(r'> "%VAG_ROOT%\express-complete.txt"')
        self.assertGreater(write_complete_idx, complete_idx)
        del_matches = [m.start() for m in re.finditer(r'schtasks(?:\.exe)?"?\s+/Delete\s+/TN\s+"VAGExpressPostInstall"', post_txt, re.IGNORECASE)]
        self.assertTrue(del_matches, 'Expected schtasks /Delete /TN "VAGExpressPostInstall" in post-install.cmd')
        for pos in del_matches:
            self.assertGreater(
                pos,
                write_complete_idx,
                'VAGExpressPostInstall must only be deleted AFTER writing express-complete.txt',
            )

    def test_vag_agent_virtiofs_and_offline_updates_contracts(self) -> None:
        src = AGENT_CPP.read_text(encoding='utf-8')
        for token in (
            'state == 0x70u',
            'ci.dll',
            'wintrust.dll',
            '24158',
            '24382',
            'VAGVirtioFsControl',
            'QUERY_STATE',
            'SYNC_SHARES',
            'virtioFsState',
            'virtioFsReason',
            'virtioFsShareCount',
            'sharedFolderTransport',
            'kb4474419Present',
            'kb4490628Present',
            'kb3140245Present',
            'guestUpdatesPending',
            'virtiofs-shares-updated',
            'virtiofs-shares-updated-result',
            'SHCNE_DRIVEADD',
            'SHCNE_DRIVEREMOVED',
            'SHCNE_UPDATEDIR',
            'CSIDL_DRIVES',
            'DRIVE_REMOTE',
            'install-updates',
            'install-updates-result',
            '--install-updates',
            'VAGInstallUpdates',
            'VAG_UPDATES.TAG',
            'WSUSSCAN.cab',
            'expand.exe',
            'dism.exe',
            'pkgmgr.exe',
            '/ip /m:',
            'kb4019276Present',
            'schannel.dll',
            '24088',
            '0x800F081E',
            '0x800F0823',
        ):
            self.assertIn(token, src, f'Missing expected M-FS-3 contract token in vag_agent.cpp: {token}')
        self.assertNotIn('24499', src, 'Stale 24499 KB4474419 floor rejects real Microsoft KB4474419-v3')
        # Small Fix #1: ReadInstalledDisplayDriverVersion must resolve live bound display adapter
        # via SetupAPI + CfgMgr32 -> Services\*\Enum -> highest quad fallback (never hardcoded \0000).
        drv_start = src.index('std::string ReadInstalledDisplayDriverVersion() {')
        drv_end = src.index('\n}\n', drv_start)
        drv_body = src[drv_start:drv_end]
        for token in (
            'SetupDiGetClassDevsW',
            'CM_Get_DevNode_Status',
            'SetupDiGetDeviceRegistryPropertyW',
            'VioGpu3D',
            'RegEnumKeyExW',
        ):
            self.assertIn(token, drv_body, f'ReadInstalledDisplayDriverVersion missing {token}')
        self.assertNotIn('0000"', drv_body, 'ReadInstalledDisplayDriverVersion must not hardcode subkey 0000')
        # Setup.exe must also check schannel.dll >= 6.0.6002.24088 for KB4019276 (winhttp.dll stays 18005).
        setup_src = SETUP_CPP.read_text(encoding='utf-8')
        kb401_start = setup_src.index('bool IsKB4019276Present()')
        kb401_end = setup_src.index('\n}\n', kb401_start)
        self.assertIn('L"schannel.dll"', setup_src[kb401_start:kb401_end])
        self.assertIn('24088', setup_src[kb401_start:kb401_end])
        # Verify HandleVirtioFsSharesUpdatedWorker syncs VirtIO-FS BEFORE conditionally clearing WebDAV Z:.
        fn_start = src.index('void HandleVirtioFsSharesUpdatedWorker(')
        fn_end = src.index('\n}\n', fn_start)
        fn_body = src[fn_start:fn_end]
        sync_idx = fn_body.index('QueryVirtioFsStatus(/*syncFirst=*/true')
        clear_idx = fn_body.index('ClearStaleWebDavZDrive()')
        self.assertGreater(clear_idx, sync_idx, 'ClearStaleWebDavZDrive must run AFTER QueryVirtioFsStatus succeeds')
        # Verify RunInstallUpdatesElevated polls FindVagUpdatesCdRoot() for hot-plug CD arrival
        # and does not overwrite resultPath/donePath on ERROR_ALREADY_EXISTS.
        upd_start = src.index('bool RunInstallUpdatesElevated()')
        upd_end = src.index('void HandleInstallUpdatesWorker(', upd_start)
        upd_body = src[upd_start:upd_end]
        self.assertRegex(upd_body, r'for\s*\([^)]*poll[^)]*\)\s*\{[^}]*FindVagUpdatesCdRoot\(\)')
        already_idx = upd_body.index('ERROR_ALREADY_EXISTS')
        already_block = upd_body[already_idx:already_idx + 220]
        self.assertNotIn('writeResult(', already_block)
        # Verify HandleInstallUpdatesWorker waits on donePath and uses GetNativeSystem32Path(L"schtasks.exe").
        wrk_start = src.index('void HandleInstallUpdatesWorker(')
        wrk_end = src.index('// ---------------- Host JSON message dispatch', wrk_start)
        wrk_body = src[wrk_start:wrk_end]
        self.assertIn('GetNativeSystem32Path(L"schtasks.exe")', wrk_body)
        self.assertIn('donePath.c_str()', wrk_body)
        self.assertNotIn('resultPath.c_str()) != INVALID_FILE_ATTRIBUTES', wrk_body)

    def test_multilingual_shared_volume_label_contracts(self) -> None:
        patch_path = SOURCE / 'vendor' / 'patches' / 'kvm-guest-drivers-viofs-win7.patch'
        patch_raw = patch_path.read_bytes()
        self.assertTrue(all(b < 128 for b in patch_raw), 'viofs patch must stay 100% pure ASCII')
        patch_txt = patch_raw.decode('ascii')

        for token in (
            'ResolveLocalizedVolumeLabel',
            'RefreshVolumeLabel',
            'VolumeLabelLock',
            'VirtioFsSvc\\\\Parameters',
            'WTSGetActiveConsoleSessionId',
            'WTSQueryUserToken',
            'wtsapi32.dll',
            'ImpersonateLoggedOnUser',
            'RegOpenCurrentUser',
            'RevertToSelf',
            'PreferredUILanguages',
            'PreferredUILanguagesPending',
            'GetSystemDefaultUILanguage',
            r'L"Mac \x5171\x4EAB\x6587\x4EF6\x5939"',
            r'L"Mac \x5171\x4EAB\x8CC7\x6599\x593E"',
            r'L"Mac \x5171\x6709\x30D5\x30A9\x30EB\x30C0"',
            r'L"Mac \xACF5\xC720 \xD3F4\xB354"',
            'L"Mac-Freigaben"',
            'L"Partages Mac"',
            'L"Archivos de Mac"',
            'L"Pastas do Mac"',
            'L"Condivisioni Mac"',
            r'L"\x041E\x0431\x0449\x0438\x0435 \x043F\x0430\x043F\x043A\x0438 Mac"',
            'L"Mac Shared Folders"',
        ):
            self.assertIn(token, patch_txt, f'Missing localized volume label contract in viofs patch: {token}')

        agent_raw = AGENT_CPP.read_bytes()
        self.assertTrue(all(b < 128 for b in agent_raw), 'vag_agent.cpp must stay 100% pure ASCII')
        agent_txt = agent_raw.decode('ascii')
        for token in (
            'ResolveLocalizedWebDavLabel',
            'ApplyWebDavLocalizedDriveLabel',
            'MountPoints2',
            '_LabelFromReg',
            'SHCNE_UPDATEITEM',
            r'L"Mac \x5171\x4EAB\x6587\x4EF6\x5939"',
            'L"Mac Shared Folders"',
        ):
            self.assertIn(token, agent_txt, f'Missing localized label contract in vag_agent.cpp: {token}')

    def test_all_source_tools_batch_scripts_safe_expansion_and_guarded_delete(self) -> None:
        """Permanent static linter over every .bat/.cmd under Source/tools/.

        Prevents the catastrophic cmd.exe parse-time bug where a variable set inside a
        parenthesized `( ... )` block is expanded via `%VAR%` inside the same block
        (evaluating to empty `""`, turning `del /f /q "%VAR%"` into `del /f /q ""`
        which wipes C:\\Windows\\System32\\* when run elevated from System32!).
        """
        tools_root = SOURCE / 'tools'
        batch_files = sorted(list(tools_root.rglob('*.bat')) + list(tools_root.rglob('*.cmd')))
        self.assertTrue(batch_files, 'Expected at least one .bat/.cmd under Source/tools/')

        # Also assert InstallTools.bat delegates viofs.inf install to a flat subroutine.
        install_txt = INSTALL_BAT.read_text(encoding='ascii')
        self.assertIn('call :install_viofs_driver', install_txt)
        self.assertIn(':install_viofs_driver', install_txt)

        violations: list[str] = []
        for path in batch_files:
            rel = path.relative_to(SOURCE).as_posix()
            lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
            depth = 0
            block_sets: list[set[str]] = []
            for lineno, raw in enumerate(lines, 1):
                s = raw.strip()
                if not s or s.lower().startswith('rem ') or s.lower() == 'rem' or s.startswith('::'):
                    continue
                is_echo = bool(re.match(r'^(?:>{1,2}\s*"?[^\s"]+"?\s+)?echo\b', s, re.IGNORECASE))

                # Rule 1: Never expand %VAR% (or %ERRORLEVEL%) in a paren block where VAR was set.
                if depth > 0 and not is_echo:
                    used_pct = {m.upper() for m in re.findall(r'%([A-Za-z_][A-Za-z0-9_]*)%', s)}
                    all_block_vars = set().union(*block_sets) if block_sets else set()
                    overlap = sorted(used_pct & all_block_vars)
                    if overlap:
                        violations.append(
                            f'{rel}:{lineno}: %VAR% expanded in same parenthesized block where set: {overlap} -> {s}'
                        )
                    if 'ERRORLEVEL' in used_pct:
                        violations.append(
                            f'{rel}:{lineno}: %ERRORLEVEL% expanded inside parenthesized block -> {s}'
                        )

                # Rule 2: Every del/erase/rd/rmdir referencing a variable MUST be guarded by `if defined VAR if exist`.
                if not is_echo:
                    m_del = re.search(r'\b(?:del|erase|rd|rmdir)\b(.*)$', s, re.IGNORECASE)
                    if m_del:
                        prefix = s[:m_del.start()]
                        tail = m_del.group(1)
                        # Strip trailing redirections (`>nul 2>&1`) so we only inspect delete targets.
                        tail_targets = re.split(r'[<>|&]', tail, maxsplit=1)[0]
                        target_vars = re.findall(r'[%!]([A-Za-z_][A-Za-z0-9_]*)[%!]', tail_targets)
                        for var in target_vars:
                            has_defined = re.search(rf'\bif\s+defined\s+{re.escape(var)}\b', prefix, re.IGNORECASE)
                            has_exist = re.search(r'\bif\s+exist\s+"[^"]*"', prefix, re.IGNORECASE)
                            if not (has_defined and has_exist):
                                violations.append(
                                    f'{rel}:{lineno}: unguarded delete on variable {var!r} '
                                    f'(must require `if defined {var} if exist "..."`) -> {s}'
                                )

                if depth > 0 and not is_echo:
                    m_set = re.search(r'\bset(?:\s+/a|\s+/p)?\s+"?([A-Za-z_][A-Za-z0-9_]*)=', s, re.IGNORECASE)
                    if m_set:
                        block_sets[-1].add(m_set.group(1).upper())

                if not is_echo:
                    in_q = False
                    i = 0
                    while i < len(s):
                        c = s[i]
                        if c == '^' and not in_q:
                            i += 2
                            continue
                        if c == '"':
                            in_q = not in_q
                        elif not in_q:
                            if c == '(':
                                depth += 1
                                block_sets.append(set())
                            elif c == ')' and depth > 0:
                                depth -= 1
                                block_sets.pop()
                        i += 1

        self.assertEqual(violations, [], 'Batch script safety violations found:\n' + '\n'.join(violations))

    def test_vag_agent_express_telemetry_aero_and_finalize_contracts(self) -> None:
        src = AGENT_CPP.read_text(encoding='ascii')
        self.assertIn('static constexpr const char* kAgentVersion = "2.2";', src)

        # CLI helper dispatch modes (must run before single-instance mutex in wWinMain).
        for flag in (
            'L"--report-express-phase"',
            'L"--run-aero-setup-from-system"',
            'L"--run-aero-setup"',
            'L"--check-oobe-ready"',
            'L"--launch-interactive-agent"',
            'L"--finalize-express"',
        ):
            self.assertIn(flag, src, f'Missing CLI mode {flag} in vag_agent.cpp')

        # P0-2: Cross-session sync event uses CreateCrossSessionSyncSd and non-purging COM2 one-shot write.
        self.assertIn('L"Global\\\\VAGExpressProgressEvent"', src)
        evt_start = src.index('HANDLE CreateOrOpenGlobalExpressProgressEvent(')
        evt_end = src.index('\n}\n', evt_start)
        self.assertIn(
            'CreateCrossSessionSyncSd(L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;AU)")',
            src[evt_start:evt_end],
        )

        oneshot_start = src.index('HANDLE OpenCom2ForOneShotWrite()')
        oneshot_end = src.index('\n}\n', oneshot_start)
        oneshot_body = src[oneshot_start:oneshot_end]
        self.assertNotIn('PurgeComm', oneshot_body, 'OpenCom2ForOneShotWrite must NEVER call PurgeComm')
        self.assertIn('WriteTotalTimeoutConstant = 1000', oneshot_body)

        # #785 P2: ReleaseMutex strictly guarded on WAIT_OBJECT_0 || WAIT_ABANDONED.
        try_start = src.index('bool TryWriteOneShotCom2Line(')
        try_end = src.index('\n}\n', try_start)
        try_body = src[try_start:try_end]
        self.assertIn('OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kGlobalInteractiveMutexName)', try_body)
        self.assertIn('WaitForSingleObject(hMutex, 0)', try_body)
        self.assertIn('if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED)', try_body)
        self.assertIn('ReleaseMutex(hMutex);', try_body)

        # Resident Com2TransportLoop watches Global\VAGExpressProgressEvent + 2s mtime fallback poll.
        loop_start = src.index('void Com2TransportLoop() {')
        loop_end = src.index('\n}\n', loop_start)
        loop_body = src[loop_start:loop_end]
        self.assertIn('CreateOrOpenGlobalExpressProgressEvent(false)', loop_body)
        self.assertIn('now - lastExpressPoll >= 2000', loop_body)
        self.assertIn('ftLastWriteTime', loop_body)

        # All 11 Express/Aero/Desktop telemetry fields emitted in BOTH hello and status.
        for field in (
            r'\"expressTelemetry\":true',
            r'\"expressPhase\":',
            r'\"expressDetail\":',
            r'\"expressStep\":',
            r'\"expressTotalSteps\":',
            r'\"expressComplete\":',
            r'\"expressError\":',
            r'\"aeroSupported\":',
            r'\"aeroEnabled\":',
            r'\"aeroStatus\":',
            r'\"desktopReady\":',
        ):
            self.assertIn(field, src, f'Missing telemetry JSON field {field}')
        self.assertEqual(src.count('AppendExpressStatusJsonFields('), 3)  # 1 def + BuildStatusJson + SendHelloAndStatus

        # P0-3: Dynamic loading ONLY for wtsapi32/dwmapi/userenv/GetProductInfo/WTSGetActiveConsoleSessionId.
        for forbidden_lib in ('wtsapi32.lib', 'dwmapi.lib', 'userenv.lib'):
            self.assertNotIn(forbidden_lib, src.lower(), f'Must never statically link {forbidden_lib}')
        for dyn_sym in (
            '"WTSQueryUserToken"',
            '"WTSQuerySessionInformationW"',
            '"WTSFreeMemory"',
            '"GetProductInfo"',
            '"WTSGetActiveConsoleSessionId"',
            '"ProcessIdToSessionId"',
            '"DwmIsCompositionEnabled"',
            '"DwmEnableComposition"',
            '"CreateEnvironmentBlock"',
            '"DestroyEnvironmentBlock"',
        ):
            self.assertIn(dyn_sym, src, f'Expected dynamic GetProcAddress lookup for {dyn_sym}')

        # Aero setup: TokenLinkedToken elevation, Themes+UxSms, 300s winsat formal, NO CompositionPolicy hack.
        self.assertIn('TokenElevationTypeLimited', src)
        self.assertIn('TokenLinkedToken', src)
        self.assertIn('L"winsta0\\\\default"', src)
        self.assertIn('EnsureServiceRunning(L"Themes"', src)
        self.assertIn('EnsureServiceRunning(L"UxSms"', src)
        self.assertIn('RunWinSatFormalWithTimeout(300000u', src)
        self.assertNotIn('CompositionPolicy', src, 'Must never use CompositionPolicy=2 hack')

        # P0-3 / P1-4: Safe LSA migration or nullptr deletion + Panther/Sysprep unattend.xml scrub.
        lsa_start = src.index('bool StoreOrDeleteLsaDefaultPassword(')
        lsa_end = src.index('\n}\n', lsa_start)
        lsa_body = src[lsa_start:lsa_end]
        self.assertIn('LsaOpenPolicy(', lsa_body)
        self.assertIn('LsaStorePrivateData(hPolicy, &keyName, nullptr)', lsa_body)
        self.assertIn('0xC0000034L', lsa_body)
        self.assertIn('SecureZeroMemory(', lsa_body)

        # #870 P0 Win10 defaultuser0 / OOBE guard + #830 P2 aeroStatus order + #864 P2 shutdown defer.
        oobe_start = src.index('bool IsWindowsOobeOrSetupActive(')
        oobe_end = src.index('\n}\n', oobe_start)
        oobe_body = src[oobe_start:oobe_end]
        for token in ('SystemSetupInProgress', 'OOBEInProgress', 'DefaultUserName', 'IsDefaultUserOobeAccountName', 'VAG_USERNAME'):
            self.assertIn(token, oobe_body, f'IsWindowsOobeOrSetupActive missing {token}')
        snap_start = src.index('ExpressProgressSnapshot ReadExpressProgressSnapshot() {')
        snap_end = src.index('\n}\n', snap_start)
        snap_body = src[snap_start:snap_end]
        self.assertIn('if (IsWindowsOobeOrSetupActive()) {\n        snap.desktopReady = false;', snap_body)
        self.assertLess(
            snap_body.index('if (!snap.aeroSupported)'),
            snap_body.index('else if (snap.aeroEnabled)'),
            'aeroStatus must emit skipped before enabled when !aeroSupported (Win8/10)',
        )
        self.assertIn('SM_SHUTTINGDOWN', src)
        self.assertIn('ERROR_SHUTDOWN_IN_PROGRESS', src)

        fin_start = src.index('bool RunFinalizeExpress(')
        fin_end = src.index('\n}\n', fin_start)
        fin_body = src[fin_start:fin_end]
        self.assertIn('VAG_KEEP_AUTOLOGON', fin_body)
        self.assertIn('StoreOrDeleteLsaDefaultPassword(&regPw)', fin_body)
        self.assertIn('StoreOrDeleteLsaDefaultPassword(nullptr)', fin_body)
        self.assertIn('L"\\\\Panther\\\\unattend.xml"', fin_body)
        self.assertIn('L"\\\\Panther\\\\Unattend\\\\unattend.xml"', fin_body)
        self.assertIn('L"\\\\Panther\\\\Unattend\\\\autounattend.xml"', fin_body)
        self.assertIn('L"Sysprep\\\\unattend.xml"', fin_body)
        self.assertIn('ScrubDirectoryTree(winRoot + L"\\\\ConfigSetRoot")', fin_body)
        self.assertIn('L"\\\\ConfigSetRoot"', fin_body)
        # Ensure ScrubDirectoryTree never follows reparse points (junctions/symlinks).
        tree_start = src.index('bool ScrubDirectoryTreeRecursive(')
        tree_end = src.index('\n}\n', tree_start)
        tree_body = src[tree_start:tree_end]
        self.assertIn('FILE_ATTRIBUTE_REPARSE_POINT', tree_body)
        self.assertIn('depth > 16', tree_body)

    def test_express_three_phase_scripts_p0_1_and_p0_4_contracts(self) -> None:
        stage_txt = STAGE_EXPRESS_CMD.read_text(encoding='ascii')
        post_txt = POST_INSTALL_CMD.read_text(encoding='ascii')
        install_txt = INSTALL_BAT.read_text(encoding='ascii')

        # P0-1: stage-express.cmd never overwrites itself and NEVER passes --staged.
        self.assertIn('if /I not "%%~nxF"=="stage-express.cmd"', stage_txt)
        self.assertIn('--report-express-phase specialize', stage_txt)
        self.assertIn('--report-express-phase oobe', stage_txt)
        self.assertNotIn('--staged', stage_txt, 'stage-express.cmd must NEVER emit staged=true before OOBE finishes')
        # P0-4: arch-safe vag-agent lookup in stage-express.cmd & post-install.cmd.
        for label, txt in (('stage-express.cmd', stage_txt), ('post-install.cmd', post_txt)):
            self.assertIn('vag-agent-x86.exe', txt, f'{label} must select vag-agent-x86.exe on x86')
            self.assertIn('vag-agent.exe', txt, f'{label} must select vag-agent.exe on x64')
            self.assertIn('PROCESSOR_ARCHITEW6432', txt, f'{label} must check WOW64 arch')

        # P0-1: post-install.cmd verifies local staging post-OOBE before enabling --staged.
        self.assertIn(':verify_local_staging', post_txt)
        self.assertIn('VAG_LOCAL_STAGED=1', post_txt)
        self.assertIn('--staged', post_txt)
        # 3-phase flow: per-MSU progress -> /nowinsat -> Phase 3 Session-1 Aero (AERO_ATTEMPTS < 2) -> finalize.
        self.assertIn(':extract_kb_label', post_txt)
        self.assertIn('call :report_phase installing_updates "!EKL_OUT!" !MSU_IDX! !MSU_TOTAL!', post_txt)
        self.assertIn('/quiet /norestart /nowinsat', post_txt)
        self.assertIn('echo PHASE=3', post_txt)
        self.assertIn('if !AERO_ATTEMPTS! LSS 2', post_txt)
        self.assertIn('--run-aero-setup-from-system', post_txt)
        self.assertIn(':compute_aero_eligibility', post_txt)
        self.assertIn('call :report_phase installing_drivers "Finalizing setup"', post_txt)
        self.assertIn('--finalize-express --keep-autologon', post_txt)
        self.assertIn('call :report_phase ready "aero_!AERO_RESULT!"', post_txt)
        # #870 P0 Win10 defaultuser0 / OOBE guard must run BEFORE state, staging, or --staged.
        self.assertIn(':check_oobe_guard', post_txt)
        self.assertIn('SystemSetupInProgress', post_txt)
        self.assertIn('OOBEInProgress', post_txt)
        self.assertIn('DefaultUserName', post_txt)
        self.assertIn('defaultuser', post_txt)
        self.assertIn('--check-oobe-ready', post_txt)
        self.assertLess(post_txt.index('call :check_oobe_guard'), post_txt.index('call :verify_local_staging'))
        self.assertIn('AERO_SHUTDOWN_DEFER', post_txt)
        # Ensure --finalize-express runs before express-complete.txt is written.
        self.assertLess(post_txt.index('call :run_finalize_express'), post_txt.index(r'> "%VAG_ROOT%\express-complete.txt"'))

        # InstallTools.bat supports /nowinsat and Session-1 interactive agent handoff fallback.
        self.assertIn('/nowinsat', install_txt)
        self.assertIn('--launch-interactive-agent', install_txt)

        # Round 2 Item 4: WinPE <servicing> CBS CurrentState=0x70 (112) skip + .cab/servicing fallback.
        self.assertIn(r'%MEDIA%\servicing\*.cab', stage_txt)
        for token in (
            ':stage_updates_local',
            r'%MEDIA%\servicing\*.cab',
            ':scan_pending_updates',
            ':is_kb_installed_cbs',
            ':check_cbs_key_installed',
            r'Component Based Servicing\Packages',
            'CurrentState',
            'if "!CBS_STATE!"=="112" set "CBS_INSTALLED=1"',
            r'\Packages\Package_for_%CBS_KB%~',
            r'\Packages\Microsoft-Windows-DGT-Package-TopLevel~',
            r'\Packages\Microsoft-Windows-AutomationAPI-Package-TopLevel~',
            r'\Packages\Microsoft-Windows-WPD7IP-Package-TopLevel~',
            r'\Packages\Microsoft-Windows-UIRibbon-Package-TopLevel~',
            'if !PENDING_UPD_TOTAL! EQU 0',
            'Express Phase 1 skipped',
            ':install_single_update',
            ':install_single_cab',
            'if /I "!EKL_OUT!"=="KB4490628"',
        ):
            self.assertIn(token, post_txt, f'Missing Item 4 CBS/servicing contract in post-install.cmd: {token}')
        # Verify scan_pending_updates runs BEFORE emit_initial_phase_telemetry so WinPE-applied Win7 never flickers installing_updates.
        self.assertLess(
            post_txt.index('call :scan_pending_updates'),
            post_txt.index('call :emit_initial_phase_telemetry'),
        )

    def test_all_viogpu3d_infs_report_simplified_gpu_model_name(self) -> None:
        inf_dir = SOURCE / 'vendor' / 'win7-drivers'
        infs = sorted(inf_dir.glob('viogpu3d*.inf'))
        self.assertEqual(len(infs), 8, f'Expected 8 viogpu3d*.inf templates, found {[p.name for p in infs]}')
        for inf in infs:
            txt = inf.read_text(encoding='ascii')
            desc_lines = [ln.strip() for ln in txt.splitlines() if ln.strip().startswith('VioGpu3D.DeviceDesc')]
            self.assertEqual(
                desc_lines,
                ['VioGpu3D.DeviceDesc = "VirtIO GPU 3D"'],
                f'{inf.name} must report simplified "VirtIO GPU 3D" model name without WDDM clutter: {desc_lines}',
            )

    def test_viogpuap_adaptive_resolution_and_session_lifecycle_contracts(self) -> None:
        patch_path = SOURCE / 'vendor' / 'patches' / 'viogpu-wddm-win7-wddm11.patch'
        raw = patch_path.read_bytes()
        self.assertEqual(raw.count(b'\r'), 0, 'viogpu-wddm-win7-wddm11.patch must be LF-only (zero CR bytes)')
        txt = raw.decode('ascii')

        def patch_section(rel_path: str) -> str:
            marker = f'diff --git a/{rel_path} b/{rel_path}\n'
            self.assertIn(marker, txt, f'Missing patch section for {rel_path}')
            start = txt.index(marker)
            nxt = txt.find('\ndiff --git ', start + len(marker))
            return txt[start:] if nxt < 0 else txt[start:nxt]

        gpu_h = patch_section('viogpuap/GpuAdapter.h')
        for token in (
            'static bool IsInteractiveDefaultDesktopActive();',
            'void TryApplyResolution(bool fromEvent);',
            'ULONG m_AdapterId;',
            'bool m_HasPendingResolution;',
            'VIOGPU_DISP_MODE m_PendingMode;',
            'ULONG m_PendingRefreshNum;',
            'ULONG m_PendingRefreshDen;',
            'UINT m_PendingRetryCount;',
            'UINT m_DesktopWaitCount;',
        ):
            self.assertIn(token, gpu_h, f'GpuAdapter.h patch missing {token}')

        gpu_cpp = patch_section('viogpuap/GpuAdapter.cpp')
        for token in (
            'static const UINT kMaxPendingRetries = 180;',
            'static const DWORD kPendingRetryIntervalMs = 1000;',
            'static const int kQuickApplyAttempts = 2;',
            'bool GpuAdapter::IsInteractiveDefaultDesktopActive()',
            '::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS)',
            '::GetUserObjectInformationW(hDesk, UOI_NAME,',
            '_wcsicmp(name, L"Default") == 0',
            '::CloseDesktop(hDesk);',
            'if (m_pDisplayPathInfo[PathIdx].flags & DISPLAYCONFIG_PATH_ACTIVE)',
            'm_Index = (ULONG)-1;',
            'EventName += std::to_wstring(m_AdapterId);',
            'm_AdapterId = data.Id;',
            'static bool RefreshMatches(UINT actualHz, UINT wantHz)',
            'static bool HasEnumeratedMode(LPCWSTR devName, const VIOGPU_DISP_MODE *mode, UINT wantHz)',
            'static bool ApplyViaChangeDisplaySettings(',
            'void GpuAdapter::TryApplyResolution(bool fromEvent)',
            'if (!IsInteractiveDefaultDesktopActive())',
            'DWORD waitResult = ::WaitForMultipleObjects(2, handles, FALSE, waitMs);',
            'if (waitResult == WAIT_OBJECT_0 + 1)',
            'else if (waitResult == WAIT_TIMEOUT)',
            'CloseHandle(m_hThread);',
            'ClearDisplayConfig();',
            'DeleteDC(m_hDC);',
        ):
            self.assertIn(token, gpu_cpp, f'GpuAdapter.cpp patch missing {token}')
        # Ensure QueryAdapterId no longer overwrites m_Index and old 8-attempt give-up loop is gone.
        self.assertNotIn('+            m_Index = data.Id;', gpu_cpp)
        self.assertNotIn('+        for (int attempt = 0; attempt < 8; ++attempt)', gpu_cpp)
        self.assertNotIn('+    for (int attempt = 0; attempt < 8; ++attempt)', gpu_cpp)

        session_cpp = patch_section('viogpusc/Session.cpp')
        for token in (
            '::WaitForSingleObject(m_ProcessInfo.hProcess, 0) == WAIT_TIMEOUT',
            'HANDLE hProbeToken = NULL;',
            'if (!WTSQueryUserToken(m_SessionInfo.SessionId, &hProbeToken))',
            'CloseHandle(hProbeToken);',
            'dwError = ERROR_INVALID_STATE;',
            'if (!DuplicateTokenEx(',
            'CloseHandle(hAdmToken);',
        ):
            self.assertIn(token, session_cpp, f'Session.cpp patch missing {token}')
        # Probe must occur BEFORE allocating PipeServer so pre-logon ERROR_NO_TOKEN leaks nothing.
        self.assertLess(
            session_cpp.index('WTSQueryUserToken(m_SessionInfo.SessionId, &hProbeToken)'),
            session_cpp.index('m_PipeServer = new PipeServer(PipeName);'),
        )

        session_mgr_cpp = patch_section('viogpusc/SessionMgr.cpp')
        for token in (
            'if (evtype == WTS_SESSION_LOGOFF)',
            'pSession->Close();',
            'if (evtype == WTS_CONSOLE_DISCONNECT || evtype == WTS_SESSION_LOCK)',
        ):
            self.assertIn(token, session_mgr_cpp, f'SessionMgr.cpp patch missing {token}')

        pipe_h = patch_section('shared/pipe.h')
        self.assertIn('volatile LONG m_bClosing;', pipe_h)

        pipe_cpp = patch_section('shared/pipe.cpp')
        for token in (
            '::InterlockedExchange(&m_bClosing, 1);',
            '::InterlockedCompareExchange(&m_bClosing, 0, 0)',
            'HANDLE hWake = ::CreateFile(m_sPipeName.c_str(),',
            '::WaitForSingleObject(m_hThread, 2000)',
            '::DisconnectNamedPipe(m_hPipe);',
        ):
            self.assertIn(token, pipe_cpp, f'pipe.cpp patch missing {token}')
        # Server thread must be joined BEFORE closing m_hPipe inside PipeServer::Close().
        pipe_close = pipe_cpp[pipe_cpp.index('void PipeServer::Close()'):]
        self.assertLess(
            pipe_close.index('::WaitForSingleObject(m_hThread, 2000)'),
            pipe_close.index('+        ::CloseHandle(m_hPipe);'),
        )

    def test_vista_kmd_shmem_clamp_and_winsat_xml_patterns(self) -> None:
        # 1. KMD Vista track clamps m_VioDev.shmem.length <= 2 GiB at the single source of truth right after HWInit.
        patch_txt = (SOURCE / 'vendor' / 'patches' / 'viogpu-wddm-win7-wddm11.patch').read_text(encoding='ascii')
        marker = 'diff --git a/viogpu3d/viogpu_adapter.cpp b/viogpu3d/viogpu_adapter.cpp\n'
        self.assertIn(marker, patch_txt)
        start = patch_txt.index(marker)
        nxt = patch_txt.find('\ndiff --git ', start + len(marker))
        adapter_cpp = patch_txt[start:] if nxt < 0 else patch_txt[start:nxt]
        for token in (
            '+#ifdef VIOGPU_VISTA',
            '+    const ULONGLONG kVistaMaxShmemBytes = (ULONGLONG)2048 * 1024 * 1024;',
            '+    if (m_VioDev.shmem.available && m_VioDev.shmem.length > kVistaMaxShmemBytes)',
            '+        m_VioDev.shmem.length = kVistaMaxShmemBytes;',
        ):
            self.assertIn(token, adapter_cpp, f'viogpu_adapter.cpp patch missing Vista VRAM clamp token: {token}')
        self.assertLess(
            adapter_cpp.index('m_VioDev.shmem.length = kVistaMaxShmemBytes;'),
            adapter_cpp.index('[viogpu3d] StartDevice HWInit OK shmem='),
            'Vista 2 GiB shmem clamp must occur BEFORE StartDevice log and all segment/allocator consumers',
        )

        # 2. All 4 WinSAT formal assessment scanners accept both Win7+ and Vista XML naming formats.
        for rel in (
            'tools/WinGuestAgent/vag_agent.cpp',
            'tools/WinGuestTools/Setup/setup.cpp',
            'tools/WinGuestTools/InstallTools.bat',
            'probes/win7-d3d/d3dprobe.cpp',
        ):
            txt = (SOURCE / rel).read_text(encoding='utf-8')
            self.assertIn('*Formal.Assessment*.xml', txt, f'{rel} missing Win7+ WinSAT XML glob')
            self.assertIn('*Assessment (Formal)*.xml', txt, f'{rel} missing Vista WinSAT XML glob')

    def test_kmd_kernel_stack_hvci_nx_and_map_emission_contracts(self) -> None:
        patch_txt = (SOURCE / 'vendor' / 'patches' / 'viogpu-wddm-win7-wddm11.patch').read_text(encoding='ascii')

        def patch_section(rel_path: str) -> str:
            marker = f'diff --git a/{rel_path} b/{rel_path}\n'
            self.assertIn(marker, patch_txt, f'Missing patch section for {rel_path}')
            start = patch_txt.index(marker)
            nxt = patch_txt.find('\ndiff --git ', start + len(marker))
            return patch_txt[start:] if nxt < 0 else patch_txt[start:nxt]

        # 1. CtrlQueue pre-allocates its SG scratch list in NonPagedPoolNx under queue lock
        #    and removes both 4 KB VirtIOBufferDescriptor sg[SGLIST_SIZE] stack arrays.
        queue_h = patch_section('common/viogpu_queue.h')
        self.assertIn('+    VirtIOBufferDescriptor *m_pSgList;', queue_h)
        self.assertIn('+    ~CtrlQueue();', queue_h)
        queue_cpp = patch_section('common/viogpu_queue.cpp')
        self.assertIn('+    VirtIOBufferDescriptor *sgList = new (NonPagedPoolNx) VirtIOBufferDescriptor[SGLIST_SIZE];', queue_cpp)
        self.assertNotIn('+    VirtIOBufferDescriptor sg[SGLIST_SIZE];', queue_cpp)

        # 2. MapFrameBuffer guards bare MmMapIoSpace to WDDM1 (pre-Win10) and uses
        #    non-executable MmMapIoSpaceEx flags on modern WDDM 2.x builds.
        pci_cpp = patch_section('common/viogpu_pci.cpp')
        self.assertIn('+#ifdef VIOGPU_WDDM1', pci_cpp)
        self.assertIn('+    *VirtualAddress = MmMapIoSpaceEx(PhysicalAddress, Length, PAGE_READWRITE | PAGE_WRITECOMBINE);', pci_cpp)
        self.assertIn('+        *VirtualAddress = MmMapIoSpaceEx(PhysicalAddress, Length, PAGE_READWRITE | PAGE_NOCACHE);', pci_cpp)
        self.assertNotIn('PAGE_EXECUTE', pci_cpp)

        # 3. DriverEntry opts Win8+/modern builds into DrvRtPoolNxOptIn (excluding Vista/Win7)
        #    and allocates DRIVER_INITIALIZATION_DATA from NonPagedPoolNx instead of the stack.
        driver_cpp = patch_section('viogpu3d/driver.cpp')
        self.assertIn('+#if !defined(VIOGPU_VISTA) && !defined(VIOGPU_WIN7)', driver_cpp)
        self.assertIn('+    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);', driver_cpp)
        self.assertIn('+    DRIVER_INITIALIZATION_DATA *pInitialData =', driver_cpp)
        self.assertIn('+    ExFreePoolWithTag(pInitialData, VIOGPUTAG);', driver_cpp)
        props = patch_section('viogpu3d/viogpu3d.props')
        self.assertIn('VIOGPU_WIN8=1;WIN9X_COMPAT_SPINLOCK=1;POOL_NX_OPTIN=1;', props)
        self.assertIn('VIOGPU_WDDM2=1;POOL_NX_OPTIN=1;', props)

        # 4. ExecuteGdiRenderKmStream writes transfer headers directly into the heap buffer.
        cmd_cpp = patch_section('viogpu3d/viogpu_command.cpp')
        self.assertNotIn('+    UCHAR xferBuf[16 * (sizeof(VIOGPU_COMMAND_HDR) + sizeof(VIOGPU_TRANSFER_CMD))];', cmd_cpp)

        # 5. MSVC emits .map files for viogpu3d.sys and vagvbe.sys into local build output
        #    AFTER Inf2Cat/SignTool, and build-win7-guest-tools-iso.py never stages .map files.
        vcxproj = patch_section('viogpu3d/viogpu3d.vcxproj')
        self.assertIn('+<GenerateMapFile>true</GenerateMapFile>', vcxproj.replace(' ', ''))
        build_ps1 = (SOURCE / 'scripts' / 'build-win7-drivers.ps1').read_text(encoding='utf-8')
        self.assertIn('/MAP:"$XpVbeMap"', build_ps1)
        self.assertIn("Copy-Item -Force $KmdMap86 (Join-Path $PkgDir86 'viogpu3d.map')", build_ps1)
        self.assertIn("Copy-Item -Force $XpVbeMap (Join-Path $PkgDirXp86 'vagvbe.map')", build_ps1)
        iso_py = (SOURCE / 'scripts' / 'build-win7-guest-tools-iso.py').read_text(encoding='utf-8')
        self.assertNotIn('.map', iso_py)

    def test_vulkan_and_opengl_icd_inf_and_installer_contracts(self) -> None:
        # 1. All 6 Win7/Win8/Modern INFs register Gallium WGL OpenGL + VirtIO Vulkan ICDs.
        inf_dir = SOURCE / 'vendor' / 'win7-drivers'
        for name, is_x64, is_modern in (
            ('viogpu3d.inf', True, False),
            ('viogpu3d_x86.inf', False, False),
            ('viogpu3d_win8.inf', True, False),
            ('viogpu3d_win8_x86.inf', False, False),
            ('viogpu3d_modern.inf', True, True),
            ('viogpu3d_modern_x86.inf', False, True),
        ):
            txt = (inf_dir / name).read_text(encoding='utf-8')
            for token in (
                'vulkan_virtio.dll',
                'virtio_icd.json',
                'libgallium_wgl.dll',
                'OpenGLDriverName',
                'OpenGLFlags',
                'OpenGLVersion',
            ):
                self.assertIn(token, txt, f'{name} missing {token}')
            if is_x64:
                for token in (
                    'vulkan_virtio_x86.dll',
                    'virtio_icd_x86.json',
                    'libgallium_wgl_x86.dll',
                    'OpenGLDriverNameWow',
                    'OpenGLFlagsWow',
                    'OpenGLVersionWow',
                ):
                    self.assertIn(token, txt, f'{name} missing WoW64 token {token}')
            if is_modern:
                self.assertIn('VulkanDriverName', txt, f'{name} missing VulkanDriverName')
                self.assertIn('dxil.dll', txt, f'{name} missing dxil.dll')
                if is_x64:
                    self.assertIn('VulkanDriverNameWow', txt, f'{name} missing VulkanDriverNameWow')
                    self.assertIn('dxil.dll,dxil_x86.dll,,0', txt, f'{name} missing SysWOW64 dxil_x86.dll rename')
            else:
                self.assertIn(r'SOFTWARE\Khronos\Vulkan\Drivers', txt, f'{name} missing Khronos registry key')
                if is_x64:
                    self.assertIn(r'SOFTWARE\Wow6432Node\Khronos\Vulkan\Drivers', txt, f'{name} missing WoW64 Khronos key')

        # 2. Both Setup.exe and InstallTools.bat install redist\vulkan\{x64,x86}\vulkan-1.dll with version guard.
        setup_txt = SETUP_CPP.read_text(encoding='utf-8')
        self.assertIn('InstallBundledVulkanLoader', setup_txt)
        self.assertIn('InstallVersionGuardedDll', setup_txt)
        self.assertIn('redist\\\\vulkan\\\\x64\\\\vulkan-1.dll', setup_txt)
        self.assertIn('redist\\\\vulkan\\\\x86\\\\vulkan-1.dll', setup_txt)

        bat_txt = INSTALL_BAT.read_text(encoding='utf-8')
        self.assertIn(':install_vulkan_loader', bat_txt)
        self.assertIn(':install_versioned_dll', bat_txt)
        self.assertIn(r'redist\vulkan\x64\vulkan-1.dll', bat_txt)
        self.assertIn(r'redist\vulkan\x86\vulkan-1.dll', bat_txt)

        # Regression guard: cmd.exe aborts if an unquoted variable containing ')'
        # (e.g. "Vulkan Loader (x64)") expands inside an `if (...)` block.
        vkl_start = bat_txt.index(':install_vulkan_loader')
        ivd_start = bat_txt.index(':install_versioned_dll', vkl_start)
        cqv_start = bat_txt.index(':compare_quad_ver', ivd_start)
        vkl_section = bat_txt[vkl_start:ivd_start]
        ivd_section = bat_txt[ivd_start:cqv_start]
        for call_m in re.finditer(r'call\s+:install_versioned_dll\s+"[^"]*"\s+"[^"]*"\s+"([^"]*)"', vkl_section):
            label = call_m.group(1)
            self.assertNotIn('(', label, f'InstallTools.bat :install_vulkan_loader label contains "(": {label!r}')
            self.assertNotIn(')', label, f'InstallTools.bat :install_vulkan_loader label contains ")": {label!r}')
        paren_depth = 0
        for lineno, line in enumerate(ivd_section.splitlines(), 1):
            stripped = line.strip()
            if stripped.lower().startswith('rem '):
                continue
            if paren_depth > 0:
                self.assertNotIn(
                    '%IVD_LABEL%',
                    line,
                    f':install_versioned_dll line {lineno} expands %IVD_LABEL% inside parenthesized block: {line!r}',
                )
                self.assertNotIn(
                    '%IVD_DST%',
                    line,
                    f':install_versioned_dll line {lineno} expands %IVD_DST% inside parenthesized block: {line!r}',
                )
            if stripped.endswith('('):
                paren_depth += 1
            elif stripped == ')':
                paren_depth = max(0, paren_depth - 1)

        # 3. Upstream manifest pins official Khronos Vulkan-Headers and Vulkan-Loader commits.
        import json
        manifest = json.loads((SOURCE / 'vendor' / 'upstream-sources.json').read_text(encoding='utf-8'))
        for key in ('vulkan_headers', 'vulkan_loader'):
            self.assertIn(key, manifest)
            self.assertEqual(len(manifest[key]['commit']), 40)


if __name__ == '__main__':
    unittest.main()
