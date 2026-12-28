@echo off
setlocal EnableExtensions

set "SELF=%~f0"
set "SYSNATIVE=%SystemRoot%\System32"
if defined PROCESSOR_ARCHITEW6432 if exist "%SystemRoot%\Sysnative\cmd.exe" set "SYSNATIVE=%SystemRoot%\Sysnative"

set "QUIET=0"
set "NORESTART=0"
set "NOWINSAT=0"
set "TLSFIX=0"
set "NOTLSFIX=0"
set "NODRIVER=0"
set "ENABLE_DEV_HARNESS=0"
for %%A in (%*) do (
    if /I "%%~A"=="/quiet" set "QUIET=1"
    if /I "%%~A"=="-quiet" set "QUIET=1"
    if /I "%%~A"=="/norestart" set "NORESTART=1"
    if /I "%%~A"=="-norestart" set "NORESTART=1"
    if /I "%%~A"=="/nowinsat" set "NOWINSAT=1"
    if /I "%%~A"=="-nowinsat" set "NOWINSAT=1"
    if /I "%%~A"=="/tlsfix" set "TLSFIX=1"
    if /I "%%~A"=="-tlsfix" set "TLSFIX=1"
    if /I "%%~A"=="/notlsfix" set "NOTLSFIX=1"
    if /I "%%~A"=="-notlsfix" set "NOTLSFIX=1"
    if /I "%%~A"=="/nodriver" set "NODRIVER=1"
    if /I "%%~A"=="-nodriver" set "NODRIVER=1"
    if /I "%%~A"=="/enable-dev-harness" set "ENABLE_DEV_HARNESS=1"
    if /I "%%~A"=="-enable-dev-harness" set "ENABLE_DEV_HARNESS=1"
)

"%SYSNATIVE%\net.exe" session >nul 2>&1
if not errorlevel 1 goto :elevated
"%SYSNATIVE%\fltmc.exe" >nul 2>&1
if not errorlevel 1 goto :elevated

if "%QUIET%"=="1" (
    echo ERROR: Administrator privileges are required to run InstallTools.bat in /quiet mode.
    exit /b 1
)

echo Requesting Administrator privileges...
set "ARGS="
if "%NORESTART%"=="1" (
    if defined ARGS (set "ARGS=%ARGS% /norestart") else (set "ARGS=/norestart")
)
if "%NOWINSAT%"=="1" (
    if defined ARGS (set "ARGS=%ARGS% /nowinsat") else (set "ARGS=/nowinsat")
)
if "%TLSFIX%"=="1" (
    if defined ARGS (set "ARGS=%ARGS% /tlsfix") else (set "ARGS=/tlsfix")
)
if "%NOTLSFIX%"=="1" (
    if defined ARGS (set "ARGS=%ARGS% /notlsfix") else (set "ARGS=/notlsfix")
)
if "%NODRIVER%"=="1" (
    if defined ARGS (set "ARGS=%ARGS% /nodriver") else (set "ARGS=/nodriver")
)
if "%ENABLE_DEV_HARNESS%"=="1" (
    if defined ARGS (set "ARGS=%ARGS% /enable-dev-harness") else (set "ARGS=/enable-dev-harness")
)

set "ELEV_SCRIPT_DIR=%~dp0"
set "ELEV_ROOT=%ELEV_SCRIPT_DIR%"
if not exist "%ELEV_ROOT%agent\vag-agent.exe" if not exist "%ELEV_ROOT%agent\vag-agent-x86.exe" (
    if exist "%ELEV_SCRIPT_DIR%..\agent\vag-agent.exe" (
        for %%I in ("%ELEV_SCRIPT_DIR%..") do set "ELEV_ROOT=%%~fI"
    ) else if exist "%ELEV_SCRIPT_DIR%..\agent\vag-agent-x86.exe" (
        for %%I in ("%ELEV_SCRIPT_DIR%..") do set "ELEV_ROOT=%%~fI"
    )
)
if not "%ELEV_ROOT:~-1%"=="\" set "ELEV_ROOT=%ELEV_ROOT%\"
set "ELEV_ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 set "ELEV_ARCH=x86"
set "ELEV_PF=%ProgramFiles%"
if defined ProgramW6432 set "ELEV_PF=%ProgramW6432%"
set "ELEV_AGENT="
if /I "%ELEV_ARCH%"=="x86" (
    if exist "%ELEV_ROOT%agent\vag-agent-x86.exe" set "ELEV_AGENT=%ELEV_ROOT%agent\vag-agent-x86.exe"
) else (
    if exist "%ELEV_ROOT%agent\vag-agent.exe" set "ELEV_AGENT=%ELEV_ROOT%agent\vag-agent.exe"
)
if not defined ELEV_AGENT if exist "%ELEV_ROOT%agent\vag-agent-x86.exe" set "ELEV_AGENT=%ELEV_ROOT%agent\vag-agent-x86.exe"

set "ELEV_RC=1"
if defined ELEV_AGENT goto :elevate_via_agent
if exist "%SYSNATIVE%\WindowsPowerShell\v1.0\powershell.exe" goto :elevate_via_ps
if exist "%ELEV_PF%\Virtual Aero Glass\vag-agent.exe" set "ELEV_AGENT=%ELEV_PF%\Virtual Aero Glass\vag-agent.exe"
if defined ELEV_AGENT goto :elevate_via_agent
goto :elevate_done

:elevate_via_agent
if defined ARGS (
    "%ELEV_AGENT%" --elevate "%SELF%" "%ARGS%"
) else (
    "%ELEV_AGENT%" --elevate "%SELF%"
)
set "ELEV_RC=%errorlevel%"
goto :elevate_done

:elevate_via_ps
set "VAG_ELEV_TARGET=%SELF%"
set "VAG_ELEV_ARGS=%ARGS%"
"%SYSNATIVE%\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "try { if ($env:VAG_ELEV_ARGS) { Start-Process -FilePath $env:VAG_ELEV_TARGET -ArgumentList $env:VAG_ELEV_ARGS -Verb RunAs -ErrorAction Stop } else { Start-Process -FilePath $env:VAG_ELEV_TARGET -Verb RunAs -ErrorAction Stop } } catch { exit 1 }" >nul 2>&1
set "ELEV_RC=%errorlevel%"

:elevate_done
if not "%ELEV_RC%"=="0" (
    echo ERROR: Automatic elevation failed ^(exit code %ELEV_RC%^).
    echo Please right-click InstallTools.bat and select "Run as administrator".
    pause
)
exit /b %ELEV_RC%

:elevated
set "SCRIPT_DIR=%~dp0"
set "ROOT=%SCRIPT_DIR%"
if not exist "%ROOT%drivers\viogpu3d\viogpu3d.inf" if exist "%SCRIPT_DIR%..\drivers\viogpu3d\viogpu3d.inf" (
    for %%I in ("%SCRIPT_DIR%..") do set "ROOT=%%~fI"
)
if not exist "%ROOT%agent\vag-agent.exe" if not exist "%ROOT%agent\vag-agent-x86.exe" (
    if exist "%SCRIPT_DIR%..\agent\vag-agent.exe" (
        for %%I in ("%SCRIPT_DIR%..") do set "ROOT=%%~fI"
    ) else if exist "%SCRIPT_DIR%..\agent\vag-agent-x86.exe" (
        for %%I in ("%SCRIPT_DIR%..") do set "ROOT=%%~fI"
    )
)
if not "%ROOT:~-1%"=="\" set "ROOT=%ROOT%\"

set "NATIVE_PF=%ProgramFiles%"
if defined ProgramW6432 set "NATIVE_PF=%ProgramW6432%"
set "AGENT_DIR=%NATIVE_PF%\Virtual Aero Glass"
set "VAG_DATA_BASE=%ProgramData%"
if not defined VAG_DATA_BASE if defined ALLUSERSPROFILE set "VAG_DATA_BASE=%ALLUSERSPROFILE%\Application Data"
if not defined VAG_DATA_BASE set "VAG_DATA_BASE=C:\ProgramData"
set "VAG_DATA_DIR=%VAG_DATA_BASE%\VirtualAeroGlass"
if not exist "%VAG_DATA_DIR%" mkdir "%VAG_DATA_DIR%" >nul 2>&1
set "INSTALL_LOG=%VAG_DATA_DIR%\install.log"
set "SETUPAPI_LOG=%SystemRoot%\inf\setupapi.dev.log"
set "NEEDS_REBOOT=0"

> "%INSTALL_LOG%" echo === Virtual Aero Glass Guest Tools (InstallTools.bat) ===
>> "%INSTALL_LOG%" echo ISO Root: %ROOT%

echo ============================================================
echo   Virtual Aero Glass - Windows Guest Tools Installer
echo ============================================================
echo.

set "WIN_VER=unknown"
set "WIN_MAJOR="
set "WIN_MINOR="
set "WIN_BUILD="
set "WIN_MAJOR_DEC="
set "WIN_MINOR_DEC="
set "WIN_BUILD_DEC=0"
set "REG_OUT=%TEMP%\vag_winver_%RANDOM%_%RANDOM%.log"
"%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentMajorVersionNumber > "%REG_OUT%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%REG_OUT%") do (
        if /I "%%A"=="CurrentMajorVersionNumber" set "WIN_MAJOR=%%C"
    )
)
"%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentMinorVersionNumber > "%REG_OUT%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%REG_OUT%") do (
        if /I "%%A"=="CurrentMinorVersionNumber" set "WIN_MINOR=%%C"
    )
)
"%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber > "%REG_OUT%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%REG_OUT%") do (
        if /I "%%A"=="CurrentBuildNumber" set "WIN_BUILD=%%C"
    )
)
if defined WIN_MAJOR set /a WIN_MAJOR_DEC=%WIN_MAJOR% 2>nul
if defined WIN_MINOR set /a WIN_MINOR_DEC=%WIN_MINOR% 2>nul
if defined WIN_BUILD set /a WIN_BUILD_DEC=%WIN_BUILD% 2>nul
if defined WIN_MAJOR_DEC goto :have_nt_major
"%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentVersion > "%REG_OUT%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%REG_OUT%") do (
        if /I "%%A"=="CurrentVersion" set "WIN_VER=%%C"
    )
)
for /f "tokens=1,2 delims=." %%A in ("%WIN_VER%") do (
    set /a WIN_MAJOR_DEC=%%A 2>nul
    set /a WIN_MINOR_DEC=%%B 2>nul
)
goto :have_nt_version
:have_nt_major
if not defined WIN_MINOR_DEC set "WIN_MINOR_DEC=0"
set "WIN_VER=%WIN_MAJOR_DEC%.%WIN_MINOR_DEC%"
:have_nt_version
if defined REG_OUT if exist "%REG_OUT%" del /f /q "%REG_OUT%" >nul 2>&1
if not defined WIN_MAJOR_DEC set "WIN_MAJOR_DEC=0"
if not defined WIN_MINOR_DEC set "WIN_MINOR_DEC=0"
if not defined WIN_BUILD_DEC set "WIN_BUILD_DEC=0"
set "IS_PRE_VISTA=0"
if %WIN_MAJOR_DEC% GTR 0 if %WIN_MAJOR_DEC% LSS 6 set "IS_PRE_VISTA=1"
if %WIN_MAJOR_DEC% EQU 6 if %WIN_MINOR_DEC% EQU 0 if %WIN_BUILD_DEC% LSS 5000 set "IS_PRE_VISTA=1"
set "HAS_BCDEDIT=0"
if exist "%SYSNATIVE%\bcdedit.exe" set "HAS_BCDEDIT=1"
set "HAS_PNPUTIL=0"
if exist "%SYSNATIVE%\pnputil.exe" set "HAS_PNPUTIL=1"
set "HAS_ICACLS=0"
if exist "%SYSNATIVE%\icacls.exe" set "HAS_ICACLS=1"
set "HAS_CERTUTIL=0"
if exist "%SYSNATIVE%\certutil.exe" set "HAS_CERTUTIL=1"
>> "%INSTALL_LOG%" echo Detected Windows NT version: %WIN_VER% build %WIN_BUILD_DEC% ^(IS_PRE_VISTA=%IS_PRE_VISTA% bcd=%HAS_BCDEDIT% pnp=%HAS_PNPUTIL% cert=%HAS_CERTUTIL%^)

set "ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 set "ARCH=x86"
set "REG64_FLAG="
if %WIN_MAJOR_DEC% GTR 6 if /I "%ARCH%"=="x64" set "REG64_FLAG=/reg:64"
if %WIN_MAJOR_DEC% EQU 6 if %WIN_MINOR_DEC% GEQ 1 if /I "%ARCH%"=="x64" set "REG64_FLAG=/reg:64"

rem Continuous NT (major, minor, build) driver routing:
rem   Win7 / Server 2008 R2 (6.1)            -> drivers\viogpu3d{-x86}\viogpu3d.inf (zero Win7 regression)
rem   XPDM (5.x or Longhorn pre-reset <5000) -> drivers\xp-%ARCH%\viogpu_xp.inf (only if present)
rem   WDDM 1.0 (Longhorn post/Vista >=5000)  -> drivers\vista-%ARCH%\viogpu3d.inf (only if present)
rem   WDDM 1.2/1.3 (Win8.0 6.2 / Win8.1 6.3) -> drivers\wddm-win8-%ARCH%\viogpu3d.inf (only if present)
rem   WDDM 2.0/2.2 (Win10/Win11 >=10.0)      -> drivers\wddm-modern-%ARCH%\viogpu3d.inf (only if present)
set "DRV_INF="
if "%WIN_VER%"=="6.1" (
    if /I "%ARCH%"=="x86" (
        set "DRV_INF=%ROOT%drivers\viogpu3d-x86\viogpu3d.inf"
    ) else (
        set "DRV_INF=%ROOT%drivers\viogpu3d\viogpu3d.inf"
    )
) else if "%IS_PRE_VISTA%"=="1" (
    if exist "%ROOT%drivers\xp-%ARCH%\viogpu_xp.inf" set "DRV_INF=%ROOT%drivers\xp-%ARCH%\viogpu_xp.inf"
) else if "%WIN_VER%"=="6.0" (
    if exist "%ROOT%drivers\vista-%ARCH%\viogpu3d.inf" set "DRV_INF=%ROOT%drivers\vista-%ARCH%\viogpu3d.inf"
) else if %WIN_MAJOR_DEC% GEQ 10 (
    if exist "%ROOT%drivers\wddm-modern-%ARCH%\viogpu3d.inf" set "DRV_INF=%ROOT%drivers\wddm-modern-%ARCH%\viogpu3d.inf"
) else if %WIN_MAJOR_DEC% EQU 6 (
    if exist "%ROOT%drivers\wddm-win8-%ARCH%\viogpu3d.inf" set "DRV_INF=%ROOT%drivers\wddm-win8-%ARCH%\viogpu3d.inf"
)
if /I "%ARCH%"=="x86" (
    set "AGENT_SRC=%ROOT%agent\vag-agent-x86.exe"
) else (
    set "AGENT_SRC=%ROOT%agent\vag-agent.exe"
)
echo Target architecture: %ARCH% ^(Windows NT %WIN_VER%.%WIN_BUILD_DEC%^)
>> "%INSTALL_LOG%" echo Target architecture: %ARCH%
set "VIOFS_INF="
if %WIN_BUILD_DEC% GEQ 7601 (
    if "%WIN_VER%"=="6.1" (
        if exist "%ROOT%drivers\viofs-win7-%ARCH%\viofs.inf" set "VIOFS_INF=%ROOT%drivers\viofs-win7-%ARCH%\viofs.inf"
    ) else (
        if exist "%ROOT%drivers\viofs-modern-%ARCH%\viofs.inf" set "VIOFS_INF=%ROOT%drivers\viofs-modern-%ARCH%\viofs.inf"
    )
)
set "SKIP_DRIVER=%NODRIVER%"
if not defined DRV_INF set "SKIP_DRIVER=1"

if "%SKIP_DRIVER%"=="0" if not exist "%DRV_INF%" (
    echo ERROR: Driver INF not found for %ARCH%: %DRV_INF%
    >> "%INSTALL_LOG%" echo ERROR: Driver INF not found for %ARCH%: %DRV_INF%
    goto :fail
)
if not exist "%AGENT_SRC%" (
    echo ERROR: Guest Agent executable not found for %ARCH%: %AGENT_SRC%
    >> "%INSTALL_LOG%" echo ERROR: Guest Agent executable not found for %ARCH%: %AGENT_SRC%
    goto :fail
)
set "AGENT_HELPER=%AGENT_SRC%"

if "%SKIP_DRIVER%"=="1" goto :skip_driver_steps

rem --- Step 1: Driver test certificate(s) per ISO cert\ contract ---
rem   Mode 2 (cert\root\, cert\publisher\, or cert\ca\ present):
rem     cert\root\*.cer      -> LocalMachine\Root ONLY (required >= 1)
rem     cert\ca\*.cer        -> LocalMachine\CA ONLY (optional)
rem     cert\publisher\*.cer -> LocalMachine\TrustedPublisher ONLY (required >= 1)
rem   Mode 1 (otherwise, top-level cert\*.cer):
rem     cert\*.cer           -> LocalMachine\Root AND LocalMachine\TrustedPublisher
if "%HAS_CERTUTIL%"=="0" (
    echo [1/5] Skipping certutil step: certutil.exe absent on NT %WIN_VER%.%WIN_BUILD_DEC% ^(use Setup.exe for CryptoAPI cert install^).
    >> "%INSTALL_LOG%" echo [WARN] certutil.exe absent; skipped CLI cert install
    goto :after_cert
)
set "CERT_CHAIN_MODE=0"
if exist "%ROOT%cert\root\" set "CERT_CHAIN_MODE=1"
if exist "%ROOT%cert\publisher\" set "CERT_CHAIN_MODE=1"
if exist "%ROOT%cert\ca\" set "CERT_CHAIN_MODE=1"

if "%CERT_CHAIN_MODE%"=="1" goto :install_cert_chain
if exist "%ROOT%cert\*.cer" goto :install_cert_single
echo [1/5] [WARN] No driver certificate files found under cert\; proceeding without test certificate import.
>> "%INSTALL_LOG%" echo [WARN] No driver certificate files found under cert\; proceeding without test certificate import.
goto :after_cert

:install_cert_chain
echo [1/5] Installing driver certificate chain...
call :import_cert_dir "%ROOT%cert\root" "Root" ROOT_CERT_COUNT
if errorlevel 1 goto :fail
if "%ROOT_CERT_COUNT%"=="0" (
    echo ERROR: Driver certificate chain directory cert\root contains no .cer files.
    >> "%INSTALL_LOG%" echo ERROR: Driver certificate chain directory cert\root contains no .cer files.
    goto :fail
)
call :import_cert_dir "%ROOT%cert\ca" "CA" CA_CERT_COUNT
if errorlevel 1 goto :fail
call :import_cert_dir "%ROOT%cert\publisher" "TrustedPublisher" PUB_CERT_COUNT
if errorlevel 1 goto :fail
if "%PUB_CERT_COUNT%"=="0" (
    echo ERROR: Driver certificate chain directory cert\publisher contains no .cer files.
    >> "%INSTALL_LOG%" echo ERROR: Driver certificate chain directory cert\publisher contains no .cer files.
    goto :fail
)
>> "%INSTALL_LOG%" echo [OK] Installed certificate chain ^(Root=%ROOT_CERT_COUNT%, CA=%CA_CERT_COUNT%, TrustedPublisher=%PUB_CERT_COUNT%^)
goto :after_cert

:install_cert_single
echo [1/5] Installing driver test certificate...
call :import_cert_dir "%ROOT%cert" "Root" TOP_ROOT_CERTS
if errorlevel 1 goto :fail
call :import_cert_dir "%ROOT%cert" "TrustedPublisher" TOP_PUB_CERTS
if errorlevel 1 goto :fail
>> "%INSTALL_LOG%" echo [OK] Installed %TOP_ROOT_CERTS% driver test certificate^(s^) into Root and TrustedPublisher
goto :after_cert

:after_cert

if "%HAS_PNPUTIL%"=="0" (
    echo [2/5] Skipping BCD test-signing ^(bcdedit/pnputil absent on NT %WIN_VER%.%WIN_BUILD_DEC%^).
    echo [3/5] Installing legacy display driver ^(%ARCH%^)...
    "%SYSNATIVE%\rundll32.exe" setupapi.dll,InstallHinfSection DefaultInstall 132 "%DRV_INF%"
    if errorlevel 1 (
        echo ERROR: Legacy display driver install failed.
        >> "%INSTALL_LOG%" echo ERROR: Legacy display driver install failed.
        goto :fail
    )
    set "NEEDS_REBOOT=1"
    >> "%INSTALL_LOG%" echo [OK] Installed legacy display driver INF
    goto :after_driver_steps
)

echo [2/5] Enabling Windows test-signing mode...
set "TESTSIGNING_ACTIVE=0"
if "%HAS_BCDEDIT%"=="0" (
    echo       bcdedit.exe not present; skipping BCD test-signing.
    goto :step3_pnp
)
"%SYSNATIVE%\reg.exe" query "HKLM\SYSTEM\CurrentControlSet\Control" /v SystemStartOptions 2>nul | "%SYSNATIVE%\findstr.exe" /I "TESTSIGNING" >nul
if not errorlevel 1 set "TESTSIGNING_ACTIVE=1"
set "BCD_OUT=%TEMP%\vag_bcdedit_%RANDOM%_%RANDOM%.log"
"%SYSNATIVE%\bcdedit.exe" /set testsigning on > "%BCD_OUT%" 2>&1
set "BCDRC=%errorlevel%"
>> "%INSTALL_LOG%" echo --- bcdedit /set testsigning on ^(exit code %BCDRC%^) ---
type "%BCD_OUT%" >> "%INSTALL_LOG%" 2>nul
if not "%BCDRC%"=="0" (
    type "%BCD_OUT%" 2>nul
    if defined BCD_OUT if exist "%BCD_OUT%" del /f /q "%BCD_OUT%" >nul 2>&1
    echo ERROR: bcdedit /set testsigning on failed ^(exit code %BCDRC%^).
    >> "%INSTALL_LOG%" echo ERROR: bcdedit /set testsigning on failed ^(exit code %BCDRC%^).
    goto :fail
)
if defined BCD_OUT if exist "%BCD_OUT%" del /f /q "%BCD_OUT%" >nul 2>&1
if "%TESTSIGNING_ACTIVE%"=="1" (
    echo       Test-signing mode is already active for this boot.
    >> "%INSTALL_LOG%" echo [OK] Test-signing already active
) else (
    echo       Test-signing mode enabled in BCD ^(reboot required before WDDM driver loads^).
    >> "%INSTALL_LOG%" echo [OK] Test-signing enabled ^(reboot required^)
    set "NEEDS_REBOOT=1"
)

:step3_pnp
echo [3/5] Installing WDDM display driver ^(%ARCH%^)...
set "PNP_OUT=%TEMP%\vag_pnputil_%RANDOM%_%RANDOM%.log"
"%SYSNATIVE%\pnputil.exe" -i -a "%DRV_INF%" > "%PNP_OUT%" 2>&1
set "PNPRC=%errorlevel%"
type "%PNP_OUT%" 2>nul
>> "%INSTALL_LOG%" echo --- pnputil -i -a "%DRV_INF%" ^(exit code %PNPRC%^) ---
type "%PNP_OUT%" >> "%INSTALL_LOG%" 2>nul
if defined PNP_OUT if exist "%PNP_OUT%" del /f /q "%PNP_OUT%" >nul 2>&1
if "%PNPRC%"=="3010" set "NEEDS_REBOOT=1"
set "PNPUTIL_OK=0"
if "%PNPRC%"=="0" set "PNPUTIL_OK=1"
if "%PNPRC%"=="3010" set "PNPUTIL_OK=1"
if "%PNPRC%"=="259" set "PNPUTIL_OK=1"
rem Vista pnputil.exe (6.0.6002) maps ERROR_NO_MORE_ITEMS (0x103, already up-to-date) to exit code 1.
rem Allow rc=1 into strict :verify_viogpu3d_driver on NT 6.0 (still fails closed if unbound/older/Code 52).
if "%WIN_VER%"=="6.0" if "%PNPRC%"=="1" set "PNPUTIL_OK=1"
if "%PNPUTIL_OK%"=="0" (
    call :log_setupapi_tail
    echo ERROR: pnputil failed with exit code %PNPRC%.
    echo        See %SETUPAPI_LOG% and %INSTALL_LOG% for SetupAPI details.
    >> "%INSTALL_LOG%" echo ERROR: pnputil failed with exit code %PNPRC%.
    goto :fail
)

rem Always verify actual PCI\VEN_1AF4&DEV_1050 driver binding (never blindly accept exit code 259 or 0).
call :verify_viogpu3d_driver "%DRV_INF%" "%ARCH%" "%TESTSIGNING_ACTIVE%" "%PNPRC%"
set "VERIFY_RC=%errorlevel%"
if "%VERIFY_RC%"=="2" set "NEEDS_REBOOT=1"
if not "%VERIFY_RC%"=="0" if not "%VERIFY_RC%"=="2" (
    call :log_setupapi_tail
    echo ERROR: Display driver viogpu3d verification failed ^(pnputil exit code %PNPRC%^).
    echo        See %SETUPAPI_LOG% and %INSTALL_LOG% for SetupAPI details.
    >> "%INSTALL_LOG%" echo ERROR: Display driver viogpu3d verification failed ^(pnputil exit code %PNPRC%, verify exit code %VERIFY_RC%^).
    goto :fail
)
>> "%INSTALL_LOG%" echo [OK] Verified viogpu3d driver installation ^(pnputil exit code %PNPRC%, verify exit code %VERIFY_RC%^)

if defined VIOFS_INF if exist "%VIOFS_INF%" call :install_viofs_driver "%VIOFS_INF%" "%ARCH%"
set "CAN_INSTALL_VULKAN=0"
if %WIN_MAJOR_DEC% GTR 6 set "CAN_INSTALL_VULKAN=1"
if %WIN_MAJOR_DEC% EQU 6 if %WIN_MINOR_DEC% GEQ 1 set "CAN_INSTALL_VULKAN=1"
if "%CAN_INSTALL_VULKAN%"=="1" call :install_vulkan_loader "%ARCH%"
goto :after_driver_steps

:skip_driver_steps
echo [1-3/5] Skipping display driver steps ^(/nodriver or no OS-specific driver INF for NT %WIN_VER%^).
>> "%INSTALL_LOG%" echo [OK] Skipped driver steps ^(NT %WIN_VER%^)

:after_driver_steps

echo [4/5] Configuring WebClient for Shared Folders...
"%SYSNATIVE%\reg.exe" add "HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters" /v BasicAuthLevel /t REG_DWORD /d 2 /f >nul
"%SYSNATIVE%\reg.exe" add "HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters" /v FileSizeLimitInBytes /t REG_DWORD /d 4294967295 /f >nul
"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLinkedConnections /t REG_DWORD /d 1 /f >nul
"%SYSNATIVE%\sc.exe" config WebClient start= auto >nul 2>&1
"%SYSNATIVE%\net.exe" stop WebClient >nul 2>&1
"%SYSNATIVE%\net.exe" start WebClient >nul 2>&1
>> "%INSTALL_LOG%" echo [OK] Configured WebClient

echo [5/5] Installing Virtual Aero Glass Guest Agent ^(%ARCH%^)...
if not exist "%AGENT_DIR%" mkdir "%AGENT_DIR%"
"%SYSNATIVE%\sc.exe" stop VAGPreLogonDPI >nul 2>&1
"%SYSNATIVE%\sc.exe" stop VAGGuestAgentService >nul 2>&1
"%SYSNATIVE%\taskkill.exe" /F /IM vag-agent.exe >nul 2>&1
"%SYSNATIVE%\ping.exe" -n 2 127.0.0.1 >nul
if exist "%AGENT_DIR%\vag-agent.exe" "%SYSNATIVE%\attrib.exe" -R "%AGENT_DIR%\vag-agent.exe" >nul 2>&1
copy /Y "%AGENT_SRC%" "%AGENT_DIR%\vag-agent.exe" >nul
if errorlevel 1 (
    echo ERROR: Failed to copy vag-agent.exe.
    >> "%INSTALL_LOG%" echo ERROR: Failed to copy vag-agent.exe.
    goto :fail
)
"%SYSNATIVE%\attrib.exe" -R "%AGENT_DIR%\vag-agent.exe" >nul 2>&1
set "AGENT_HELPER=%AGENT_DIR%\vag-agent.exe"

if "%HAS_ICACLS%"=="1" (
    "%SYSNATIVE%\icacls.exe" "%VAG_DATA_DIR%" /grant "*S-1-5-32-545:(OI)(CI)M" /T >nul 2>&1
)

set "TLS_BAT_SRC="
if exist "%SCRIPT_DIR%InstallTLSFix.bat" set "TLS_BAT_SRC=%SCRIPT_DIR%InstallTLSFix.bat"
if not defined TLS_BAT_SRC if exist "%ROOT%tools\InstallTLSFix.bat" set "TLS_BAT_SRC=%ROOT%tools\InstallTLSFix.bat"
if not defined TLS_BAT_SRC if exist "%ROOT%InstallTLSFix.bat" set "TLS_BAT_SRC=%ROOT%InstallTLSFix.bat"
if defined TLS_BAT_SRC (
    if exist "%AGENT_DIR%\InstallTLSFix.bat" "%SYSNATIVE%\attrib.exe" -R "%AGENT_DIR%\InstallTLSFix.bat" >nul 2>&1
    copy /Y "%TLS_BAT_SRC%" "%AGENT_DIR%\InstallTLSFix.bat" >nul
    "%SYSNATIVE%\attrib.exe" -R "%AGENT_DIR%\InstallTLSFix.bat" >nul 2>&1
)
if exist "%ROOT%certs" (
    if not exist "%AGENT_DIR%\certs" mkdir "%AGENT_DIR%\certs" >nul 2>&1
    if exist "%AGENT_DIR%\certs\*" "%SYSNATIVE%\attrib.exe" -R "%AGENT_DIR%\certs\*" >nul 2>&1
    if exist "%ROOT%certs\roots.sst" copy /Y "%ROOT%certs\roots.sst" "%AGENT_DIR%\certs\roots.sst" >nul 2>&1
    if exist "%ROOT%certs\*.cer" copy /Y "%ROOT%certs\*.cer" "%AGENT_DIR%\certs\" >nul 2>&1
    if exist "%ROOT%certs\*.crt" copy /Y "%ROOT%certs\*.crt" "%AGENT_DIR%\certs\" >nul 2>&1
    if exist "%ROOT%certs\BUNDLE_VERSION.txt" copy /Y "%ROOT%certs\BUNDLE_VERSION.txt" "%AGENT_DIR%\certs\BUNDLE_VERSION.txt" >nul 2>&1
    if exist "%AGENT_DIR%\certs\*" "%SYSNATIVE%\attrib.exe" -R "%AGENT_DIR%\certs\*" >nul 2>&1
)

call :register_logon_task "VAGGuestAgent" "%AGENT_DIR%\vag-agent.exe" "" 0 "PT0S" 1
if not errorlevel 1 goto :tasks_ts2_ok

"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v VAGGuestAgent /t REG_SZ /d "\"%AGENT_DIR%\vag-agent.exe\"" /f %REG64_FLAG% >nul 2>&1
if errorlevel 1 "%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v VAGGuestAgent /t REG_SZ /d "\"%AGENT_DIR%\vag-agent.exe\"" /f >nul
if errorlevel 1 (
    echo ERROR: Failed to register VAGGuestAgent via Task Scheduler 2.0 or HKLM Run.
    >> "%INSTALL_LOG%" echo ERROR: Failed to register VAGGuestAgent startup entry.
    goto :fail
)
echo       Registered HKLM Run startup entry for VAGGuestAgent ^(Task Scheduler 2.0 unavailable^).
>> "%INSTALL_LOG%" echo [OK] Registered HKLM Run VAGGuestAgent ^(legacy fallback^)
goto :after_tasks

:tasks_ts2_ok
echo       Registered battery-safe logon task VAGGuestAgent.
>> "%INSTALL_LOG%" echo [OK] Registered VAGGuestAgent

call :register_system_task "VAGClockSync" "%AGENT_DIR%\vag-agent.exe" "--apply-clock-file" "PT1M"
if errorlevel 1 (
    echo       [WARN] Could not register on-demand VAGClockSync task; automatic guest clock sync may require elevated privileges.
) else (
    echo       Registered on-demand elevated task VAGClockSync.
)

call :register_system_task "VAGApplyTLSFix" "%AGENT_DIR%\vag-agent.exe" "--apply-tls-fix" "PT5M"
if errorlevel 1 (
    echo       [WARN] Could not register on-demand VAGApplyTLSFix task; run Setup.exe or InstallTLSFix.bat as Administrator when needed.
) else (
    echo       Registered on-demand elevated task VAGApplyTLSFix.
)

call :register_system_task "VAGInstallUpdates" "%AGENT_DIR%\vag-agent.exe" "--install-updates" "PT30M"
if errorlevel 1 (
    echo       [WARN] Could not register on-demand VAGInstallUpdates task; offline Windows update repair may require Administrator privileges.
) else (
    echo       Registered on-demand elevated task VAGInstallUpdates.
)

:after_tasks

"%SYSNATIVE%\sc.exe" query VAGPreLogonDPI >nul 2>&1
if errorlevel 1 (
    "%SYSNATIVE%\sc.exe" create VAGPreLogonDPI binPath= "\"%AGENT_DIR%\vag-agent.exe\" --dpi-service" start= auto group= "Event Log" DisplayName= "Virtual Aero Glass Pre-Logon DPI Sync" >nul 2>&1
) else (
    "%SYSNATIVE%\sc.exe" stop VAGPreLogonDPI >nul 2>&1
    "%SYSNATIVE%\sc.exe" config VAGPreLogonDPI binPath= "\"%AGENT_DIR%\vag-agent.exe\" --dpi-service" start= auto group= "Event Log" DisplayName= "Virtual Aero Glass Pre-Logon DPI Sync" >nul 2>&1
)
if errorlevel 1 (
    echo       [WARN] Could not register VAGPreLogonDPI boot service; pre-logon DPI sync will fall back to interactive agent.
) else (
    echo       Registered early-boot service VAGPreLogonDPI.
)

set "VIRTIOFS_SRC=%ROOT%tools\virtiofs-%ARCH%\virtiofs.exe"
set "WINFSP_MSI="
if exist "%ROOT%redist\winfsp-*.msi" (
    for %%M in ("%ROOT%redist\winfsp-*.msi") do (
        if not defined WINFSP_MSI set "WINFSP_MSI=%%~fM"
    )
)
if %WIN_BUILD_DEC% GEQ 7601 if defined WINFSP_MSI if exist "%VIRTIOFS_SRC%" (
    call :install_virtiofs_stack "%WINFSP_MSI%" "%VIRTIOFS_SRC%" "%AGENT_DIR%" "%WIN_VER%" "%WIN_BUILD_DEC%"
)

if "%ENABLE_DEV_HARNESS%"=="1" (
    "%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\VirtualAeroGlass\DevHarness" /v EnableDevRpc /t REG_DWORD /d 1 /f %REG64_FLAG% >nul 2>&1
    if errorlevel 1 "%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\VirtualAeroGlass\DevHarness" /v EnableDevRpc /t REG_DWORD /d 1 /f >nul 2>&1
    if errorlevel 1 (
        echo       [WARN] Failed to write DevHarness registry gate; relying on marker file.
        >> "%INSTALL_LOG%" echo [WARN] Failed to write DevHarness EnableDevRpc registry value
    )
    > "%VAG_DATA_DIR%\dev_harness.enabled" echo enabled=1
    "%SYSNATIVE%\sc.exe" query VAGGuestAgentService >nul 2>&1
    if errorlevel 1 (
        "%SYSNATIVE%\sc.exe" create VAGGuestAgentService binPath= "\"%AGENT_DIR%\vag-agent.exe\" --service" start= auto DisplayName= "Virtual Aero Glass Guest Agent Service" >nul 2>&1
    ) else (
        "%SYSNATIVE%\sc.exe" stop VAGGuestAgentService >nul 2>&1
        "%SYSNATIVE%\sc.exe" config VAGGuestAgentService binPath= "\"%AGENT_DIR%\vag-agent.exe\" --service" start= auto DisplayName= "Virtual Aero Glass Guest Agent Service" >nul 2>&1
    )
    if errorlevel 1 (
        echo       [WARN] Could not register VAGGuestAgentService; Dev Harness RPC will run only via interactive session.
        >> "%INSTALL_LOG%" echo [WARN] Failed to register VAGGuestAgentService
    ) else (
        echo       Enabled Dev Harness RPC gate and registered VAGGuestAgentService.
        >> "%INSTALL_LOG%" echo [OK] Enabled Dev Harness and registered VAGGuestAgentService
    )
)

set "IS_LEGACY_TLS_OS=0"
if "%WIN_VER%"=="6.0" if %WIN_BUILD_DEC% GEQ 6000 set "IS_LEGACY_TLS_OS=1"
if "%WIN_VER%"=="6.1" set "IS_LEGACY_TLS_OS=1"

if "%TLSFIX%"=="1" if "%IS_LEGACY_TLS_OS%"=="1" (
    echo.
    echo Applying modern HTTPS ^(TLS 1.2 + Root CA^) configuration...
    "%AGENT_DIR%\vag-agent.exe" --apply-tls-fix
    "%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\VirtualAeroGlass\Session" /v TLSRebootPending >nul 2>&1
    if not errorlevel 1 set "NEEDS_REBOOT=1"
    >> "%INSTALL_LOG%" echo [OK] Applied Modern HTTPS configuration
)

echo.
echo Installation completed successfully!
if "%NEEDS_REBOOT%"=="1" (
    echo NOTE: A reboot is required so Windows activates all driver and system changes.
)
if "%SKIP_DRIVER%"=="0" if "%HAS_BCDEDIT%"=="1" (
    echo NOTE: The "Test Mode" corner watermark is expected because the open-source viogpu3d driver is test-signed.
)
if "%IS_LEGACY_TLS_OS%"=="1" if "%NOWINSAT%"=="0" (
    echo NOTE: After reboot, Windows 7 / Vista enables Aero Glass once Windows Experience Index runs ^("winsat formal"^).
)
if "%QUIET%"=="1" goto :launch_agent
if "%NORESTART%"=="1" goto :launch_agent

if "%TLSFIX%"=="1" goto :after_tlsfix
if "%NOTLSFIX%"=="1" goto :after_tlsfix
if "%IS_LEGACY_TLS_OS%"=="0" goto :after_tlsfix
echo.
set "TLS_CHOICE=Y"
set /p "TLS_CHOICE=Enable modern HTTPS (TLS 1.2 + updated Root CAs) for Windows 7/Vista? [Y/n]: "
if /I "%TLS_CHOICE%"=="YES" set "TLS_CHOICE=Y"
if /I "%TLS_CHOICE%"=="Y" (
    "%AGENT_DIR%\vag-agent.exe" --apply-tls-fix
    "%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\VirtualAeroGlass\Session" /v TLSRebootPending >nul 2>&1
    if not errorlevel 1 set "NEEDS_REBOOT=1"
    >> "%INSTALL_LOG%" echo [OK] Applied Modern HTTPS configuration
) else (
    echo       Skipped modern HTTPS setup. You can enable it later via Settings or by running tools\InstallTLSFix.bat.
)

:after_tlsfix

if "%NOWINSAT%"=="1" goto :after_winsat
if "%IS_LEGACY_TLS_OS%"=="0" goto :after_winsat
set "HAS_WINSAT_FORMAL=0"
if exist "%WINDIR%\Performance\WinSAT\DataStore\*Formal.Assessment*.xml" set "HAS_WINSAT_FORMAL=1"
if exist "%WINDIR%\Performance\WinSAT\DataStore\*Assessment (Formal)*.xml" set "HAS_WINSAT_FORMAL=1"
if "%HAS_WINSAT_FORMAL%"=="1" (
    echo.
    echo Existing WinSAT Aero performance rating detected; skipping winsat scheduling.
    goto :after_winsat
)
echo.
set "WINSAT_CHOICE=Y"
set /p "WINSAT_CHOICE=Schedule one-time winsat formal after next logon to activate Aero Glass? [Y/n]: "
if /I "%WINSAT_CHOICE%"=="YES" set "WINSAT_CHOICE=Y"
if /I "%WINSAT_CHOICE%"=="Y" (
    call :register_logon_task "VAGWinSATOnce" "%SystemRoot%\System32\cmd.exe" "/c schtasks /Delete /F /TN VAGWinSATOnce & winsat formal" 1 "PT30M" 0
    if errorlevel 1 (
        echo       Could not schedule winsat automatically. After reboot, run "winsat formal" as Administrator.
    ) else (
        echo       Scheduled one-time battery-safe "winsat formal" at next logon.
        >> "%INSTALL_LOG%" echo [OK] Scheduled VAGWinSATOnce
    )
) else (
    echo       Skipped scheduling winsat. After reboot, run "winsat formal" as Administrator ^(or click "Rate this computer" in System Properties^) if Aero Glass is not yet active.
)

:after_winsat

:launch_agent
if "%ENABLE_DEV_HARNESS%"=="1" (
    "%SYSNATIVE%\sc.exe" start VAGGuestAgentService >nul 2>&1
)
"%SYSNATIVE%\schtasks.exe" /Run /TN "VAGGuestAgent" >nul 2>&1
if errorlevel 1 (
    "%AGENT_DIR%\vag-agent.exe" --launch-interactive-agent >nul 2>&1
    if errorlevel 1 (
        start "" "%AGENT_DIR%\vag-agent.exe"
    )
)
>> "%INSTALL_LOG%" echo [OK] Launched VAGGuestAgent
>> "%INSTALL_LOG%" echo === Completed ^(NEEDS_REBOOT=%NEEDS_REBOOT%^) ===

if "%QUIET%"=="1" goto :done
if "%NORESTART%"=="1" goto :done

echo.
if "%NEEDS_REBOOT%"=="1" (
    set "REBOOT_CHOICE=Y"
    set /p "REBOOT_CHOICE=Restart Windows now to activate WDDM Aero Glass? [Y/n]: "
) else (
    set "REBOOT_CHOICE=N"
    set /p "REBOOT_CHOICE=Restart Windows now? [y/N]: "
)
if /I "%REBOOT_CHOICE%"=="YES" set "REBOOT_CHOICE=Y"
if /I "%REBOOT_CHOICE%"=="Y" (
    "%SYSNATIVE%\shutdown.exe" /r /t 3
)

:done
if "%NEEDS_REBOOT%"=="1" exit /b 3010
exit /b 0

:import_cert_file
setlocal
set "CF_PATH=%~1"
set "CF_NAME=%~nx1"
set "CF_STORE=%~2"
set "CF_OUT=%TEMP%\vag_certutil_%RANDOM%_%RANDOM%.log"
"%SYSNATIVE%\certutil.exe" -addstore -f "%CF_STORE%" "%CF_PATH%" > "%CF_OUT%" 2>&1
set "CF_RC=%errorlevel%"
if not "%CF_RC%"=="0" (
    echo ERROR: Failed to import "%CF_NAME%" into LocalMachine\%CF_STORE% store ^(exit code %CF_RC%^).
    type "%CF_OUT%" 2>nul
    >> "%INSTALL_LOG%" echo ERROR: Failed to import "%CF_NAME%" into LocalMachine\%CF_STORE% store ^(exit code %CF_RC%^).
    type "%CF_OUT%" >> "%INSTALL_LOG%" 2>nul
    if defined CF_OUT if exist "%CF_OUT%" del /f /q "%CF_OUT%" >nul 2>&1
    endlocal & exit /b %CF_RC%
)
>> "%INSTALL_LOG%" echo   Imported %CF_NAME% into LocalMachine\%CF_STORE%
if defined CF_OUT if exist "%CF_OUT%" del /f /q "%CF_OUT%" >nul 2>&1
endlocal & exit /b 0

:import_cert_dir
setlocal
set "CD_DIR=%~1"
set "CD_STORE=%~2"
set "CD_OUTVAR=%~3"
set "CD_COUNT=0"
set "CD_FAILED=0"
if exist "%CD_DIR%\*.cer" (
    for %%C in ("%CD_DIR%\*.cer") do (
        call :import_cert_file "%%~fC" "%CD_STORE%"
        if errorlevel 1 set "CD_FAILED=1"
        set /a CD_COUNT+=1
    )
)
endlocal & set "%CD_OUTVAR%=%CD_COUNT%" & exit /b %CD_FAILED%

:verify_viogpu3d_driver
setlocal
set "V_INF=%~1"
set "V_ARCH=%~2"
set "V_TESTSIGN=%~3"
set "V_PNPRC=%~4"
set "V_OUT=%TEMP%\vag_verify_drv_%RANDOM%_%RANDOM%.log"
"%AGENT_HELPER%" --verify-viogpu3d "%V_INF%" "%V_ARCH%" "%V_TESTSIGN%" "%V_PNPRC%" "%V_OUT%" >nul 2>&1
set "V_RC=%errorlevel%"
if exist "%V_OUT%" type "%V_OUT%" 2>nul
if exist "%V_OUT%" type "%V_OUT%" >> "%INSTALL_LOG%" 2>nul
if defined V_OUT if exist "%V_OUT%" del /f /q "%V_OUT%" >nul 2>&1
endlocal & exit /b %V_RC%

:log_setupapi_tail
setlocal
if not exist "%SETUPAPI_LOG%" endlocal & exit /b 0
set "T_OUT=%TEMP%\vag_setupapi_tail_%RANDOM%_%RANDOM%.log"
"%AGENT_HELPER%" --setupapi-tail "%SETUPAPI_LOG%" "%T_OUT%" >nul 2>&1
if exist "%T_OUT%" type "%T_OUT%" >> "%INSTALL_LOG%" 2>nul
if defined T_OUT if exist "%T_OUT%" del /f /q "%T_OUT%" >nul 2>&1
endlocal & exit /b 0

:register_logon_task
setlocal
set "TNAME=%~1"
set "TEXE=%~2"
set "TARGS=%~3"
set "TRUNLEVEL=%~4"
set "TLIMIT=%~5"
set "TALLUSERS=%~6"
"%AGENT_HELPER%" --register-logon-task "%TNAME%" "%TEXE%" "%TARGS%" "%TRUNLEVEL%" "%TLIMIT%" "%TALLUSERS%" >nul 2>&1
set "TASK_RC=%errorlevel%"
endlocal & exit /b %TASK_RC%

:register_system_task
setlocal
set "TNAME=%~1"
set "TEXE=%~2"
set "TARGS=%~3"
set "TLIMIT=%~4"
"%AGENT_HELPER%" --register-system-task "%TNAME%" "%TEXE%" "%TARGS%" "%TLIMIT%" >nul 2>&1
set "TASK_RC=%errorlevel%"
endlocal & exit /b %TASK_RC%

:install_viofs_driver
setlocal
set "VF_INF=%~1"
set "VF_ARCH=%~2"
set "VF_NEED_REBOOT=0"
echo       Installing VirtIO-FS kernel driver ^(%VF_ARCH%^)...
set "VIOFS_PNP_OUT=%TEMP%\vag_pnputil_viofs_%RANDOM%_%RANDOM%.log"
"%SYSNATIVE%\pnputil.exe" -i -a "%VF_INF%" > "%VIOFS_PNP_OUT%" 2>&1
set "VIOFS_PNPRC=%errorlevel%"
>> "%INSTALL_LOG%" echo --- pnputil -i -a "%VF_INF%" ^(exit code %VIOFS_PNPRC%^) ---
if defined VIOFS_PNP_OUT if exist "%VIOFS_PNP_OUT%" type "%VIOFS_PNP_OUT%" >> "%INSTALL_LOG%" 2>nul
if defined VIOFS_PNP_OUT if exist "%VIOFS_PNP_OUT%" del /f /q "%VIOFS_PNP_OUT%" >nul 2>&1
if "%VIOFS_PNPRC%"=="3010" set "VF_NEED_REBOOT=1"
if "%VIOFS_PNPRC%"=="0" (
    echo       Installed VirtIO-FS driver ^(viofs.sys^).
) else if "%VIOFS_PNPRC%"=="3010" (
    echo       Installed VirtIO-FS driver ^(reboot required^).
) else if "%VIOFS_PNPRC%"=="259" (
    echo       VirtIO-FS driver already up to date in Driver Store.
) else (
    echo       [WARN] VirtIO-FS driver pnputil returned exit code %VIOFS_PNPRC% ^(WebDAV fallback remains available^).
)
if "%VF_NEED_REBOOT%"=="1" (
    endlocal & set "NEEDS_REBOOT=1" & exit /b 0
)
endlocal & exit /b 0

:check_kb4474419_active
setlocal
"%AGENT_HELPER%" --check-kb4474419 >nul 2>&1
set "KB_RC=%errorlevel%"
endlocal & exit /b %KB_RC%

:install_virtiofs_stack
setlocal
set "VF_MSI=%~1"
set "VF_EXE_SRC=%~2"
set "VF_AGENT_DIR=%~3"
set "VF_WIN_VER=%~4"
set "VF_BUILD=%~5"
set "VF_NEED_REBOOT=0"

if "%VF_WIN_VER%"=="6.1" (
    call :check_kb4474419_active
    if errorlevel 1 (
        echo       [NOTE] Skipping WinFsp / VirtIO-FS service on Win7 SP1: KB4474419 ^(SHA-2^) is not active yet ^(WebDAV fallback active^).
        >> "%INSTALL_LOG%" echo [NOTE] Skipped WinFsp / VirtioFsSvc on Win7 SP1: KB4474419 not active
        endlocal & exit /b 0
    )
)

echo       Installing WinFsp Core runtime ^(unmodified official MSI^)...
"%SYSNATIVE%\msiexec.exe" /i "%VF_MSI%" /qn /norestart >nul 2>&1
set "MSI_RC=%errorlevel%"
>> "%INSTALL_LOG%" echo [OK] WinFsp MSI install returned exit code %MSI_RC%
if "%MSI_RC%"=="3010" set "VF_NEED_REBOOT=1"
if "%MSI_RC%"=="1641" set "VF_NEED_REBOOT=1"
if not "%MSI_RC%"=="0" if not "%MSI_RC%"=="3010" if not "%MSI_RC%"=="1641" if not "%MSI_RC%"=="1638" (
    echo       [WARN] WinFsp MSI installation returned exit code %MSI_RC% ^(WebDAV fallback remains available^).
    >> "%INSTALL_LOG%" echo [WARN] WinFsp MSI failed ^(rc=%MSI_RC%^)
    endlocal & exit /b 0
)

"%SYSNATIVE%\sc.exe" stop VirtioFsSvc >nul 2>&1
"%SYSNATIVE%\taskkill.exe" /F /IM virtiofs.exe >nul 2>&1
"%SYSNATIVE%\ping.exe" -n 2 127.0.0.1 >nul
if exist "%VF_AGENT_DIR%\virtiofs.exe" "%SYSNATIVE%\attrib.exe" -R "%VF_AGENT_DIR%\virtiofs.exe" >nul 2>&1
copy /Y "%VF_EXE_SRC%" "%VF_AGENT_DIR%\virtiofs.exe" >nul
if errorlevel 1 (
    echo       [WARN] Failed to copy virtiofs.exe to %VF_AGENT_DIR%.
    >> "%INSTALL_LOG%" echo [WARN] Failed to copy virtiofs.exe
    endlocal & exit /b 0
)
"%SYSNATIVE%\attrib.exe" -R "%VF_AGENT_DIR%\virtiofs.exe" >nul 2>&1

"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\VirtIO-FS" /v MountPoint /t REG_SZ /d "\\.\Z:" /f %REG64_FLAG% >nul 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\VirtIO-FS" /v FileSystemName /t REG_SZ /d "NTFS" /f %REG64_FLAG% >nul 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\VirtIO-FS" /v CaseInsensitive /t REG_DWORD /d 1 /f %REG64_FLAG% >nul 2>&1

"%SYSNATIVE%\sc.exe" query VirtioFsSvc >nul 2>&1
if errorlevel 1 (
    "%SYSNATIVE%\sc.exe" create VirtioFsSvc binPath= "\"%VF_AGENT_DIR%\virtiofs.exe\"" start= auto DisplayName= "VirtIO-FS Service" >nul 2>&1
) else (
    "%SYSNATIVE%\sc.exe" config VirtioFsSvc binPath= "\"%VF_AGENT_DIR%\virtiofs.exe\"" start= auto DisplayName= "VirtIO-FS Service" >nul 2>&1
)
"%SYSNATIVE%\sc.exe" failure VirtioFsSvc reset= 86400 actions= restart/5000/restart/15000/restart/30000 >nul 2>&1
"%SYSNATIVE%\sc.exe" start VirtioFsSvc >nul 2>&1
echo       Installed and started VirtIO-FS Service ^(VirtioFsSvc^).
>> "%INSTALL_LOG%" echo [OK] Installed and started VirtioFsSvc
if "%VF_NEED_REBOOT%"=="1" (
    endlocal & set "NEEDS_REBOOT=1" & exit /b 0
)
endlocal & exit /b 0

:install_vulkan_loader
setlocal
set "VKL_ARCH=%~1"
if /I "%VKL_ARCH%"=="x64" (
    call :install_versioned_dll "%ROOT%redist\vulkan\x64\vulkan-1.dll" "%SYSNATIVE%\vulkan-1.dll" "Vulkan Loader x64"
    if exist "%SystemRoot%\SysWOW64\kernel32.dll" (
        call :install_versioned_dll "%ROOT%redist\vulkan\x86\vulkan-1.dll" "%SystemRoot%\SysWOW64\vulkan-1.dll" "Vulkan Loader x86 WoW64"
    )
) else (
    call :install_versioned_dll "%ROOT%redist\vulkan\x86\vulkan-1.dll" "%SYSNATIVE%\vulkan-1.dll" "Vulkan Loader x86"
)
endlocal & exit /b 0

:install_versioned_dll
setlocal
set "IVD_SRC=%~1"
set "IVD_DST=%~2"
set "IVD_LABEL=%~3"
if not exist "%IVD_SRC%" endlocal & exit /b 0
set "IVD_SHOULD_COPY=1"
if not exist "%IVD_DST%" goto :ivd_copy_check
set "IVD_SF=%TEMP%\vag_ver_src_%RANDOM%_%RANDOM%.txt"
set "IVD_DF=%TEMP%\vag_ver_dst_%RANDOM%_%RANDOM%.txt"
set "IVD_SV="
set "IVD_DV="
"%AGENT_HELPER%" --file-version "%IVD_SRC%" "%IVD_SF%" >nul 2>&1
if exist "%IVD_SF%" for /f "usebackq tokens=1" %%V in ("%IVD_SF%") do if not defined IVD_SV set "IVD_SV=%%V"
if defined IVD_SF if exist "%IVD_SF%" del /f /q "%IVD_SF%" >nul 2>&1
"%AGENT_HELPER%" --file-version "%IVD_DST%" "%IVD_DF%" >nul 2>&1
if exist "%IVD_DF%" for /f "usebackq tokens=1" %%V in ("%IVD_DF%") do if not defined IVD_DV set "IVD_DV=%%V"
if defined IVD_DF if exist "%IVD_DF%" del /f /q "%IVD_DF%" >nul 2>&1
if defined IVD_SV if defined IVD_DV (
    call :compare_quad_ver "%IVD_DV%" "%IVD_SV%"
    if not errorlevel 1 set "IVD_SHOULD_COPY=0"
)
:ivd_copy_check
if not "%IVD_SHOULD_COPY%"=="0" goto :ivd_do_copy
echo       %IVD_LABEL%: existing version is current or newer; keeping installed copy.
>> "%INSTALL_LOG%" echo [OK] %IVD_LABEL%: kept existing version at %IVD_DST%
endlocal & exit /b 0
:ivd_do_copy
if exist "%IVD_DST%" "%SYSNATIVE%\attrib.exe" -R "%IVD_DST%" >nul 2>&1
copy /Y "%IVD_SRC%" "%IVD_DST%" >nul 2>&1
if not errorlevel 1 goto :ivd_copy_ok
echo       [WARN] Failed to copy %IVD_LABEL% to %IVD_DST%.
>> "%INSTALL_LOG%" echo [WARN] Failed to copy %IVD_LABEL% to %IVD_DST%
endlocal & exit /b 0
:ivd_copy_ok
"%SYSNATIVE%\attrib.exe" -R "%IVD_DST%" >nul 2>&1
echo       Installed %IVD_LABEL%.
>> "%INSTALL_LOG%" echo [OK] Installed %IVD_LABEL% to %IVD_DST%
endlocal & exit /b 0

:compare_quad_ver
rem Returns exit code 0 if arg1 >= arg2, exit code 1 if arg1 < arg2.
setlocal
set "CQ_A=%~1"
set "CQ_B=%~2"
for /f "tokens=1-4 delims=." %%a in ("%CQ_A%") do (
    set /a A1=%%a+0, A2=%%b+0, A3=%%c+0, A4=%%d+0 2>nul
)
for /f "tokens=1-4 delims=." %%a in ("%CQ_B%") do (
    set /a B1=%%a+0, B2=%%b+0, B3=%%c+0, B4=%%d+0 2>nul
)
if %A1% GTR %B1% endlocal & exit /b 0
if %A1% LSS %B1% endlocal & exit /b 1
if %A2% GTR %B2% endlocal & exit /b 0
if %A2% LSS %B2% endlocal & exit /b 1
if %A3% GTR %B3% endlocal & exit /b 0
if %A3% LSS %B3% endlocal & exit /b 1
if %A4% GEQ %B4% endlocal & exit /b 0
endlocal & exit /b 1

:fail
echo.
echo Installation failed. See %INSTALL_LOG% and %SETUPAPI_LOG% for details.
if "%QUIET%"=="0" pause
exit /b 1
