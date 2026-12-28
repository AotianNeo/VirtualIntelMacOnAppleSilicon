@echo off
setlocal EnableExtensions

set "SELF=%~f0"
set "SYSNATIVE=%SystemRoot%\System32"
if defined PROCESSOR_ARCHITEW6432 if exist "%SystemRoot%\Sysnative\cmd.exe" set "SYSNATIVE=%SystemRoot%\Sysnative"
set "QUIET=0"
for %%A in (%*) do (
    if /I "%%~A"=="/quiet" set "QUIET=1"
    if /I "%%~A"=="-quiet" set "QUIET=1"
)

"%SYSNATIVE%\net.exe" session >nul 2>&1
if not errorlevel 1 goto :elevated
"%SYSNATIVE%\fltmc.exe" >nul 2>&1
if not errorlevel 1 goto :elevated

if "%QUIET%"=="1" (
    echo ERROR: Administrator privileges are required to run InstallTLSFix.bat in /quiet mode.
    exit /b 1
)

echo Requesting Administrator privileges...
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
if not defined ELEV_AGENT if exist "%ELEV_SCRIPT_DIR%vag-agent.exe" set "ELEV_AGENT=%ELEV_SCRIPT_DIR%vag-agent.exe"

set "ELEV_RC=1"
if defined ELEV_AGENT goto :tls_elevate_via_agent
if exist "%SYSNATIVE%\WindowsPowerShell\v1.0\powershell.exe" goto :tls_elevate_via_ps
if exist "%ELEV_PF%\Virtual Aero Glass\vag-agent.exe" set "ELEV_AGENT=%ELEV_PF%\Virtual Aero Glass\vag-agent.exe"
if defined ELEV_AGENT goto :tls_elevate_via_agent
goto :tls_elevate_done

:tls_elevate_via_agent
"%ELEV_AGENT%" --elevate "%SELF%"
set "ELEV_RC=%errorlevel%"
goto :tls_elevate_done

:tls_elevate_via_ps
set "VAG_ELEV_TARGET=%SELF%"
"%SYSNATIVE%\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:VAG_ELEV_TARGET -Verb RunAs -ErrorAction Stop } catch { exit 1 }" >nul 2>&1
set "ELEV_RC=%errorlevel%"

:tls_elevate_done
if not "%ELEV_RC%"=="0" (
    echo ERROR: Automatic elevation failed ^(exit code %ELEV_RC%^).
    echo Please right-click InstallTLSFix.bat and select "Run as administrator".
    pause
)
exit /b %ELEV_RC%

:elevated
set "SCRIPT_DIR=%~dp0"
set "ROOT=%SCRIPT_DIR%"
if not exist "%ROOT%certs" if exist "%SCRIPT_DIR%..\certs" (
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

set "WIN_VER=unknown"
set "WIN_MAJOR="
set "WIN_MAJOR_DEC="
for /f "tokens=3" %%M in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentMajorVersionNumber 2^>nul ^| findstr /I "CurrentMajorVersionNumber"') do set "WIN_MAJOR=%%M"
if defined WIN_MAJOR set /a WIN_MAJOR_DEC=%WIN_MAJOR% 2>nul
if defined WIN_MAJOR_DEC set "WIN_VER=%WIN_MAJOR_DEC%.0"
if "%WIN_VER%"=="unknown" (
    for /f "tokens=3" %%V in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentVersion 2^>nul ^| findstr /I "CurrentVersion"') do set "WIN_VER=%%V"
)

echo ============================================================
echo   Virtual Aero Glass - Modern HTTPS ^(TLS 1.2 + Root CA^) Fix
echo ============================================================
echo Detected Windows NT version: %WIN_VER%
echo.

if not "%WIN_VER%"=="6.0" if not "%WIN_VER%"=="6.1" (
    echo [OK] Modern TLS 1.2 is already built into Windows NT %WIN_VER%.
    echo      No Schannel or WinHTTP registry changes are needed.
    if defined ProgramData (
        if not exist "%ProgramData%\VirtualAeroGlass" mkdir "%ProgramData%\VirtualAeroGlass" >nul 2>&1
        > "%ProgramData%\VirtualAeroGlass\tls_fix.done" echo OK
    )
    if "%QUIET%"=="0" pause
    exit /b 0
)

set "NATIVE_PF=%ProgramFiles%"
if defined ProgramW6432 set "NATIVE_PF=%ProgramW6432%"
set "ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 set "ARCH=x86"
set "AGENT_EXE="
if /I "%ARCH%"=="x86" (
    if exist "%ROOT%agent\vag-agent-x86.exe" set "AGENT_EXE=%ROOT%agent\vag-agent-x86.exe"
) else (
    if exist "%ROOT%agent\vag-agent.exe" set "AGENT_EXE=%ROOT%agent\vag-agent.exe"
)
if not defined AGENT_EXE if exist "%SCRIPT_DIR%vag-agent.exe" set "AGENT_EXE=%SCRIPT_DIR%vag-agent.exe"
if not defined AGENT_EXE if exist "%NATIVE_PF%\Virtual Aero Glass\vag-agent.exe" set "AGENT_EXE=%NATIVE_PF%\Virtual Aero Glass\vag-agent.exe"

if defined AGENT_EXE if exist "%AGENT_EXE%" (
    echo Using installed Guest Agent for instant in-process TLS 1.2 + Root CA configuration...
    "%AGENT_EXE%" --apply-tls-fix
    if not errorlevel 1 (
        echo.
        echo Modern HTTPS ^(TLS 1.2 + Root CA^) configuration completed!
        echo NOTE: Restart Windows so Schannel activates TLS 1.2 system-wide.
        if "%QUIET%"=="0" pause
        exit /b 0
    )
    echo [WARN] Guest Agent --apply-tls-fix returned an error; falling back to script mode...
    echo.
)

echo [1/4] Enabling Schannel TLS 1.1 and TLS 1.2 client protocols...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client" /v DisabledByDefault /t REG_DWORD /d 0 /f >nul
if errorlevel 1 goto :fail
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client" /v Enabled /t REG_DWORD /d 1 /f >nul
if errorlevel 1 goto :fail
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client" /v DisabledByDefault /t REG_DWORD /d 0 /f >nul
if errorlevel 1 goto :fail
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client" /v Enabled /t REG_DWORD /d 1 /f >nul
if errorlevel 1 goto :fail

echo [2/4] Enabling TLS 1.1 and TLS 1.2 in WinHTTP and Internet Settings ^(0xA80^)...
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" /v DefaultSecureProtocols /t REG_DWORD /d 2688 /f >nul
if errorlevel 1 goto :fail
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v SecureProtocols /t REG_DWORD /d 2688 /f >nul
if errorlevel 1 goto :fail
if exist "%SystemRoot%\SysWOW64" (
    reg add "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" /v DefaultSecureProtocols /t REG_DWORD /d 2688 /f >nul
    reg add "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings" /v SecureProtocols /t REG_DWORD /d 2688 /f >nul
)
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v SecureProtocols /t REG_DWORD /d 2688 /f >nul 2>&1

echo [3/4] Checking Windows TLS 1.2 prerequisite update status...
set "WINHTTP_VER="
set "SCHANNEL_VER="
call :get_sys_dll_version "winhttp.dll" WINHTTP_VER
call :get_sys_dll_version "schannel.dll" SCHANNEL_VER
if defined WINHTTP_VER echo       winhttp.dll version: %WINHTTP_VER%
if defined SCHANNEL_VER echo       schannel.dll version: %SCHANNEL_VER%

set "KB_PRESENT=0"
if "%WIN_VER%"=="6.1" goto :check_win7
if "%WIN_VER%"=="6.0" goto :check_vista
goto :after_kb_check

:check_win7
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages" 2>nul | findstr /I "KB3140245 KB3125574" >nul
if not errorlevel 1 set "KB_PRESENT=1"
if "%KB_PRESENT%"=="0" if defined WINHTTP_VER (
    for /f "tokens=4 delims=." %%R in ("%WINHTTP_VER%") do (
        if %%R GEQ 23375 set "KB_PRESENT=1"
    )
)
if "%KB_PRESENT%"=="1" (
    echo       [OK] Windows 7 TLS 1.2 WinHTTP update ^(KB3140245 or superseding rollup^) detected.
) else (
    echo       [NOTE] KB3140245 was not detected ^(winhttp.dll %WINHTTP_VER%^).
    echo              Registry keys were applied, but WinHTTP default TLS 1.2 on Windows 7 SP1
    echo              also requires Microsoft update KB3140245 ^(available from Microsoft Update Catalog^).
)
goto :after_kb_check

:check_vista
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages" 2>nul | findstr /I "KB4019276" >nul
if not errorlevel 1 set "KB_PRESENT=1"
if "%KB_PRESENT%"=="0" if defined SCHANNEL_VER (
    for /f "tokens=4 delims=." %%R in ("%SCHANNEL_VER%") do (
        if %%R GEQ 24088 set "KB_PRESENT=1"
    )
)
if "%KB_PRESENT%"=="1" (
    echo       [OK] Windows Vista / Server 2008 TLS 1.2 update ^(KB4019276^) detected.
) else (
    echo       [NOTE] KB4019276 was not detected.
    echo              Windows Vista SP2 requires KB4019276 ^(Server 2008 SP2 TLS 1.2 update^) in addition
    echo              to these registry keys for native Schannel TLS 1.2 support.
)

:after_kb_check

echo [4/4] Importing bundled Root CA certificates ^(if present^)...
set "CERTS_IMPORTED=0"
set "CERTS_FAILED=0"
if exist "%ROOT%certs\roots.sst" (
    echo       Importing certs\roots.sst into Trusted Root Certification Authorities...
    certutil -addstore -f Root "%ROOT%certs\roots.sst" >nul 2>&1
    if errorlevel 1 (
        echo       [WARN] certutil returned an error while importing certs\roots.sst.
        set /a CERTS_FAILED+=1
    ) else (
        set /a CERTS_IMPORTED+=1
    )
)
if exist "%ROOT%certs\*.cer" (
    for %%C in ("%ROOT%certs\*.cer") do (
        certutil -addstore -f Root "%%~fC" >nul 2>&1
        if errorlevel 1 (
            set /a CERTS_FAILED+=1
        ) else (
            set /a CERTS_IMPORTED+=1
        )
    )
)
if exist "%ROOT%certs\*.crt" (
    for %%C in ("%ROOT%certs\*.crt") do (
        certutil -addstore -f Root "%%~fC" >nul 2>&1
        if errorlevel 1 (
            set /a CERTS_FAILED+=1
        ) else (
            set /a CERTS_IMPORTED+=1
        )
    )
)
if "%CERTS_IMPORTED%"=="0" if "%CERTS_FAILED%"=="0" (
    echo       No bundled Root CA files found in "%ROOT%certs\".
) else (
    echo       Imported %CERTS_IMPORTED% Root CA bundle^(s^)/certificate^(s^) ^(failed: %CERTS_FAILED%^).
)

if defined ProgramData (
    if not exist "%ProgramData%\VirtualAeroGlass" mkdir "%ProgramData%\VirtualAeroGlass" >nul 2>&1
    if not "%CERTS_IMPORTED%"=="0" if exist "%ROOT%certs\BUNDLE_VERSION.txt" (
        copy /Y "%ROOT%certs\BUNDLE_VERSION.txt" "%ProgramData%\VirtualAeroGlass\root_certs.version" >nul 2>&1
    )
    > "%ProgramData%\VirtualAeroGlass\tls_fix.done" echo OK
)

echo.
echo Modern HTTPS ^(TLS 1.2 + Root CA^) configuration completed!
echo NOTE: Restart Windows so Schannel activates TLS 1.2 system-wide.
if "%QUIET%"=="0" pause
exit /b 0

:get_sys_dll_version
setlocal
set "GSV_DLL=%~1"
set "GSV_VAR=%~2"
set "GSV_VAL="
set "GSV_OUT=%TEMP%\vag_ver_%RANDOM%_%RANDOM%.log"

if defined AGENT_EXE if exist "%AGENT_EXE%" (
    "%AGENT_EXE%" --file-version "%SystemRoot%\System32\%GSV_DLL%" "%GSV_OUT%" >nul 2>&1
    call :gsv_read_file "%GSV_OUT%" GSV_VAL
    if defined GSV_OUT if exist "%GSV_OUT%" del /f /q "%GSV_OUT%" >nul 2>&1
)
if defined GSV_VAL goto :gsv_done

if exist "%SYSNATIVE%\WindowsPowerShell\v1.0\powershell.exe" (
    set "VAG_VER_PATH=%SystemRoot%\System32\%GSV_DLL%"
    "%SYSNATIVE%\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "if (Test-Path -LiteralPath $env:VAG_VER_PATH) { $v = (Get-Item -LiteralPath $env:VAG_VER_PATH).VersionInfo; '{0}.{1}.{2}.{3}' -f $v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart }" > "%GSV_OUT%" 2>nul
    call :gsv_read_file "%GSV_OUT%" GSV_VAL
    if defined GSV_OUT if exist "%GSV_OUT%" del /f /q "%GSV_OUT%" >nul 2>&1
)
if defined GSV_VAL goto :gsv_done

if exist "%SYSNATIVE%\wbem\wmic.exe" (
    set "GSV_WMIC_PATH=%SystemRoot:\=\\%\\System32\\%GSV_DLL%"
    call :gsv_run_wmic "%GSV_OUT%"
    call :gsv_read_file "%GSV_OUT%" GSV_VAL
    if defined GSV_OUT if exist "%GSV_OUT%" del /f /q "%GSV_OUT%" >nul 2>&1
)

:gsv_done
if defined GSV_OUT if exist "%GSV_OUT%" del /f /q "%GSV_OUT%" >nul 2>&1
endlocal & set "%GSV_VAR%=%GSV_VAL%" & exit /b 0

:gsv_run_wmic
"%SYSNATIVE%\wbem\wmic.exe" datafile where "name='%GSV_WMIC_PATH%'" get Version /value 2>nul | "%SYSNATIVE%\findstr.exe" /I "Version=" > "%~1"
exit /b 0

:gsv_read_file
setlocal
set "GSR_FILE=%~1"
set "GSR_VAR=%~2"
set "GSR_VAL="
if exist "%GSR_FILE%" (
    for /f "usebackq tokens=1,* delims==" %%A in ("%GSR_FILE%") do (
        if /I "%%A"=="Version" (
            for /f "delims=" %%C in ("%%B") do (
                if not defined GSR_VAL set "GSR_VAL=%%C"
            )
        ) else if "%%B"=="" (
            for /f "delims=" %%C in ("%%A") do (
                if not defined GSR_VAL set "GSR_VAL=%%C"
            )
        )
    )
)
endlocal & set "%GSR_VAR%=%GSR_VAL%" & exit /b 0

:fail
if defined ProgramData (
    if not exist "%ProgramData%\VirtualAeroGlass" mkdir "%ProgramData%\VirtualAeroGlass" >nul 2>&1
    > "%ProgramData%\VirtualAeroGlass\tls_fix.done" echo FAIL
)
echo.
echo ERROR: Failed to update TLS 1.2 registry settings.
if "%QUIET%"=="0" pause
exit /b 1
