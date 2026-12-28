@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem Virtual Aero Glass Express Post-Install Script (Win2k / XP x86 & x64 / Server 2003 / Longhorn Pre-Reset)
rem Pure ASCII, NT 5.x-safe: NO bcdedit, NO pnputil, NO icacls, NO dism, NO Task Scheduler 2.0.
rem Executed from a local disk copy (%SystemDrive%\vag\express\xp-post-install.cmd)
rem so ejecting the Express Setup ISO once vag-agent connects cannot truncate execution.

set "MEDIA=%~1"
if "%MEDIA%"=="" set "MEDIA=%~d0"
if "%MEDIA:~-1%"=="\" set "MEDIA=%MEDIA:~0,-1%"
set "SELF_DIR=%~dp0"

set "VAG_ROOT=%SystemDrive%\vag"
set "LOCAL_EXPRESS=%VAG_ROOT%\express\"
if /I not "%SELF_DIR%"=="%LOCAL_EXPRESS%" (
    if not exist "%VAG_ROOT%\express" mkdir "%VAG_ROOT%\express" >nul 2>&1
    copy /y "%SELF_DIR%*.*" "%VAG_ROOT%\express\" >nul 2>&1
    attrib -r "%VAG_ROOT%\express\*.*" >nul 2>&1
    if exist "%VAG_ROOT%\express\xp-post-install.cmd" (
        call "%VAG_ROOT%\express\xp-post-install.cmd" "%MEDIA%"
        exit /b !ERRORLEVEL!
    )
)

set "LOG_DIR=%VAG_ROOT%\logs"
set "LOG=%LOG_DIR%\express-post-install.log"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1

call :log "=== Virtual Aero Glass NT5/XP Express Post-Install started ==="
call :log "Script dir: %SELF_DIR%, Media root: %MEDIA%"

set "VAG_GUEST=windows"
set "VAG_ARCH=unknown"
set "VAG_BUILD=0"
set "VAG_GUEST_TOOLS=auto"
set "VAG_WITH_HARNESS=0"
set "VAG_DEV_PROFILE=1"
set "VAG_AUTO_REBOOT=1"
set "VAG_USERNAME="
set "VAG_PASSWORD="
set "NEEDS_REBOOT=0"

set "CFG_FILE=%SELF_DIR%express.cfg"
if not exist "%CFG_FILE%" set "CFG_FILE=%MEDIA%\express\express.cfg"
if exist "%CFG_FILE%" (
    for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%CFG_FILE%") do (
        if not "%%A"=="" set "%%A=%%B"
    )
    call :log "Loaded express.cfg (%CFG_FILE%): guest=!VAG_GUEST! arch=!VAG_ARCH! build=!VAG_BUILD! user=!VAG_USERNAME! tools=!VAG_GUEST_TOOLS! harness=!VAG_WITH_HARNESS!"
    if /I "%CFG_FILE%"=="%SELF_DIR%express.cfg" if defined SELF_DIR if exist "%SELF_DIR%express.cfg" del /f /q "%SELF_DIR%express.cfg" >nul 2>&1
)

set "RUNTIME_ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 set "RUNTIME_ARCH=x86"

set "NT_BUILD=0"
for /f "tokens=3" %%B in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber 2^>nul ^| findstr /I "CurrentBuildNumber"') do (
    set "NT_BUILD=%%B"
)
if "%NT_BUILD%"=="0" set "NT_BUILD=%VAG_BUILD%"
set /a "NT_BUILD_NUM=NT_BUILD+0" >nul 2>&1
call :log "Detected NT CurrentBuildNumber=%NT_BUILD_NUM% (arch=%RUNTIME_ARCH%)"

rem --- 1. NT5/XP footprint & power ergonomics ---
call :log "Disabling hibernation, screen saver, and System Restore..."
powercfg /hibernate off >>"%LOG%" 2>&1
reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /t REG_SZ /d 0 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v PagingFiles /t REG_MULTI_SZ /d "%SystemDrive%\pagefile.sys 256 512" /f >>"%LOG%" 2>&1

if "%VAG_DEV_PROFILE%"=="1" (
    call :log "Silencing Security Center & Automatic Updates notifications..."
    reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v AntiVirusDisableNotify /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v FirewallDisableNotify /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v UpdatesDisableNotify /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
)

rem --- 1.5 Create requested local Administrator user & configure AutoLogon ---
if defined VAG_USERNAME if /I not "%VAG_USERNAME%"=="Administrator" (
    call :log "Creating local administrator account %VAG_USERNAME% and configuring AutoLogon..."
    net user "%VAG_USERNAME%" >nul 2>&1
    if errorlevel 1 (
        if "%VAG_PASSWORD%"=="" (
            net user "%VAG_USERNAME%" /add >>"%LOG%" 2>&1
        ) else (
            net user "%VAG_USERNAME%" "%VAG_PASSWORD%" /add >>"%LOG%" 2>&1
        )
    )
    net accounts /maxpwage:unlimited >>"%LOG%" 2>&1

    rem Resolve localized Administrators group name via Well-Known SID S-1-5-32-544 (locale-independent).
    set "ADM_GROUP="
    call :resolve_admin_group ADM_GROUP
    if not defined ADM_GROUP set "ADM_GROUP=Administrators"
    call :log "Adding %VAG_USERNAME% to local group !ADM_GROUP!..."
    net localgroup "!ADM_GROUP!" "%VAG_USERNAME%" /add >>"%LOG%" 2>&1

    reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d "1" /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v ForceAutoLogon /t REG_SZ /d "1" /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName /t REG_SZ /d "%VAG_USERNAME%" /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName /t REG_SZ /d "%COMPUTERNAME%" /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d "%VAG_PASSWORD%" /f >>"%LOG%" 2>&1
    reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoLogonCount /f >>"%LOG%" 2>&1
    set "NEEDS_REBOOT=1"
)

rem --- 2. Stage & run optional Harness BEFORE Guest Tools starts vag-agent ---
if "%VAG_WITH_HARNESS%"=="1" (
    if exist "%MEDIA%\harness\install-harness-xp.cmd" (
        call :log "Staging NT5/XP harness directory from %MEDIA%\harness to %VAG_ROOT%\harness..."
        if not exist "%VAG_ROOT%\harness" mkdir "%VAG_ROOT%\harness" >nul 2>&1
        xcopy /E /I /Y "%MEDIA%\harness\*" "%VAG_ROOT%\harness" >>"%LOG%" 2>&1
        attrib -R "%VAG_ROOT%\harness\*" /S >nul 2>&1
        call :log "Invoking staged harness installer..."
        call "%VAG_ROOT%\harness\install-harness-xp.cmd" "%VAG_ROOT%\harness" >>"%LOG%" 2>&1
        call :log "Harness installer exited with rc=!ERRORLEVEL!"
    )
)

rem --- 3. Stage & install Guest Tools / Agent locally ---
rem Copy %MEDIA%\tools to %VAG_ROOT%\tools first so Setup.exe / vag-agent never read
rem optical media after staging (immune to host eject once vag-agent connects).
set "TOOLS_RC=0"
if /I "%VAG_GUEST_TOOLS%"=="skip" (
    call :log "Guest Tools installation skipped by configuration."
    goto :after_tools
)

set "MEDIA_TOOLS=%MEDIA%\tools"
set "AGENT_NAME=vag-agent-x86.exe"
if /I "%RUNTIME_ARCH%"=="x64" set "AGENT_NAME=vag-agent.exe"

if not exist "%MEDIA_TOOLS%\Setup.exe" if not exist "%MEDIA_TOOLS%\agent\%AGENT_NAME%" if not exist "%MEDIA_TOOLS%\%AGENT_NAME%" (
    call :log "No compatible Guest Tools binary found under %MEDIA_TOOLS% (arch=%RUNTIME_ARCH%); skipping."
    goto :after_tools
)

set "TOOLS_DIR=%VAG_ROOT%\tools"
call :log "Staging Guest Tools from %MEDIA_TOOLS% to %TOOLS_DIR%..."
if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%" >nul 2>&1
xcopy /E /I /Y "%MEDIA_TOOLS%\*" "%TOOLS_DIR%" >>"%LOG%" 2>&1
attrib -R "%TOOLS_DIR%\*" /S >nul 2>&1

set "HARNESS_FLAG="
if "%VAG_WITH_HARNESS%"=="1" set "HARNESS_FLAG=/enable-dev-harness"

if exist "%TOOLS_DIR%\Setup.exe" (
    call :log "Running staged Setup.exe /quiet /norestart /nodriver %HARNESS_FLAG%"
    "%TOOLS_DIR%\Setup.exe" /quiet /norestart /nodriver %HARNESS_FLAG% >>"%LOG%" 2>&1
    set "TOOLS_RC=!ERRORLEVEL!"
    call :log "Setup.exe exited with rc=!TOOLS_RC!"
    if "!TOOLS_RC!"=="3010" set "NEEDS_REBOOT=1"
    goto :after_tools
)

set "AGENT_SRC="
if exist "%TOOLS_DIR%\agent\%AGENT_NAME%" set "AGENT_SRC=%TOOLS_DIR%\agent\%AGENT_NAME%"
if not defined AGENT_SRC if exist "%TOOLS_DIR%\%AGENT_NAME%" set "AGENT_SRC=%TOOLS_DIR%\%AGENT_NAME%"

if defined AGENT_SRC (
    set "NATIVE_PF=%ProgramFiles%"
    if defined ProgramW6432 set "NATIVE_PF=%ProgramW6432%"
    set "AGENT_DIR=!NATIVE_PF!\Virtual Aero Glass"
    if not exist "!AGENT_DIR!" mkdir "!AGENT_DIR!" >nul 2>&1
    copy /Y "!AGENT_SRC!" "!AGENT_DIR!\%AGENT_NAME%" >>"%LOG%" 2>&1
    attrib -R "!AGENT_DIR!\%AGENT_NAME%" >nul 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v VirtualAeroGlassAgent /t REG_SZ /d "\"!AGENT_DIR!\%AGENT_NAME%\"" /f >>"%LOG%" 2>&1
    call :log "Installed standalone %AGENT_NAME% to !AGENT_DIR! and registered HKLM Run."
    start "" "!AGENT_DIR!\%AGENT_NAME%"
    goto :after_tools
)

call :log "No compatible staged Guest Tools binary found under %TOOLS_DIR%; skipping."

:after_tools

rem --- 4. Completion sentinel & registry marker (100%% local disk, no optical media dependency) ---
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v Completed /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v Guest /t REG_SZ /d "%VAG_GUEST%" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v Build /t REG_SZ /d "%NT_BUILD_NUM%" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v ToolsExitCode /t REG_DWORD /d %TOOLS_RC% /f >>"%LOG%" 2>&1

(
    echo Completed=1
    echo Guest=%VAG_GUEST%
    echo Arch=%RUNTIME_ARCH%
    echo Build=%NT_BUILD_NUM%
    echo ToolsExitCode=%TOOLS_RC%
    echo NeedsReboot=%NEEDS_REBOOT%
) > "%VAG_ROOT%\express-complete.txt"

call :log "=== NT5/XP Express Post-Install finished (NEEDS_REBOOT=%NEEDS_REBOOT%) ==="

if "%NEEDS_REBOOT%"=="1" if "%VAG_AUTO_REBOOT%"=="1" (
    call :log "Scheduling final reboot in 5 seconds..."
    shutdown -r -f -t 5 -c "Virtual Aero Glass Express Install complete" >>"%LOG%" 2>&1
)

exit /b 0

:resolve_admin_group
setlocal DisableDelayedExpansion
set "RAG_VAR=%~1"
set "RAG_VAL="
set "RAG_AGENT_NAME=vag-agent-x86.exe"
if /I "%RUNTIME_ARCH%"=="x64" set "RAG_AGENT_NAME=vag-agent.exe"
set "RAG_AGENT="
if exist "%MEDIA%\tools\agent\%RAG_AGENT_NAME%" set "RAG_AGENT=%MEDIA%\tools\agent\%RAG_AGENT_NAME%"
if not defined RAG_AGENT if exist "%MEDIA%\tools\%RAG_AGENT_NAME%" set "RAG_AGENT=%MEDIA%\tools\%RAG_AGENT_NAME%"
if not defined RAG_AGENT if exist "%VAG_ROOT%\tools\agent\%RAG_AGENT_NAME%" set "RAG_AGENT=%VAG_ROOT%\tools\agent\%RAG_AGENT_NAME%"
if not defined RAG_AGENT if exist "%VAG_ROOT%\tools\%RAG_AGENT_NAME%" set "RAG_AGENT=%VAG_ROOT%\tools\%RAG_AGENT_NAME%"
set "RAG_OUT=%TEMP%\vag_adm_sid_%RANDOM%_%RANDOM%.log"
if defined RAG_AGENT (
    "%RAG_AGENT%" --resolve-admin-group "%RAG_OUT%" >nul 2>&1
    if exist "%RAG_OUT%" (
        for /f "usebackq delims=" %%G in ("%RAG_OUT%") do (
            if not defined RAG_VAL set "RAG_VAL=%%G"
        )
    )
)
if not defined RAG_VAL if exist "%SystemRoot%\System32\wbem\wmic.exe" (
    "%SystemRoot%\System32\wbem\wmic.exe" group where "SID='S-1-5-32-544'" get Name /value 2>nul | findstr /I "Name=" > "%RAG_OUT%"
    if exist "%RAG_OUT%" (
        for /f "usebackq tokens=1,* delims==" %%A in ("%RAG_OUT%") do (
            if /I "%%A"=="Name" for /f "delims=" %%C in ("%%B") do (
                if not defined RAG_VAL set "RAG_VAL=%%C"
            )
        )
    )
)
if defined RAG_OUT if exist "%RAG_OUT%" del /f /q "%RAG_OUT%" >nul 2>&1
endlocal & set "%RAG_VAR%=%RAG_VAL%" & exit /b 0

:log
setlocal EnableDelayedExpansion
set "LOG_MSG=%~1"
echo [%DATE% %TIME%] !LOG_MSG!>>"%LOG%"
endlocal
exit /b 0
