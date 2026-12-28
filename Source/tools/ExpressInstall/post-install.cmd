@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem Virtual Aero Glass Express Post-Install Script (Longhorn Post-Reset .. Windows 11+)
rem Pure ASCII, locale-independent (Well-Known SIDs + continuous NT build thresholds).
rem Executed from a local disk copy (%SystemDrive%\vag\express\post-install.cmd)
rem so ejecting the Express Setup ISO once vag-agent connects cannot truncate execution.

set "MEDIA=%~1"
if "%MEDIA%"=="" set "MEDIA=%~d0"
if "%MEDIA:~-1%"=="\" set "MEDIA=%MEDIA:~0,-1%"
set "SELF_DIR=%~dp0"

set "VAG_ROOT=%SystemDrive%\vag"
set "LOG_DIR=%VAG_ROOT%\logs"
set "LOG=%LOG_DIR%\express-post-install.log"
set "LOCK_FILE=%VAG_ROOT%\express.lockfile"
set "STATE_FILE=%VAG_ROOT%\express-state.cfg"
set "SYSNATIVE=%SystemRoot%\System32"
if defined PROCESSOR_ARCHITEW6432 if exist "%SystemRoot%\Sysnative\cmd.exe" set "SYSNATIVE=%SystemRoot%\Sysnative"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1

rem Idempotency & elevation guards:
rem 1) If already completed, exit immediately (handles overlapping task / RunOnce triggers).
if exist "%VAG_ROOT%\express-complete.txt" (
    call :log "Express Post-Install already completed (%VAG_ROOT%\express-complete.txt exists); skipping."
    exit /b 0
)

rem 2) Require administrative/SYSTEM privileges BEFORE acquiring the lock so a UAC-filtered
rem    FirstLogonCommands caller cannot block the elevated SYSTEM scheduled task.
net session >nul 2>&1
if errorlevel 1 (
    call :log "Non-elevated token detected; deferring to elevated SYSTEM scheduled task."
    exit /b 0
)

rem 3) OS-reaped exclusive file lock prevents concurrent double-execution and auto-releases
rem    if the VM crashes or hard-reboots during Phase 1 DISM (never leaves a wedged lock).
if defined VAG_ROOT if exist "%VAG_ROOT%\express.lock" rmdir /s /q "%VAG_ROOT%\express.lock" >nul 2>&1
set "LOCK_ACQUIRED=0"
set "MAIN_RC=0"
2>nul (
    9>>"%LOCK_FILE%" (
        set "LOCK_ACQUIRED=1"
        call :main_locked
        set "MAIN_RC=!ERRORLEVEL!"
    )
)
if "!LOCK_ACQUIRED!"=="0" (
    call :log "Another Express Post-Install instance holds %LOCK_FILE%; skipping duplicate run."
    exit /b 0
)
if defined LOCK_FILE if exist "%LOCK_FILE%" del /f /q "%LOCK_FILE%" >nul 2>&1
exit /b !MAIN_RC!

:main_locked

rem Keep VAGExpressPostInstall registered until express-complete.txt is written at the end
rem so multi-phase Win7 SP1 update installations resume cleanly after reboot.

call :log "=== Virtual Aero Glass Express Post-Install started ==="
call :log "Script dir: %SELF_DIR%, Media root: %MEDIA%"

rem Detect native architecture early for OOBE guard & agent binary resolution.
set "RUNTIME_ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 set "RUNTIME_ARCH=x86"
set "NATIVE_PF=%ProgramFiles%"
if defined ProgramW6432 set "NATIVE_PF=%ProgramW6432%"

rem Defaults (read-only load of express.cfg before OOBE guard so VAG_USERNAME is known).
set "VAG_GUEST=windows"
set "VAG_ARCH=unknown"
set "VAG_BUILD=0"
set "VAG_GUEST_TOOLS=auto"
set "VAG_WITH_HARNESS=0"
set "VAG_DEV_PROFILE=1"
set "VAG_COMPACT_OS=off"
set "VAG_CLEANUP_DISM=0"
set "VAG_AUTO_REBOOT=1"
set "VAG_KEEP_AUTOLOGON=1"
set "VAG_ENABLE_AERO=1"
set "VAG_USERNAME="
set "VAG_LOCAL_STAGED=0"
set "NEEDS_REBOOT=0"
set "TOOLS_RC=0"

set "CFG_FILE=%SELF_DIR%express.cfg"
if not exist "%CFG_FILE%" set "CFG_FILE=%MEDIA%\express\express.cfg"
if exist "%CFG_FILE%" (
    for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%CFG_FILE%") do (
        if not "%%A"=="" set "%%A=%%B"
    )
    call :log "Loaded express.cfg (%CFG_FILE%): guest=!VAG_GUEST! arch=!VAG_ARCH! build=!VAG_BUILD! tools=!VAG_GUEST_TOOLS! harness=!VAG_WITH_HARNESS! keepAutoLogon=!VAG_KEEP_AUTOLOGON! enableAero=!VAG_ENABLE_AERO!"
)

if /I "%VAG_ARCH%"=="unknown" set "VAG_ARCH=%RUNTIME_ARCH%"

rem Query actual running NT build number via registry (100%% locale-independent).
set "NT_BUILD=0"
for /f "tokens=3" %%B in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber 2^>nul ^| findstr /I "CurrentBuildNumber"') do (
    set "NT_BUILD=%%B"
)
if "%NT_BUILD%"=="0" set "NT_BUILD=%VAG_BUILD%"
set /a "NT_BUILD_NUM=NT_BUILD+0" >nul 2>&1
call :log "Detected NT CurrentBuildNumber=%NT_BUILD_NUM% (arch=%RUNTIME_ARCH%)"

rem P0 Win10 OOBE guard: Win10 logs hidden defaultuser0 into Session 1 during OOBE, triggering
rem VAGExpressPostInstall (<LogonTrigger>) BEFORE oobeSystem creates the real user account.
rem Bail out cleanly WITHOUT touching state, staging, rebooting, or deleting unattend.xml!
if not "%VAG_IN_SETUPCOMPLETE%"=="1" (
    call :check_oobe_guard
    if errorlevel 2 (
        call :log "=== Deferring Express Post-Install until Windows OOBE finishes ==="
        exit /b 0
    )
)

rem Grant Administrators (*S-1-5-32-544) and SYSTEM (*S-1-5-18) full control using Well-Known SIDs.
"%SYSNATIVE%\icacls.exe" "%VAG_ROOT%" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F" /T /C >nul 2>&1

rem Load multi-phase state if resuming after a Phase 1/2 reboot or Aero retry.
set "PHASE=0"
set "REBOOTS=0"
set "MAX_REBOOTS=3"
set "AERO_ATTEMPTS=0"
if exist "%STATE_FILE%" (
    for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%STATE_FILE%") do (
        if /I "%%A"=="PHASE" set /a "PHASE=%%B+0" >nul 2>&1
        if /I "%%A"=="REBOOTS" set /a "REBOOTS=%%B+0" >nul 2>&1
        if /I "%%A"=="AERO_ATTEMPTS" set /a "AERO_ATTEMPTS=%%B+0" >nul 2>&1
        if /I "%%A"=="TOOLS_RC" set /a "TOOLS_RC=%%B+0" >nul 2>&1
    )
    call :log "Resumed Express state: PHASE=!PHASE! REBOOTS=!REBOOTS! MAX_REBOOTS=!MAX_REBOOTS! AERO_ATTEMPTS=!AERO_ATTEMPTS! TOOLS_RC=!TOOLS_RC!"
)

rem Ensure offline updates, tools, and optional harness are staged locally on %VAG_ROOT% before
rem signaling staged=true (P0-1: ISO purge only happens once post-OOBE local copy is verified).
set "MEDIA_UPDATES=%MEDIA%\updates"
set "UPDATES_DIR=%VAG_ROOT%\updates"
call :stage_updates_local
set "TOOLS_DIR=%VAG_ROOT%\tools"
if /I not "%VAG_GUEST_TOOLS%"=="skip" call :stage_tools_local
if "%VAG_WITH_HARNESS%"=="1" call :stage_harness_local

set "IS_OFFLINE_UPDATES_OS=0"
if %NT_BUILD_NUM% EQU 7601 set "IS_OFFLINE_UPDATES_OS=1"
if %NT_BUILD_NUM% EQU 6002 set "IS_OFFLINE_UPDATES_OS=1"

set "STAGED_UPD_TOTAL=0"
set "PENDING_UPD_TOTAL=0"
set "PENDING_UPD_LIST="
if "%IS_OFFLINE_UPDATES_OS%"=="1" if !PHASE! LSS 2 call :scan_pending_updates

call :verify_local_staging
call :resolve_driver_routing
call :compute_aero_eligibility
call :emit_initial_phase_telemetry

if !PHASE! GEQ 3 goto :phase3_aero_and_finalize

rem --- 1. Disk footprint & VM power ergonomics ---
call :log "Disabling hibernation and idle sleep timeouts..."
powercfg -h off >>"%LOG%" 2>&1
powercfg /change standby-timeout-ac 0 >>"%LOG%" 2>&1
powercfg /change monitor-timeout-ac 0 >>"%LOG%" 2>&1
powercfg /change disk-timeout-ac 0 >>"%LOG%" 2>&1

call :log "Disabling System Restore and capping pagefile (512-1024 MB)..."
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v DisableSR /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v PagingFiles /t REG_MULTI_SZ /d "%SystemDrive%\pagefile.sys 512 1024" /f >>"%LOG%" 2>&1

rem Disable screen saver for headless / unattended sessions.
reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /t REG_SZ /d 0 /f >>"%LOG%" 2>&1

rem --- 2. Optional development / benchmark hygiene ---
if "%VAG_DEV_PROFILE%"=="1" (
    call :log "Applying dev/test profile (disable automatic Windows Update restarts)..."
    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v AUOptions /t REG_DWORD /d 2 /f >>"%LOG%" 2>&1
)

rem --- 3. Optional CompactOS (Win10/11+) and DISM component cleanup ---
if /I "%VAG_COMPACT_OS%"=="always" (
    if %NT_BUILD_NUM% GEQ 10240 (
        call :log "Enabling CompactOS (compact.exe /compactos:always)..."
        compact.exe /compactos:always >>"%LOG%" 2>&1
    )
)

if "%VAG_CLEANUP_DISM%"=="1" (
    if %NT_BUILD_NUM% GEQ 9600 (
        rem Win8.1 (9600), Win10, Win11+ support /ResetBase.
        call :log "Running DISM StartComponentCleanup /ResetBase (build %NT_BUILD_NUM%)..."
        dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase >>"%LOG%" 2>&1
    ) else if %NT_BUILD_NUM% GEQ 9200 (
        rem Win8.0 (9200) does NOT support /ResetBase (returns Error 87).
        call :log "Running DISM StartComponentCleanup without /ResetBase (Win8.0 build %NT_BUILD_NUM%)..."
        dism.exe /Online /Cleanup-Image /StartComponentCleanup >>"%LOG%" 2>&1
    ) else (
        call :log "Skipping DISM StartComponentCleanup on pre-Win8 build %NT_BUILD_NUM%"
    )
)

rem --- 3b. Vista SP2 (6002) & Win7 SP1 (7601) 3-Phase Offline Updates Pipeline ---
rem Phase 1: check CBS CurrentState == 0x70 (112) for every staged .msu/.cab; if all updates
rem          were already applied during WinPE <servicing>, skip Phase 1 and its reboot completely.
rem          Otherwise apply remaining .cab/.msu payloads via DISM /Add-Package (Win7) or
rem          start "" /wait pkgmgr.exe /ip /m:<cab> /quiet /norestart (Vista SP2, no dism.exe),
rem          then in the SAME boot pre-import driver test certs, enable TESTSIGNING,
rem          pre-install display driver (viogpu3d + viofs on Win7, vista-<arch> viogpu3d on Vista),
rem          write Schannel TLS 1.2 keys, and trigger ONE reboot.
rem Phase 2: after reboot (or immediately if WinPE <servicing> applied all updates),
rem          InstallTools.bat finishes Guest Tools (/nowinsat) and WinFsp + VirtioFsSvc on Win7 SP1.
rem Phase 3: Session-1+ Aero Glass assessment (--run-aero-setup-from-system, AERO_ATTEMPTS < 2)
rem          followed by --finalize-express (LSA migration/clear + Panther/ConfigSetRoot scrub).
if "%IS_OFFLINE_UPDATES_OS%"=="1" if !PHASE! GEQ 2 (
    call :log "=== Express Phase 2: Resuming after offline updates reboot (build %NT_BUILD_NUM%) ==="
)
if "%IS_OFFLINE_UPDATES_OS%"=="1" if !PHASE! LSS 2 if !STAGED_UPD_TOTAL! GTR 0 (
    if !PENDING_UPD_TOTAL! EQU 0 (
        call :log "=== Express Phase 1 skipped: all !STAGED_UPD_TOTAL! staged update(s) already installed in CBS (CurrentState=0x70); proceeding directly to Phase 2 ==="
    ) else if !REBOOTS! LSS !MAX_REBOOTS! (
        call :log "=== Express Phase 1: Installing !PENDING_UPD_TOTAL! pending offline update(s) of !STAGED_UPD_TOTAL! staged for NT build %NT_BUILD_NUM% (%UPDATES_DIR%) ==="
        set "NEED_INTERIM_REBOOT=0"
        set "MSU_TOTAL=!PENDING_UPD_TOTAL!"
        set "MSU_IDX=0"
        for /f "usebackq delims=" %%U in ("!PENDING_UPD_LIST!") do (
            if "!NEED_INTERIM_REBOOT!"=="0" (
                set /a "MSU_IDX+=1"
                call :extract_kb_label "%%U"
                call :report_phase installing_updates "!EKL_OUT!" !MSU_IDX! !MSU_TOTAL! ""
                call :install_single_update "%UPDATES_DIR%\%%U"
                if "!ERRORLEVEL!"=="2" set "NEED_INTERIM_REBOOT=1"
            )
        )
        if defined PENDING_UPD_LIST if exist "!PENDING_UPD_LIST!" del /f /q "!PENDING_UPD_LIST!" >nul 2>&1

        set "NEXT_PHASE=2"
        if "!NEED_INTERIM_REBOOT!"=="1" (
            set "NEXT_PHASE=1"
            call :log "Phase 1 requires interim SSU reboot before continuing remaining updates."
        ) else (
            call :log "Phase 1 updates applied; pre-staging driver cert, TESTSIGNING, display/storage drivers, and TLS 1.2 before single reboot..."
            call :stage_tools_local
            call :prestage_win7_drivers_and_tls
        )

        set /a "NEXT_REBOOTS=REBOOTS+1"
        (
            echo PHASE=!NEXT_PHASE!
            echo REBOOTS=!NEXT_REBOOTS!
            echo AERO_ATTEMPTS=!AERO_ATTEMPTS!
            echo TOOLS_RC=!TOOLS_RC!
        ) > "%STATE_FILE%"
        call :log "=== Express Phase 1 finished (NEXT_PHASE=!NEXT_PHASE! REBOOTS=!NEXT_REBOOTS!); scheduling reboot ==="
        call :report_phase rebooting "Applying Windows updates" !MSU_TOTAL! !MSU_TOTAL! ""
        if "%VAG_AUTO_REBOOT%"=="1" if not "%VAG_IN_SETUPCOMPLETE%"=="1" (
            "%SYSNATIVE%\shutdown.exe" /r /t 5 /c "Virtual Aero Glass Express Install - applying Windows updates" >>"%LOG%" 2>&1
        )
        exit /b 0
    ) else (
        call :log "[WARN] Reached MAX_REBOOTS (!MAX_REBOOTS!); proceeding directly to Phase 2 Guest Tools installation."
    )
)
if defined PENDING_UPD_LIST if exist "!PENDING_UPD_LIST!" del /f /q "!PENDING_UPD_LIST!" >nul 2>&1

rem --- 4. Stage & run optional Harness BEFORE Guest Tools starts vag-agent ---
if "%VAG_WITH_HARNESS%"=="1" (
    call :stage_harness_local
    set "HARNESS_DIR=%VAG_ROOT%\harness"
    if exist "!HARNESS_DIR!\install-harness.cmd" (
        call :log "Invoking staged harness installer: !HARNESS_DIR!\install-harness.cmd"
        call "!HARNESS_DIR!\install-harness.cmd" "!HARNESS_DIR!" >>"%LOG%" 2>&1
        call :log "Harness installer exited with rc=!ERRORLEVEL!"
    )
)

rem --- 5. Stage & install Guest Tools locally (continuous NT build driver routing) ---
rem Copy %MEDIA%\tools to %VAG_ROOT%\tools first (unless already staged during specialize)
rem so InstallTools.bat NEVER reads from optical media while executing.
set "TOOLS_RC=0"
if /I "%VAG_GUEST_TOOLS%"=="skip" (
    call :log "Guest Tools installation skipped by configuration."
    goto :after_tools
)

set "TOOLS_DIR=%VAG_ROOT%\tools"
call :stage_tools_local

set "TOOLS_BAT=%TOOLS_DIR%\InstallTools.bat"
if not exist "%TOOLS_BAT%" (
    if exist "%TOOLS_DIR%\tools\InstallTools.bat" set "TOOLS_BAT=%TOOLS_DIR%\tools\InstallTools.bat"
)

if not exist "%TOOLS_BAT%" (
    call :log "Staged Guest Tools installer missing under %TOOLS_DIR%; skipping."
    goto :after_tools
)

call :resolve_driver_routing
call :report_phase installing_drivers "Installing drivers and Guest Tools" 0 0 ""

set "HARNESS_FLAG="
if "%VAG_WITH_HARNESS%"=="1" set "HARNESS_FLAG=/enable-dev-harness"

set "TLS_FLAG="
if %NT_BUILD_NUM% LEQ 7601 set "TLS_FLAG=/tlsfix"

call :log "Invoking Guest Tools: %TOOLS_BAT% /quiet /norestart /nowinsat %TLS_FLAG% %DRIVER_FLAG% %HARNESS_FLAG%"
call "%TOOLS_BAT%" /quiet /norestart /nowinsat %TLS_FLAG% %DRIVER_FLAG% %HARNESS_FLAG% >>"%LOG%" 2>&1
set "TOOLS_RC=!ERRORLEVEL!"
call :log "Guest Tools exited with rc=!TOOLS_RC!"
if not "!TOOLS_RC!"=="0" if not "!TOOLS_RC!"=="3010" (
    call :log "[ERROR] Guest Tools installation failed with exit code !TOOLS_RC!"
    call :report_phase error "Guest Tools installation failed" 0 0 "InstallTools.bat exited with code !TOOLS_RC!"
    exit /b !TOOLS_RC!
)
if "!TOOLS_RC!"=="3010" set "NEEDS_REBOOT=1"
if "!TOOLS_RC!"=="0" (
    if "%IS_WIN7_WDDM%"=="1" if "%DRIVER_FLAG%"=="" if !PHASE! LSS 2 set "NEEDS_REBOOT=1"
    if "%IS_VISTA_WDDM%"=="1" if "%DRIVER_FLAG%"=="" if !PHASE! LSS 2 set "NEEDS_REBOOT=1"
)

:after_tools

rem If Phase 2 requires a reboot (e.g. Win7 WinFsp MSI or first-time viogpu3d activation),
rem reboot cleanly into Phase 3 while keeping VAGExpressPostInstall registered so Aero setup
rem and finalization run on the live viogpu3d boot with zero post-arrival reboot.
if "!NEEDS_REBOOT!"=="1" if !REBOOTS! LSS !MAX_REBOOTS! if "%VAG_AUTO_REBOOT%"=="1" if not "%VAG_IN_SETUPCOMPLETE%"=="1" (
    set /a "NEXT_REBOOTS=REBOOTS+1"
    (
        echo PHASE=3
        echo REBOOTS=!NEXT_REBOOTS!
        echo AERO_ATTEMPTS=!AERO_ATTEMPTS!
        echo TOOLS_RC=!TOOLS_RC!
    ) > "%STATE_FILE%"
    call :log "=== Express Phase 2 requires reboot into Phase 3 (NEXT_REBOOTS=!NEXT_REBOOTS!); keeping VAGExpressPostInstall ==="
    call :report_phase rebooting "Activating display driver" 0 0 ""
    "%SYSNATIVE%\shutdown.exe" /r /t 5 /c "Virtual Aero Glass Express Install - activating drivers" >>"%LOG%" 2>&1
    exit /b 0
)

:phase3_aero_and_finalize
call :log "=== Express Phase 3: Aero Glass verification and finalization (build %NT_BUILD_NUM%) ==="
set "AERO_RESULT=skipped"
call :compute_aero_eligibility
if "%SHOULD_RUN_AERO%"=="1" (
    if !AERO_ATTEMPTS! LSS 2 (
        set /a "NEXT_AERO_ATTEMPTS=AERO_ATTEMPTS+1"
        (
            echo PHASE=3
            echo REBOOTS=!REBOOTS!
            echo AERO_ATTEMPTS=!NEXT_AERO_ATTEMPTS!
            echo TOOLS_RC=!TOOLS_RC!
        ) > "%STATE_FILE%"
        call :report_phase enabling_aero "Running graphics assessment for Aero Glass" 0 0 ""
        call :run_aero_setup_phase
        if "!AERO_SHUTDOWN_DEFER!"=="1" (
            call :log "=== Deferring Express finalization due to in-progress system shutdown ==="
            exit /b 1115
        )
    ) else (
        call :log "[WARN] Reached Aero setup retry cap (AERO_ATTEMPTS=!AERO_ATTEMPTS!); continuing without Aero."
        set "AERO_RESULT=unavailable"
    )
)

rem --- 5b. Security finalization (safe LSA Secret migration or NULL clear + Panther unattend scrub) ---
call :run_finalize_express

rem Clean up staged .msu payloads and multi-phase state after completion to reclaim ~65 MiB.
if defined UPDATES_DIR if exist "%UPDATES_DIR%" rmdir /s /q "%UPDATES_DIR%" >nul 2>&1
if defined STATE_FILE if exist "%STATE_FILE%" del /f /q "%STATE_FILE%" >nul 2>&1

rem --- 6. Completion sentinel & registry marker (100%% local disk, no optical media dependency) ---
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v Completed /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v Guest /t REG_SZ /d "%VAG_GUEST%" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v Build /t REG_SZ /d "%NT_BUILD_NUM%" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v ToolsExitCode /t REG_DWORD /d %TOOLS_RC% /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VirtualAeroGlass\ExpressInstall" /v AeroResult /t REG_SZ /d "!AERO_RESULT!" /f >>"%LOG%" 2>&1

(
    echo Completed=1
    echo Guest=%VAG_GUEST%
    echo Arch=%RUNTIME_ARCH%
    echo Build=%NT_BUILD_NUM%
    echo ToolsExitCode=%TOOLS_RC%
    echo AeroResult=!AERO_RESULT!
    echo NeedsReboot=%NEEDS_REBOOT%
) > "%VAG_ROOT%\express-complete.txt"

"%SYSNATIVE%\schtasks.exe" /Delete /TN "VAGExpressPostInstall" /F >nul 2>&1
call :report_phase ready "aero_!AERO_RESULT!" 0 0 ""

call :log "=== Express Post-Install finished (NEEDS_REBOOT=%NEEDS_REBOOT% AERO_RESULT=!AERO_RESULT!) ==="

if "%NEEDS_REBOOT%"=="1" if !PHASE! LSS 3 if "%VAG_AUTO_REBOOT%"=="1" if not "%VAG_IN_SETUPCOMPLETE%"=="1" (
    call :log "Scheduling final reboot in 5 seconds..."
    "%SYSNATIVE%\shutdown.exe" /r /t 5 /c "Virtual Aero Glass Express Install complete" >>"%LOG%" 2>&1
)

exit /b 0

:resolve_agent_bin
set "VAG_AGENT_BIN=%NATIVE_PF%\Virtual Aero Glass\vag-agent.exe"
if exist "%VAG_AGENT_BIN%" exit /b 0
if /I "%RUNTIME_ARCH%"=="x86" (
    if exist "%VAG_ROOT%\tools\agent\vag-agent-x86.exe" (
        set "VAG_AGENT_BIN=%VAG_ROOT%\tools\agent\vag-agent-x86.exe"
        exit /b 0
    )
    if exist "%VAG_ROOT%\tools\tools\agent\vag-agent-x86.exe" (
        set "VAG_AGENT_BIN=%VAG_ROOT%\tools\tools\agent\vag-agent-x86.exe"
        exit /b 0
    )
) else (
    if exist "%VAG_ROOT%\tools\agent\vag-agent.exe" (
        set "VAG_AGENT_BIN=%VAG_ROOT%\tools\agent\vag-agent.exe"
        exit /b 0
    )
    if exist "%VAG_ROOT%\tools\tools\agent\vag-agent.exe" (
        set "VAG_AGENT_BIN=%VAG_ROOT%\tools\tools\agent\vag-agent.exe"
        exit /b 0
    )
)
set "VAG_AGENT_BIN="
exit /b 0

:report_phase
call :resolve_agent_bin
if not defined VAG_AGENT_BIN exit /b 0
if not exist "%VAG_AGENT_BIN%" exit /b 0
set "RP_PHASE=%~1"
set "RP_DETAIL=%~2"
set "RP_STEP=%~3"
set "RP_TOTAL=%~4"
set "RP_ERR=%~5"
if "%RP_STEP%"=="" set "RP_STEP=0"
if "%RP_TOTAL%"=="" set "RP_TOTAL=0"
if "%VAG_LOCAL_STAGED%"=="1" (
    "%VAG_AGENT_BIN%" --report-express-phase "%RP_PHASE%" --detail "%RP_DETAIL%" --step %RP_STEP% --total %RP_TOTAL% --staged --error "%RP_ERR%" >>"%LOG%" 2>&1
) else (
    "%VAG_AGENT_BIN%" --report-express-phase "%RP_PHASE%" --detail "%RP_DETAIL%" --step %RP_STEP% --total %RP_TOTAL% --error "%RP_ERR%" >>"%LOG%" 2>&1
)
exit /b 0

:verify_local_staging
set "VAG_LOCAL_STAGED=0"
if "%VAG_IN_SETUPCOMPLETE%"=="1" exit /b 0
if not exist "%VAG_ROOT%\express\express.cfg" exit /b 0
if /I not "%VAG_GUEST_TOOLS%"=="skip" (
    set "VLS_TOOLS_OK=0"
    if exist "%VAG_ROOT%\tools\InstallTools.bat" set "VLS_TOOLS_OK=1"
    if exist "%VAG_ROOT%\tools\tools\InstallTools.bat" set "VLS_TOOLS_OK=1"
    if !PHASE! GEQ 2 if exist "%NATIVE_PF%\Virtual Aero Glass\vag-agent.exe" set "VLS_TOOLS_OK=1"
    if "!VLS_TOOLS_OK!"=="0" exit /b 0
)
set "VLS_MEDIA_UPD=0"
if exist "%MEDIA%\updates\*.msu" set "VLS_MEDIA_UPD=1"
if exist "%MEDIA%\updates\*.cab" set "VLS_MEDIA_UPD=1"
if exist "%MEDIA%\servicing\*.cab" set "VLS_MEDIA_UPD=1"
if "%VLS_MEDIA_UPD%"=="1" if !PHASE! LSS 2 (
    set "VLS_LOCAL_UPD=0"
    if exist "%VAG_ROOT%\updates\*.msu" set "VLS_LOCAL_UPD=1"
    if exist "%VAG_ROOT%\updates\*.cab" set "VLS_LOCAL_UPD=1"
    if "!VLS_LOCAL_UPD!"=="0" exit /b 0
)
if "%VAG_WITH_HARNESS%"=="1" if exist "%MEDIA%\harness\install-harness.cmd" (
    if not exist "%VAG_ROOT%\harness\install-harness.cmd" exit /b 0
)
set "VAG_LOCAL_STAGED=1"
call :log "Verified local %VAG_ROOT% staging complete; enabling staged=true telemetry."
exit /b 0

:compute_aero_eligibility
set "SHOULD_RUN_AERO=0"
if "%VAG_ENABLE_AERO%"=="1" if %NT_BUILD_NUM% GEQ 6000 if %NT_BUILD_NUM% LEQ 7601 if "%DRIVER_FLAG%"=="" if /I not "%VAG_GUEST_TOOLS%"=="skip" if /I not "%VAG_GUEST_TOOLS%"=="nodriver" if not "%VAG_IN_SETUPCOMPLETE%"=="1" (
    set "SHOULD_RUN_AERO=1"
)
exit /b 0

:emit_initial_phase_telemetry
if "%IS_OFFLINE_UPDATES_OS%"=="1" if !PHASE! LSS 2 if !PENDING_UPD_TOTAL! GTR 0 (
    call :report_phase installing_updates "Preparing modern Windows updates" 0 !PENDING_UPD_TOTAL! ""
    exit /b 0
)
if !PHASE! LSS 3 (
    call :report_phase installing_drivers "Preparing drivers and Guest Tools" 0 0 ""
    exit /b 0
)
if "%SHOULD_RUN_AERO%"=="1" (
    call :report_phase enabling_aero "Preparing Aero Glass setup" 0 0 ""
    exit /b 0
)
call :report_phase installing_drivers "Finalizing setup" 0 0 ""
exit /b 0

:resolve_driver_routing
rem Continuous NT build routing (zero marketing-name whitelists):
rem   < 6000       : Longhorn post-reset -> /nodriver
rem   6000 .. 6999 : Vista / Server 2008 -> require drivers\vista-<arch>\viogpu3d.inf
rem   7000 .. 7849 : Win7 WDDM 1.1       -> default bundled viogpu3d driver
rem   >= 7850      : Win8 DP..Win11+     -> require drivers\wddm-modern-<arch>\viogpu3d.inf
set "DRIVER_FLAG="
set "IS_VISTA_WDDM=0"
set "IS_WIN7_WDDM=0"
if /I "%VAG_GUEST_TOOLS%"=="nodriver" (
    set "DRIVER_FLAG=/nodriver"
) else if %NT_BUILD_NUM% LSS 6000 (
    set "DRIVER_FLAG=/nodriver"
) else if %NT_BUILD_NUM% LSS 7000 (
    if not exist "%TOOLS_DIR%\drivers\vista-%RUNTIME_ARCH%\viogpu3d.inf" (
        call :log "Vista WDDM 1.0 driver package (drivers\vista-%RUNTIME_ARCH%\viogpu3d.inf) not present; using /nodriver."
        set "DRIVER_FLAG=/nodriver"
    ) else (
        set "IS_VISTA_WDDM=1"
    )
) else if %NT_BUILD_NUM% LSS 7850 (
    set "IS_WIN7_WDDM=1"
) else if %NT_BUILD_NUM% LSS 10240 (
    if not exist "%TOOLS_DIR%\drivers\wddm-win8-%RUNTIME_ARCH%\viogpu3d.inf" (
        call :log "Win8 WDDM driver package (drivers\wddm-win8-%RUNTIME_ARCH%\viogpu3d.inf) not present for build %NT_BUILD_NUM%; using /nodriver."
        set "DRIVER_FLAG=/nodriver"
    )
) else (
    if not exist "%TOOLS_DIR%\drivers\wddm-modern-%RUNTIME_ARCH%\viogpu3d.inf" (
        call :log "Modern WDDM driver package (drivers\wddm-modern-%RUNTIME_ARCH%\viogpu3d.inf) not present for build %NT_BUILD_NUM%; using /nodriver."
        set "DRIVER_FLAG=/nodriver"
    )
)
exit /b 0

:count_file_lines
set "CFL_PATH=%~1"
set "CFL_VAR=%~2"
set "CFL_CNT=0"
if exist "%CFL_PATH%" (
    for /f "usebackq delims=" %%L in ("%CFL_PATH%") do set /a "CFL_CNT+=1"
)
set "%CFL_VAR%=!CFL_CNT!"
exit /b 0

:extract_kb_label
set "EKL_RAW=%~n1"
set "EKL_OUT=%EKL_RAW%"
set "EKL_SPLIT=%EKL_RAW:-= %"
set "EKL_SPLIT=!EKL_SPLIT:_= !"
for %%T in (!EKL_SPLIT!) do (
    set "EKL_TOK=%%T"
    if /I "!EKL_TOK:~0,2!"=="KB" set "EKL_OUT=!EKL_TOK!"
)
exit /b 0

:run_aero_setup_phase
set "AERO_SHUTDOWN_DEFER=0"
call :resolve_agent_bin
if not defined VAG_AGENT_BIN (
    call :log "[WARN] vag-agent binary not found for Aero setup; continuing."
    set "AERO_RESULT=unavailable"
    exit /b 0
)
if not exist "%VAG_AGENT_BIN%" (
    call :log "[WARN] vag-agent binary missing at %VAG_AGENT_BIN%; continuing."
    set "AERO_RESULT=unavailable"
    exit /b 0
)
call :log "Running Session-1 Aero Glass setup via %VAG_AGENT_BIN% --run-aero-setup-from-system"
"%VAG_AGENT_BIN%" --run-aero-setup-from-system >>"%LOG%" 2>&1
set "AERO_RC=!ERRORLEVEL!"
call :log "Aero Glass setup exited with rc=!AERO_RC!"
if "!AERO_RC!"=="1115" (
    set "AERO_SHUTDOWN_DEFER=1"
    exit /b 0
)
if "!AERO_RC!"=="0" (
    set "AERO_RESULT=enabled"
) else (
    set "AERO_RESULT=unavailable"
)
if exist "%VAG_ROOT%\express-aero.status" (
    for /f "usebackq delims=" %%S in ("%VAG_ROOT%\express-aero.status") do (
        if not "%%S"=="" set "AERO_RESULT=%%S"
    )
)
call :log "Resolved Aero setup result: !AERO_RESULT!"
exit /b 0

:query_oobe_reg_state
set "SYS_SETUP_IN_PROG=0"
set "OOBE_IN_PROG=0"
set "WL_DEFAULT_USER="
set "OOBE_QRY=%TEMP%\vag_oobe_qry_%RANDOM%_%RANDOM%.log"
"%SYSNATIVE%\reg.exe" query "HKLM\SYSTEM\Setup" /v SystemSetupInProgress > "%OOBE_QRY%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%OOBE_QRY%") do (
        if /I "%%A"=="SystemSetupInProgress" set /a "SYS_SETUP_IN_PROG=%%C" 2>nul
    )
)
"%SYSNATIVE%\reg.exe" query "HKLM\SYSTEM\Setup" /v OOBEInProgress > "%OOBE_QRY%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%OOBE_QRY%") do (
        if /I "%%A"=="OOBEInProgress" set /a "OOBE_IN_PROG=%%C" 2>nul
    )
)
"%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName > "%OOBE_QRY%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,*" %%A in ("%OOBE_QRY%") do (
        if /I "%%A"=="DefaultUserName" set "WL_DEFAULT_USER=%%C"
    )
)
if defined OOBE_QRY if exist "%OOBE_QRY%" del /f /q "%OOBE_QRY%" >nul 2>&1
exit /b 0

:check_oobe_guard
call :query_oobe_reg_state
if not "%SYS_SETUP_IN_PROG%"=="0" (
    call :log "OOBE guard: SystemSetupInProgress=%SYS_SETUP_IN_PROG%; deferring."
    exit /b 2
)
if defined WL_DEFAULT_USER (
    if /I "%WL_DEFAULT_USER:~0,11%"=="defaultuser" (
        call :log "OOBE guard: Winlogon DefaultUserName=%WL_DEFAULT_USER% (OOBE account); deferring."
        exit /b 2
    )
)
call :resolve_agent_bin
set "HAS_OOBE_AGENT=0"
if defined VAG_AGENT_BIN if exist "%VAG_AGENT_BIN%" set "HAS_OOBE_AGENT=1"
if "%HAS_OOBE_AGENT%"=="1" (
    "%VAG_AGENT_BIN%" --check-oobe-ready >>"%LOG%" 2>&1
    if errorlevel 2 (
        call :log "OOBE guard: vag-agent --check-oobe-ready reported active OOBE/defaultuser session; deferring."
        exit /b 2
    )
)
if not "%OOBE_IN_PROG%"=="0" (
    if "%HAS_OOBE_AGENT%"=="0" if %NT_BUILD_NUM% GEQ 10000 (
        if not defined WL_DEFAULT_USER (
            call :log "OOBE guard: OOBEInProgress=%OOBE_IN_PROG% with empty DefaultUserName on build %NT_BUILD_NUM%; deferring."
            exit /b 2
        )
        if defined VAG_USERNAME if /I not "%WL_DEFAULT_USER%"=="%VAG_USERNAME%" (
            call :log "OOBE guard: OOBEInProgress=%OOBE_IN_PROG% and DefaultUserName=%WL_DEFAULT_USER% does not match VAG_USERNAME=%VAG_USERNAME%; deferring."
            exit /b 2
        )
    )
    rem Real target user is already signed in (e.g. Vista/Win7/Win10 FirstLogonCommands brief handoff).
    rem Give OOBE up to 15s to clear OOBEInProgress, bailing immediately if defaultuser appears, then proceed.
    call :log "OOBE guard: OOBEInProgress=%OOBE_IN_PROG% with real user (%WL_DEFAULT_USER%); waiting briefly (up to 15s)..."
    for /L %%I in (1,1,5) do (
        if not "!OOBE_IN_PROG!"=="0" (
            "%SYSNATIVE%\ping.exe" -n 4 127.0.0.1 >nul
            call :query_oobe_reg_state
            if defined WL_DEFAULT_USER (
                if /I "!WL_DEFAULT_USER:~0,11!"=="defaultuser" (
                    call :log "OOBE guard: DefaultUserName switched to !WL_DEFAULT_USER!; deferring."
                    exit /b 2
                )
            )
            if not "!SYS_SETUP_IN_PROG!"=="0" (
                call :log "OOBE guard: SystemSetupInProgress=!SYS_SETUP_IN_PROG!; deferring."
                exit /b 2
            )
            if "%HAS_OOBE_AGENT%"=="1" (
                "%VAG_AGENT_BIN%" --check-oobe-ready >>"%LOG%" 2>&1
                if errorlevel 2 (
                    call :log "OOBE guard: active session entered OOBE/defaultuser; deferring."
                    exit /b 2
                )
            )
        )
    )
    call :log "OOBE guard: continuing for real user (OOBEInProgress=!OOBE_IN_PROG!, DefaultUserName=!WL_DEFAULT_USER!)."
)
exit /b 0

:run_finalize_express
call :resolve_agent_bin
if not defined VAG_AGENT_BIN (
    call :log "[WARN] vag-agent binary not found for Express finalization."
    exit /b 0
)
if not exist "%VAG_AGENT_BIN%" exit /b 0
call :log "Running Express finalization: %VAG_AGENT_BIN% --finalize-express --keep-autologon %VAG_KEEP_AUTOLOGON%"
"%VAG_AGENT_BIN%" --finalize-express --keep-autologon %VAG_KEEP_AUTOLOGON% >>"%LOG%" 2>&1
call :log "Express finalization exited with rc=!ERRORLEVEL!"
exit /b 0

:stage_harness_local
set "MEDIA_HARNESS=%MEDIA%\harness"
set "HARNESS_DIR=%VAG_ROOT%\harness"
if /I not "%MEDIA_HARNESS%"=="%HARNESS_DIR%" (
    if exist "%MEDIA_HARNESS%\install-harness.cmd" (
        if not exist "%HARNESS_DIR%\install-harness.cmd" (
            call :log "Staging harness directory from %MEDIA_HARNESS% to %HARNESS_DIR%..."
            if not exist "%HARNESS_DIR%" mkdir "%HARNESS_DIR%" >nul 2>&1
            xcopy /E /I /Y "%MEDIA_HARNESS%\*" "%HARNESS_DIR%" >>"%LOG%" 2>&1
            attrib -R "%HARNESS_DIR%\*" /S >nul 2>&1
        )
    )
)
exit /b 0

:stage_updates_local
set "SUL_LOCAL_HAS=0"
if exist "%UPDATES_DIR%\*.msu" set "SUL_LOCAL_HAS=1"
if exist "%UPDATES_DIR%\*.cab" set "SUL_LOCAL_HAS=1"
if "%SUL_LOCAL_HAS%"=="1" exit /b 0
if /I "%MEDIA_UPDATES%"=="%UPDATES_DIR%" exit /b 0
set "SUL_MEDIA_UPD=0"
if exist "%MEDIA_UPDATES%\*.msu" set "SUL_MEDIA_UPD=1"
if exist "%MEDIA_UPDATES%\*.cab" set "SUL_MEDIA_UPD=1"
if "%SUL_MEDIA_UPD%"=="1" (
    call :log "Staging offline updates from %MEDIA_UPDATES% to %UPDATES_DIR%..."
    if not exist "%UPDATES_DIR%" mkdir "%UPDATES_DIR%" >nul 2>&1
    xcopy /E /I /Y "%MEDIA_UPDATES%\*" "%UPDATES_DIR%\" >>"%LOG%" 2>&1
    attrib -R "%UPDATES_DIR%\*" /S >nul 2>&1
    exit /b 0
)
if exist "%MEDIA%\servicing\*.cab" (
    call :log "Staging servicing CAB updates from %MEDIA%\servicing to %UPDATES_DIR%..."
    if not exist "%UPDATES_DIR%" mkdir "%UPDATES_DIR%" >nul 2>&1
    xcopy /E /I /Y "%MEDIA%\servicing\*.cab" "%UPDATES_DIR%\" >>"%LOG%" 2>&1
    if exist "%MEDIA_UPDATES%\manifest.json" copy /Y "%MEDIA_UPDATES%\manifest.json" "%UPDATES_DIR%\" >>"%LOG%" 2>&1
    attrib -R "%UPDATES_DIR%\*" /S >nul 2>&1
)
exit /b 0

:scan_pending_updates
set "STAGED_UPD_TOTAL=0"
set "PENDING_UPD_TOTAL=0"
set "PENDING_UPD_LIST="
set "SPU_HAS_FILES=0"
if exist "%UPDATES_DIR%\*.msu" set "SPU_HAS_FILES=1"
if exist "%UPDATES_DIR%\*.cab" set "SPU_HAS_FILES=1"
if "%SPU_HAS_FILES%"=="0" exit /b 0

set "SPU_RAW_LIST=%TEMP%\vag_upd_raw_%RANDOM%_%RANDOM%.txt"
set "SPU_SSU_LIST=%TEMP%\vag_upd_ssu_%RANDOM%_%RANDOM%.txt"
set "SPU_REST_LIST=%TEMP%\vag_upd_rest_%RANDOM%_%RANDOM%.txt"
set "PENDING_UPD_LIST=%TEMP%\vag_upd_pending_%RANDOM%_%RANDOM%.txt"
set "CBS_PKGS_FILE=%TEMP%\vag_cbs_pkgs_%RANDOM%_%RANDOM%.txt"

if defined SPU_RAW_LIST if exist "%SPU_RAW_LIST%" del /f /q "%SPU_RAW_LIST%" >nul 2>&1
if defined SPU_SSU_LIST if exist "%SPU_SSU_LIST%" del /f /q "%SPU_SSU_LIST%" >nul 2>&1
if defined SPU_REST_LIST if exist "%SPU_REST_LIST%" del /f /q "%SPU_REST_LIST%" >nul 2>&1
if defined PENDING_UPD_LIST if exist "%PENDING_UPD_LIST%" del /f /q "%PENDING_UPD_LIST%" >nul 2>&1

if exist "%UPDATES_DIR%\*.msu" dir /b /on "%UPDATES_DIR%\*.msu" >> "%SPU_RAW_LIST%" 2>nul
if exist "%UPDATES_DIR%\*.cab" dir /b /on "%UPDATES_DIR%\*.cab" >> "%SPU_RAW_LIST%" 2>nul

"%SYSNATIVE%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages" > "%CBS_PKGS_FILE%" 2>nul

if exist "%SPU_RAW_LIST%" (
    for /f "usebackq delims=" %%U in ("%SPU_RAW_LIST%") do (
        if /I not "%%U"=="WSUSSCAN.cab" (
            set /a "STAGED_UPD_TOTAL+=1"
            call :extract_kb_label "%%U"
            call :is_kb_installed_cbs "!EKL_OUT!"
            if "!CBS_INSTALLED!"=="1" (
                call :log "Skipping already-installed update %%U (!EKL_OUT!, CBS CurrentState=0x70)"
            ) else (
                set /a "PENDING_UPD_TOTAL+=1"
                if /I "!EKL_OUT!"=="KB4490628" (
                    >> "%SPU_SSU_LIST%" echo %%U
                ) else (
                    >> "%SPU_REST_LIST%" echo %%U
                )
            )
        )
    )
)

if exist "%SPU_SSU_LIST%" type "%SPU_SSU_LIST%" >> "%PENDING_UPD_LIST%"
if exist "%SPU_REST_LIST%" type "%SPU_REST_LIST%" >> "%PENDING_UPD_LIST%"

if defined SPU_RAW_LIST if exist "%SPU_RAW_LIST%" del /f /q "%SPU_RAW_LIST%" >nul 2>&1
if defined SPU_SSU_LIST if exist "%SPU_SSU_LIST%" del /f /q "%SPU_SSU_LIST%" >nul 2>&1
if defined SPU_REST_LIST if exist "%SPU_REST_LIST%" del /f /q "%SPU_REST_LIST%" >nul 2>&1
if defined CBS_PKGS_FILE if exist "%CBS_PKGS_FILE%" del /f /q "%CBS_PKGS_FILE%" >nul 2>&1
if !PENDING_UPD_TOTAL! EQU 0 (
    if defined PENDING_UPD_LIST if exist "!PENDING_UPD_LIST!" del /f /q "!PENDING_UPD_LIST!" >nul 2>&1
    set "PENDING_UPD_LIST="
)
call :log "Offline updates CBS scan: staged=!STAGED_UPD_TOTAL! pending=!PENDING_UPD_TOTAL!"
exit /b 0

:is_kb_installed_cbs
set "CBS_INSTALLED=0"
set "CBS_KB=%~1"
if "%CBS_KB%"=="" exit /b 0
if not defined CBS_PKGS_FILE exit /b 0
if not exist "%CBS_PKGS_FILE%" exit /b 0
set "CBS_PAT=\Packages\Package_for_%CBS_KB%~"
if /I "%CBS_KB%"=="KB971512" set "CBS_PAT=\Packages\Microsoft-Windows-DGT-Package-TopLevel~"
if /I "%CBS_KB%"=="KB971513" set "CBS_PAT=\Packages\Microsoft-Windows-AutomationAPI-Package-TopLevel~"
if /I "%CBS_KB%"=="KB971514" set "CBS_PAT=\Packages\Microsoft-Windows-WPD7IP-Package-TopLevel~"
if /I "%CBS_KB%"=="KB960362" set "CBS_PAT=\Packages\Microsoft-Windows-UIRibbon-Package-TopLevel~"
set "CBS_MATCH_FILE=%TEMP%\vag_cbs_match_%RANDOM%_%RANDOM%.txt"
findstr /I /C:"%CBS_PAT%" "%CBS_PKGS_FILE%" > "%CBS_MATCH_FILE%" 2>nul
if not errorlevel 1 (
    for /f "usebackq delims=" %%K in ("%CBS_MATCH_FILE%") do (
        if "!CBS_INSTALLED!"=="0" call :check_cbs_key_installed "%%K"
    )
)
if defined CBS_MATCH_FILE if exist "%CBS_MATCH_FILE%" del /f /q "%CBS_MATCH_FILE%" >nul 2>&1
exit /b 0

:check_cbs_key_installed
set "CBS_KEY=%~1"
set "CBS_STATE=0"
set "CBS_VAL_FILE=%TEMP%\vag_cbs_val_%RANDOM%_%RANDOM%.txt"
"%SYSNATIVE%\reg.exe" query "%CBS_KEY%" /v CurrentState > "%CBS_VAL_FILE%" 2>nul
if not errorlevel 1 (
    for /f "usebackq tokens=1,2,3" %%A in ("%CBS_VAL_FILE%") do (
        if /I "%%A"=="CurrentState" (
            set /a "CBS_STATE=%%C" >nul 2>&1
            if "!CBS_STATE!"=="112" set "CBS_INSTALLED=1"
        )
    )
)
if defined CBS_VAL_FILE if exist "%CBS_VAL_FILE%" del /f /q "%CBS_VAL_FILE%" >nul 2>&1
exit /b 0

:install_single_update
if /I "%~x1"==".cab" (
    call :install_single_cab "%~1"
    exit /b !ERRORLEVEL!
)
call :install_single_msu "%~1"
exit /b !ERRORLEVEL!

:install_single_cab
setlocal EnableDelayedExpansion
set "CAB_PATH=%~1"
set "CAB_NAME=%~nx1"
if /I "!CAB_NAME!"=="WSUSSCAN.cab" (
    endlocal & exit /b 0
)
set "RES_CODE=0"
if exist "%SYSNATIVE%\dism.exe" (
    call :log "Installing staged CAB via DISM: !CAB_NAME!"
    "%SYSNATIVE%\dism.exe" /Online /Add-Package /PackagePath:"!CAB_PATH!" /Quiet /NoRestart >>"%LOG%" 2>&1
    set "DRC=!ERRORLEVEL!"
    call :log "DISM exit code for !CAB_NAME!: !DRC!"
) else (
    call :log "Installing staged CAB via pkgmgr: !CAB_NAME!"
    start "" /wait "%SYSNATIVE%\pkgmgr.exe" /ip /m:"!CAB_PATH!" /quiet /norestart
    set "DRC=!ERRORLEVEL!"
    call :log "pkgmgr exit code for !CAB_NAME!: !DRC!"
)
if "!DRC!"=="-2146498525" set "RES_CODE=2"
if "!DRC!"=="2148468771" set "RES_CODE=2"
endlocal & exit /b %RES_CODE%

:install_single_msu
setlocal EnableDelayedExpansion
set "MSU_PATH=%~1"
set "MSU_NAME=%~nx1"
set "CAB_TMP=%TEMP%\vag_cab_%RANDOM%_%RANDOM%"
if defined CAB_TMP if exist "!CAB_TMP!" rmdir /s /q "!CAB_TMP!" >nul 2>&1
mkdir "!CAB_TMP!" >nul 2>&1
call :log "Expanding !MSU_NAME! via expand.exe..."
"%SYSNATIVE%\expand.exe" -F:Windows*.cab "!MSU_PATH!" "!CAB_TMP!" >>"%LOG%" 2>&1
set "EXP_RC=!ERRORLEVEL!"
if not "!EXP_RC!"=="0" (
    call :log "[WARN] expand.exe failed for !MSU_NAME! (rc=!EXP_RC!)"
    if defined CAB_TMP if exist "!CAB_TMP!" rmdir /s /q "!CAB_TMP!" >nul 2>&1
    endlocal & exit /b 1
)
set "RES_CODE=0"
for %%C in ("!CAB_TMP!\*.cab") do (
    if /I not "%%~nxC"=="WSUSSCAN.cab" (
        if exist "%SYSNATIVE%\dism.exe" (
            call :log "Installing CAB via DISM: %%~nxC"
            "%SYSNATIVE%\dism.exe" /Online /Add-Package /PackagePath:"%%~fC" /Quiet /NoRestart >>"%LOG%" 2>&1
            set "DRC=!ERRORLEVEL!"
            call :log "DISM exit code for %%~nxC: !DRC!"
        ) else (
            call :log "Installing CAB via pkgmgr: %%~nxC"
            start "" /wait "%SYSNATIVE%\pkgmgr.exe" /ip /m:"%%~fC" /quiet /norestart
            set "DRC=!ERRORLEVEL!"
            call :log "pkgmgr exit code for %%~nxC: !DRC!"
        )
        if "!DRC!"=="-2146498525" set "RES_CODE=2"
        if "!DRC!"=="2148468771" set "RES_CODE=2"
    )
)
if defined CAB_TMP if exist "!CAB_TMP!" rmdir /s /q "!CAB_TMP!" >nul 2>&1
endlocal & exit /b %RES_CODE%

:stage_tools_local
set "MEDIA_TOOLS=%MEDIA%\tools"
set "TOOLS_DIR=%VAG_ROOT%\tools"
if /I not "%MEDIA_TOOLS%"=="%TOOLS_DIR%" (
    if exist "%MEDIA_TOOLS%\InstallTools.bat" (
        call :log "Staging Guest Tools from %MEDIA_TOOLS% to %TOOLS_DIR%..."
        if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%" >nul 2>&1
        xcopy /E /I /Y "%MEDIA_TOOLS%\*" "%TOOLS_DIR%" >>"%LOG%" 2>&1
        attrib -R "%TOOLS_DIR%\*" /S >nul 2>&1
    ) else if exist "%MEDIA_TOOLS%\tools\InstallTools.bat" (
        call :log "Staging Guest Tools from %MEDIA_TOOLS% to %TOOLS_DIR%..."
        if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%" >nul 2>&1
        xcopy /E /I /Y "%MEDIA_TOOLS%\*" "%TOOLS_DIR%" >>"%LOG%" 2>&1
        attrib -R "%TOOLS_DIR%\*" /S >nul 2>&1
    )
)
exit /b 0

:prestage_win7_drivers_and_tls
if /I "%VAG_GUEST_TOOLS%"=="skip" exit /b 0
if /I "%VAG_GUEST_TOOLS%"=="nodriver" goto :prestage_tls_only
set "CERT_BASE=%VAG_ROOT%\tools\cert"
if exist "%CERT_BASE%\root\*.cer" (
    for %%C in ("%CERT_BASE%\root\*.cer") do "%SYSNATIVE%\certutil.exe" -addstore -f Root "%%~fC" >>"%LOG%" 2>&1
    for %%C in ("%CERT_BASE%\ca\*.cer") do "%SYSNATIVE%\certutil.exe" -addstore -f CA "%%~fC" >>"%LOG%" 2>&1
    for %%C in ("%CERT_BASE%\publisher\*.cer") do "%SYSNATIVE%\certutil.exe" -addstore -f TrustedPublisher "%%~fC" >>"%LOG%" 2>&1
) else if exist "%CERT_BASE%\*.cer" (
    for %%C in ("%CERT_BASE%\*.cer") do (
        "%SYSNATIVE%\certutil.exe" -addstore -f Root "%%~fC" >>"%LOG%" 2>&1
        "%SYSNATIVE%\certutil.exe" -addstore -f TrustedPublisher "%%~fC" >>"%LOG%" 2>&1
    )
)
"%SYSNATIVE%\bcdedit.exe" /set testsigning on >>"%LOG%" 2>&1
if %NT_BUILD_NUM% EQU 6002 (
    set "GPU_INF=%VAG_ROOT%\tools\drivers\vista-%RUNTIME_ARCH%\viogpu3d.inf"
    set "VIOFS_INF="
) else (
    set "GPU_INF=%VAG_ROOT%\tools\drivers\viogpu3d\viogpu3d.inf"
    if /I "%RUNTIME_ARCH%"=="x86" set "GPU_INF=%VAG_ROOT%\tools\drivers\viogpu3d-x86\viogpu3d.inf"
    set "VIOFS_INF=%VAG_ROOT%\tools\drivers\viofs-win7-%RUNTIME_ARCH%\viofs.inf"
)
if defined GPU_INF if exist "%GPU_INF%" "%SYSNATIVE%\pnputil.exe" -i -a "%GPU_INF%" >>"%LOG%" 2>&1
if defined VIOFS_INF if exist "%VIOFS_INF%" "%SYSNATIVE%\pnputil.exe" -i -a "%VIOFS_INF%" >>"%LOG%" 2>&1
:prestage_tls_only
set "P_REG64="
if %NT_BUILD_NUM% GEQ 7000 if /I "%RUNTIME_ARCH%"=="x64" set "P_REG64=/reg:64"
"%SYSNATIVE%\reg.exe" add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client" /v DisabledByDefault /t REG_DWORD /d 0 /f %P_REG64% >>"%LOG%" 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client" /v Enabled /t REG_DWORD /d 1 /f %P_REG64% >>"%LOG%" 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client" /v DisabledByDefault /t REG_DWORD /d 0 /f %P_REG64% >>"%LOG%" 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client" /v Enabled /t REG_DWORD /d 1 /f %P_REG64% >>"%LOG%" 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" /v DefaultSecureProtocols /t REG_DWORD /d 2688 /f %P_REG64% >>"%LOG%" 2>&1
"%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v SecureProtocols /t REG_DWORD /d 2688 /f %P_REG64% >>"%LOG%" 2>&1
if /I "%RUNTIME_ARCH%"=="x64" (
    "%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" /v DefaultSecureProtocols /t REG_DWORD /d 2688 /f %P_REG64% >>"%LOG%" 2>&1
    "%SYSNATIVE%\reg.exe" add "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings" /v SecureProtocols /t REG_DWORD /d 2688 /f %P_REG64% >>"%LOG%" 2>&1
)
exit /b 0

:log
setlocal EnableDelayedExpansion
set "LOG_MSG=%~1"
echo [%DATE% %TIME%] !LOG_MSG!>>"%LOG%"
endlocal
exit /b 0
