@echo off
setlocal EnableExtensions

rem Virtual Aero Glass Express Staging Script (Longhorn Post-Reset .. Windows 11+)
rem Invoked during Windows Setup specialize pass (NT AUTHORITY\SYSTEM, immune to UAC
rem split-token filtering that skips HKLM\...\RunOnce for custom local admins on Win10/11).
rem Stages express/, tools/, and harness/ onto %SystemDrive%\vag\ and registers a
rem battery-safe, self-deleting SYSTEM logon task (VAGExpressPostInstall) plus a
rem SetupComplete.cmd registration hook. Pure ASCII, CRLF.

set "MEDIA=%~1"
if "%MEDIA%"=="" set "MEDIA=%~d0"
if "%MEDIA:~-1%"=="\" set "MEDIA=%MEDIA:~0,-1%"

set "VAG_ROOT=%SystemDrive%\vag"
set "EXPRESS_DIR=%VAG_ROOT%\express"
set "LOG_DIR=%VAG_ROOT%\logs"
set "STAGE_LOG=%LOG_DIR%\express-stage.log"

if not exist "%EXPRESS_DIR%" mkdir "%EXPRESS_DIR%" >nul 2>&1
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1

call :log "=== Virtual Aero Glass Express Staging started (MEDIA=%MEDIA%) ==="

rem 1. Stage express scripts and express.cfg locally (avoid overwriting stage-express.cmd while executing locally).
if exist "%MEDIA%\express\*" (
    for %%F in ("%MEDIA%\express\*") do (
        if /I not "%%~nxF"=="stage-express.cmd" (
            copy /y "%%~fF" "%EXPRESS_DIR%\" >>"%STAGE_LOG%" 2>&1
        ) else if not exist "%EXPRESS_DIR%\stage-express.cmd" (
            copy /y "%%~fF" "%EXPRESS_DIR%\" >>"%STAGE_LOG%" 2>&1
        )
    )
    attrib -r "%EXPRESS_DIR%\*" >nul 2>&1
    call :log "Staged %MEDIA%\express\* to %EXPRESS_DIR%"
)

rem 2. Stage Guest Tools locally so post-install has zero optical media dependency.
if exist "%MEDIA%\tools" (
    if not exist "%VAG_ROOT%\tools" mkdir "%VAG_ROOT%\tools" >nul 2>&1
    xcopy /E /I /Y "%MEDIA%\tools\*" "%VAG_ROOT%\tools\" >>"%STAGE_LOG%" 2>&1
    attrib -r "%VAG_ROOT%\tools\*" /S >nul 2>&1
    call :log "Staged %MEDIA%\tools\* to %VAG_ROOT%\tools"
)

rem 3. Stage optional Harness directory locally.
if exist "%MEDIA%\harness" (
    if not exist "%VAG_ROOT%\harness" mkdir "%VAG_ROOT%\harness" >nul 2>&1
    xcopy /E /I /Y "%MEDIA%\harness\*" "%VAG_ROOT%\harness\" >>"%STAGE_LOG%" 2>&1
    attrib -r "%VAG_ROOT%\harness\*" /S >nul 2>&1
    call :log "Staged %MEDIA%\harness\* to %VAG_ROOT%\harness"
)

rem 3b. Stage optional offline Windows updates (.msu/.cab + manifest.json) locally.
if exist "%MEDIA%\updates" (
    if not exist "%VAG_ROOT%\updates" mkdir "%VAG_ROOT%\updates" >nul 2>&1
    xcopy /E /I /Y "%MEDIA%\updates\*" "%VAG_ROOT%\updates\" >>"%STAGE_LOG%" 2>&1
    attrib -r "%VAG_ROOT%\updates\*" /S >nul 2>&1
    call :log "Staged %MEDIA%\updates\* to %VAG_ROOT%\updates"
)
if exist "%MEDIA%\servicing\*.cab" if not exist "%VAG_ROOT%\updates\*.msu" if not exist "%VAG_ROOT%\updates\*.cab" (
    if not exist "%VAG_ROOT%\updates" mkdir "%VAG_ROOT%\updates" >nul 2>&1
    xcopy /E /I /Y "%MEDIA%\servicing\*.cab" "%VAG_ROOT%\updates\" >>"%STAGE_LOG%" 2>&1
    attrib -r "%VAG_ROOT%\updates\*" /S >nul 2>&1
    call :log "Staged %MEDIA%\servicing\*.cab to %VAG_ROOT%\updates"
)

rem 3c. Resolve arch-safe vag-agent helper and emit specialize phase telemetry (staged=false; ISO stays mounted through OOBE).
set "RUNTIME_ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 set "RUNTIME_ARCH=x86"
set "NATIVE_PF=%ProgramFiles%"
if defined ProgramW6432 set "NATIVE_PF=%ProgramW6432%"
set "VAG_AGENT_BIN=%NATIVE_PF%\Virtual Aero Glass\vag-agent.exe"
if not exist "%VAG_AGENT_BIN%" (
    if /I "%RUNTIME_ARCH%"=="x86" (
        if exist "%VAG_ROOT%\tools\agent\vag-agent-x86.exe" (
            set "VAG_AGENT_BIN=%VAG_ROOT%\tools\agent\vag-agent-x86.exe"
        ) else if exist "%VAG_ROOT%\tools\tools\agent\vag-agent-x86.exe" (
            set "VAG_AGENT_BIN=%VAG_ROOT%\tools\tools\agent\vag-agent-x86.exe"
        )
    ) else (
        if exist "%VAG_ROOT%\tools\agent\vag-agent.exe" (
            set "VAG_AGENT_BIN=%VAG_ROOT%\tools\agent\vag-agent.exe"
        ) else if exist "%VAG_ROOT%\tools\tools\agent\vag-agent.exe" (
            set "VAG_AGENT_BIN=%VAG_ROOT%\tools\tools\agent\vag-agent.exe"
        )
    )
)
if exist "%VAG_AGENT_BIN%" (
    call :log "Reporting Express specialize phase via %VAG_AGENT_BIN% (arch=%RUNTIME_ARCH%)"
    "%VAG_AGENT_BIN%" --report-express-phase specialize --detail "Staging setup files" >>"%STAGE_LOG%" 2>&1
)

rem 4. Generate battery-safe, locale-independent Task Scheduler 1.2 XML (S-1-5-18 SYSTEM, ONLOGON).
set "TASK_XML=%EXPRESS_DIR%\vag-postinstall-task.xml"
> "%TASK_XML%" (
    echo ^<?xml version="1.0"?^>
    echo ^<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"^>
    echo   ^<RegistrationInfo^>
    echo     ^<Author^>Virtual Aero Glass^</Author^>
    echo     ^<Description^>Virtual Aero Glass Express Post-Install^</Description^>
    echo   ^</RegistrationInfo^>
    echo   ^<Triggers^>
    echo     ^<LogonTrigger^>
    echo       ^<Enabled^>true^</Enabled^>
    echo     ^</LogonTrigger^>
    echo   ^</Triggers^>
    echo   ^<Principals^>
    echo     ^<Principal id="Author"^>
    echo       ^<UserId^>S-1-5-18^</UserId^>
    echo       ^<RunLevel^>HighestAvailable^</RunLevel^>
    echo     ^</Principal^>
    echo   ^</Principals^>
    echo   ^<Settings^>
    echo     ^<MultipleInstancesPolicy^>IgnoreNew^</MultipleInstancesPolicy^>
    echo     ^<DisallowStartIfOnBatteries^>false^</DisallowStartIfOnBatteries^>
    echo     ^<StopIfGoingOnBatteries^>false^</StopIfGoingOnBatteries^>
    echo     ^<AllowHardTerminate^>true^</AllowHardTerminate^>
    echo     ^<StartWhenAvailable^>true^</StartWhenAvailable^>
    echo     ^<RunOnlyIfNetworkAvailable^>false^</RunOnlyIfNetworkAvailable^>
    echo     ^<AllowStartOnDemand^>true^</AllowStartOnDemand^>
    echo     ^<Enabled^>true^</Enabled^>
    echo     ^<Hidden^>false^</Hidden^>
    echo     ^<ExecutionTimeLimit^>PT30M^</ExecutionTimeLimit^>
    echo   ^</Settings^>
    echo   ^<Actions Context="Author"^>
    echo     ^<Exec^>
    echo       ^<Command^>%SystemRoot%\System32\cmd.exe^</Command^>
    echo       ^<Arguments^>/c ""%EXPRESS_DIR%\post-install.cmd" "%VAG_ROOT%""^</Arguments^>
    echo     ^</Exec^>
    echo   ^</Actions^>
    echo ^</Task^>
)
call :log "Generated %TASK_XML%"

rem 5. Register VAGExpressPostInstall immediately if Task Scheduler is already reachable.
schtasks /Create /TN "VAGExpressPostInstall" /XML "%TASK_XML%" /F >>"%STAGE_LOG%" 2>&1
if not errorlevel 1 (
    call :log "Registered VAGExpressPostInstall task during specialize."
) else (
    call :log "Task Scheduler unavailable during specialize; SetupComplete.cmd hook will register VAGExpressPostInstall."
)

rem 6. Write SetupComplete.cmd hook (runs as SYSTEM when Task Scheduler is guaranteed available).
set "HOOK_CMD=%EXPRESS_DIR%\setup-complete-hook.cmd"
> "%HOOK_CMD%" (
    echo @echo off
    echo echo [SetupComplete] Hook started ^>^>"%STAGE_LOG%"
    echo if exist "%VAG_ROOT%\express-complete.txt" exit /b 0
    echo if exist "%VAG_AGENT_BIN%" "%VAG_AGENT_BIN%" --report-express-phase oobe --detail "Finishing initial setup" ^>^>"%STAGE_LOG%" 2^>^&1
    echo schtasks /Query /TN "VAGExpressPostInstall" ^>nul 2^>^&1
    echo if not errorlevel 1 exit /b 0
    echo schtasks /Create /TN "VAGExpressPostInstall" /XML "%TASK_XML%" /F ^>^>"%STAGE_LOG%" 2^>^&1
    echo if not errorlevel 1 exit /b 0
    echo net start Schedule ^>^>"%STAGE_LOG%" 2^>^&1
    echo schtasks /Create /TN "VAGExpressPostInstall" /XML "%TASK_XML%" /F ^>^>"%STAGE_LOG%" 2^>^&1
    echo if not errorlevel 1 exit /b 0
    echo echo [SetupComplete] Falling back to direct post-install execution ^>^>"%STAGE_LOG%"
    echo set "VAG_IN_SETUPCOMPLETE=1"
    echo call "%EXPRESS_DIR%\post-install.cmd" "%VAG_ROOT%"
)

set "SETUP_SCRIPTS=%SystemRoot%\Setup\Scripts"
set "SETUP_COMPLETE=%SETUP_SCRIPTS%\SetupComplete.cmd"
if not exist "%SETUP_SCRIPTS%" mkdir "%SETUP_SCRIPTS%" >nul 2>&1
if exist "%SETUP_COMPLETE%" (
    findstr /I /C:"setup-complete-hook.cmd" "%SETUP_COMPLETE%" >nul 2>&1
    if errorlevel 1 (
        >> "%SETUP_COMPLETE%" echo.
        >> "%SETUP_COMPLETE%" echo call "%HOOK_CMD%"
        call :log "Appended hook to existing %SETUP_COMPLETE%"
    )
) else (
    > "%SETUP_COMPLETE%" (
        echo @echo off
        echo call "%HOOK_CMD%"
    )
    call :log "Created %SETUP_COMPLETE%"
)

call :log "=== Express Staging finished ==="
exit /b 0

:log
setlocal EnableDelayedExpansion
set "LOG_MSG=%~1"
echo [%DATE% %TIME%] !LOG_MSG!>>"%STAGE_LOG%"
endlocal
exit /b 0
