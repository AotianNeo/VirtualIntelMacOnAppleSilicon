@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "QUIET=0"
set "NORESTART=0"
for %%A in (%*) do (
    if /I "%%~A"=="/quiet" set "QUIET=1"
    if /I "%%~A"=="-quiet" set "QUIET=1"
    if /I "%%~A"=="/norestart" set "NORESTART=1"
    if /I "%%~A"=="-norestart" set "NORESTART=1"
)

net session >nul 2>&1
if errorlevel 1 (
    echo Requesting Administrator privileges...
    set "ARGS="
    if "!QUIET!"=="1" set "ARGS=!ARGS! /quiet"
    if "!NORESTART!"=="1" set "ARGS=!ARGS! /norestart"
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '!ARGS!' -Verb RunAs"
    exit /b %errorlevel%
)

set "ROOT=%~dp0"
set "AGENT_DIR=%ProgramFiles%\Virtual Aero Glass"

echo ============================================================
echo   Virtual Aero Glass - Windows Guest Tools Installer
echo ============================================================
echo.

if not exist "%ROOT%cert\WDKTestCert.cer" goto :skip_cert
echo [1/5] Installing driver test certificate...
certutil -addstore -f Root "%ROOT%cert\WDKTestCert.cer" >nul
if errorlevel 1 (
    echo ERROR: Failed to add certificate to Trusted Root store.
    goto :fail
)
certutil -addstore -f TrustedPublisher "%ROOT%cert\WDKTestCert.cer" >nul
if errorlevel 1 (
    echo ERROR: Failed to add certificate to Trusted Publishers store.
    goto :fail
)
goto :after_cert

:skip_cert
echo [1/5] Skipping certificate step: cert\WDKTestCert.cer not found.

:after_cert

echo [2/5] Enabling Windows test-signing mode...
bcdedit /enum {current} | findstr /I "testsigning" | findstr /I "Yes" >nul
if errorlevel 1 (
    bcdedit /set testsigning on >nul
    if errorlevel 1 (
        echo ERROR: bcdedit /set testsigning on failed.
        goto :fail
    )
)

echo [3/5] Installing WDDM 1.1 Aero Glass display driver...
pnputil -i -a "%ROOT%drivers\viogpu3d\viogpu3d.inf"
set "PNPRC=%errorlevel%"
if not "%PNPRC%"=="0" if not "%PNPRC%"=="3010" if not "%PNPRC%"=="259" (
    echo ERROR: pnputil failed with exit code %PNPRC%.
    goto :fail
)

echo [4/5] Configuring WebClient for Shared Folders...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters" /v BasicAuthLevel /t REG_DWORD /d 2 /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters" /v FileSizeLimitInBytes /t REG_DWORD /d 4294967295 /f >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLinkedConnections /t REG_DWORD /d 1 /f >nul
sc config WebClient start= auto >nul 2>&1
net stop WebClient >nul 2>&1
net start WebClient >nul 2>&1

echo [5/5] Installing Virtual Aero Glass Guest Agent...
if not exist "%AGENT_DIR%" mkdir "%AGENT_DIR%"
taskkill /F /IM vag-agent.exe >nul 2>&1
ping -n 2 127.0.0.1 >nul
copy /Y "%ROOT%agent\vag-agent.exe" "%AGENT_DIR%\vag-agent.exe" >nul
if errorlevel 1 (
    echo ERROR: Failed to copy vag-agent.exe.
    goto :fail
)

schtasks /Create /F /TN "VAGGuestAgent" /TR "\"%AGENT_DIR%\vag-agent.exe\"" /SC ONLOGON /RL LIMITED >nul
if errorlevel 1 (
    echo ERROR: Failed to register VAGGuestAgent scheduled task.
    goto :fail
)
schtasks /Run /TN "VAGGuestAgent" >nul 2>&1
if errorlevel 1 (
    start "" "%AGENT_DIR%\vag-agent.exe"
)

echo.
echo Installation completed successfully!
if "%NORESTART%"=="1" goto :done
if "%QUIET%"=="1" goto :done

echo.
set /p "REBOOT_CHOICE=Restart Windows now to activate WDDM Aero Glass? [Y/N]: "
if /I "%REBOOT_CHOICE%"=="Y" (
    shutdown /r /t 3
)

:done
exit /b 0

:fail
echo.
echo Installation failed.
if "%QUIET%"=="0" pause
exit /b 1
