@echo off
setlocal enabledelayedexpansion

if defined VAG_REPO (
  set "REPO=%VAG_REPO%"
) else (
  for %%I in ("%~dp0..\..\..") do set "REPO=%%~fI"
)

set "SRC=%REPO%\Source\tools\WinGuestAgent\vag_agent.cpp"
if not "%~1"=="" (
  set "OUTDIR=%~1"
) else if defined VAG_AGENT_OUTDIR (
  set "OUTDIR=%VAG_AGENT_OUTDIR%"
) else (
  set "OUTDIR=%REPO%\Source\Build\Win7-Drivers\agent"
)
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

set "HOST_ARCH=%PROCESSOR_ARCHITECTURE%"
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v PROCESSOR_ARCHITECTURE 2^>nul') do set "HOST_ARCH=%%a"
set "VCARCH=x64"
if /I "%HOST_ARCH%"=="ARM64" set "VCARCH=arm64_amd64"

set "VSINSTALL="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    if not defined VSINSTALL set "VSINSTALL=%%i"
  )
)
if not defined VSINSTALL set "VSINSTALL=C:\Program Files\Microsoft Visual Studio\2022\Community"
set "VCVARS=%VSINSTALL%\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%VCVARS%" (echo error: vcvarsall.bat not found at %VCVARS% & exit /b 1)

call "%VCVARS%" %VCARCH% >nul
if errorlevel 1 exit /b 1

cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0601 ^
  "%SRC%" /Fo"%TEMP%\vag_agent.obj" /Fe:"%OUTDIR%\vag-agent.exe" ^
  /link /SUBSYSTEM:WINDOWS /OPT:REF /OPT:ICF ^
  user32.lib gdi32.lib gdiplus.lib shell32.lib advapi32.lib iphlpapi.lib ws2_32.lib winhttp.lib mpr.lib ole32.lib shlwapi.lib
if errorlevel 1 exit /b 1

echo --- Imports check ---
dumpbin /imports "%OUTDIR%\vag-agent.exe" | findstr /I "\.dll"
echo AGENT_BUILD_OK
