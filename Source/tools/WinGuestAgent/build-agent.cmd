@echo off
setlocal
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" arm64_amd64 >nul
if errorlevel 1 exit /b 1

set REPO=Z:\Projects\VirtualAeroGlassOnAppleSilicon
set SRC=%REPO%\Source\tools\WinGuestAgent\vag_agent.cpp
set OUTDIR=%REPO%\Source\Build\Win7-Drivers\agent
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0601 ^
  "%SRC%" /Fo"%TEMP%\vag_agent.obj" /Fe:"%OUTDIR%\vag-agent.exe" ^
  /link /SUBSYSTEM:WINDOWS /OPT:REF /OPT:ICF ^
  user32.lib gdi32.lib gdiplus.lib shell32.lib advapi32.lib iphlpapi.lib ws2_32.lib winhttp.lib mpr.lib ole32.lib shlwapi.lib
if errorlevel 1 exit /b 1

echo --- Imports check ---
dumpbin /imports "%OUTDIR%\vag-agent.exe" | findstr /I "\.dll"
echo AGENT_BUILD_OK
