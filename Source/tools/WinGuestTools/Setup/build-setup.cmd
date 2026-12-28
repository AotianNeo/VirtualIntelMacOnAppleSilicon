@echo off
setlocal enabledelayedexpansion

if defined VAG_REPO (
  set "REPO=%VAG_REPO%"
) else (
  for %%I in ("%~dp0..\..\..\..") do set "REPO=%%~fI"
)

set "SETUP_DIR=%REPO%\Source\tools\WinGuestTools\Setup"
if not "%~1"=="" (
  set "OUTDIR=%~1"
) else if defined VAG_SETUP_OUTDIR (
  set "OUTDIR=%VAG_SETUP_OUTDIR%"
) else (
  set "OUTDIR=%REPO%\Source\Build\Win7-Drivers\agent"
)
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

set "HOST_ARCH=%PROCESSOR_ARCHITECTURE%"
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v PROCESSOR_ARCHITECTURE 2^>nul') do set "HOST_ARCH=%%a"
set "VCARCH=x86"
if /I "%HOST_ARCH%"=="ARM64" set "VCARCH=arm64_x86"

set "YY_OBJ="
for %%D in ("%YY_THUNKS_DIR%" "%REPO%\Source\Build\CI-Win7-Work\yy-thunks-v1.2.3") do (
  if not defined YY_OBJ if exist "%%~D\objs\x86\YY_Thunks_for_WinXP.obj" set "YY_OBJ=%%~D\objs\x86\YY_Thunks_for_WinXP.obj"
)
if not defined YY_OBJ (
  echo error: YY_Thunks_for_WinXP.obj not found. Set YY_THUNKS_DIR or run Source\scripts\build-win7-drivers.ps1 -ToolsOnly.
  exit /b 1
)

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

set "RES_FILE=%TEMP%\vag_setup_x86.res"
set "OBJ_FILE=%TEMP%\vag_setup_x86.obj"
set "OUT_EXE=%OUTDIR%\Setup.exe"

rc /nologo /fo "%RES_FILE%" "%SETUP_DIR%\setup.rc"
if errorlevel 1 exit /b 1

cl /nologo /utf-8 /std:c++17 /MT /O2 /W3 /EHsc /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0600 ^
  "%SETUP_DIR%\setup.cpp" "%RES_FILE%" /Fo"%OBJ_FILE%" /Fe:"%OUT_EXE%" ^
  /link "%YY_OBJ%" /SUBSYSTEM:WINDOWS,5.01 /OSVERSION:5.01 /MANIFEST:NO /OPT:REF /OPT:ICF ^
  user32.lib gdi32.lib comctl32.lib shell32.lib advapi32.lib ole32.lib oleaut32.lib taskschd.lib uuid.lib crypt32.lib version.lib shlwapi.lib setupapi.lib cfgmgr32.lib
if errorlevel 1 exit /b 1

echo --- Headers ^& Imports check ---
dumpbin /headers "%OUT_EXE%" | findstr /I "operating system version subsystem version"
set "IMP_RAW=%TEMP%\vag_setup_x86.raw.imp"
set "IMP_BODY=%TEMP%\vag_setup_x86.imp"
set "CHECK_BIN=%OUT_EXE%"
dumpbin /nologo /imports "%OUT_EXE%" > "%IMP_RAW%"
if errorlevel 1 (
  if defined IMP_RAW if exist "%IMP_RAW%" del /f /q "%IMP_RAW%" >nul 2>&1
  if defined IMP_BODY if exist "%IMP_BODY%" del /f /q "%IMP_BODY%" >nul 2>&1
  echo error: dumpbin /imports failed for %OUT_EXE%
  exit /b 1
)
findstr /V /B /C:"Dump of file " "%IMP_RAW%" > "%IMP_BODY%"
if errorlevel 1 (
  if defined IMP_RAW if exist "%IMP_RAW%" del /f /q "%IMP_RAW%" >nul 2>&1
  if defined IMP_BODY if exist "%IMP_BODY%" del /f /q "%IMP_BODY%" >nul 2>&1
  echo error: failed to extract import table body for %OUT_EXE%
  exit /b 1
)
findstr /I /L ".dll" "%IMP_BODY%"
call :check_forbidden "api-ms-win- ext-ms-win- VCRUNTIME UCRTBASE MSVCP MSVCR CONCRT VCCORLIB" || goto :imp_fail
call :check_forbidden "OneCore mincore WindowsApp WakeByAddress WaitOnAddress CreateFile2" || goto :imp_fail
call :check_forbidden "GetSystemTimePreciseAsFileTime DiscardVirtualMemory VirtualAlloc2 SetThreadDescription" || goto :imp_fail
call :check_forbidden "AddDllDirectory RemoveDllDirectory SetDefaultDllDirectories" || goto :imp_fail
call :check_forbidden "TryAcquireSRWLockExclusive InitializeCriticalSectionEx GetTickCount64" || goto :imp_fail
if defined IMP_RAW if exist "%IMP_RAW%" del /f /q "%IMP_RAW%" >nul 2>&1
if defined IMP_BODY if exist "%IMP_BODY%" del /f /q "%IMP_BODY%" >nul 2>&1

set "PE_VALIDATOR=%REPO%\Source\scripts\win7_pe_validation.py"
set "PY_CMD="
if exist "%PE_VALIDATOR%" (
  python -c "import sys; raise SystemExit(0 if sys.version_info[0]==3 else 1)" >nul 2>&1
  if not errorlevel 1 set "PY_CMD=python"
)
if exist "%PE_VALIDATOR%" if not defined PY_CMD (
  py -3 -c "import sys; raise SystemExit(0 if sys.version_info[0]==3 else 1)" >nul 2>&1
  if not errorlevel 1 set "PY_CMD=py -3"
)
if defined PY_CMD (
  %PY_CMD% "%PE_VALIDATOR%" --file "%OUT_EXE%" --role setup --arch x86
  if errorlevel 1 exit /b 1
)
echo SETUP_BUILD_OK
exit /b 0

:imp_fail
if defined IMP_RAW if exist "%IMP_RAW%" del /f /q "%IMP_RAW%" >nul 2>&1
if defined IMP_BODY if exist "%IMP_BODY%" del /f /q "%IMP_BODY%" >nul 2>&1
exit /b 1

:check_forbidden
findstr /I /L "%~1" "%IMP_BODY%" >nul
if errorlevel 2 (
  echo error: findstr failed while checking imports for %CHECK_BIN%
  exit /b 1
)
if not errorlevel 1 (
  echo error: forbidden non-Win7-SP1 or dynamic CRT dependency detected in %CHECK_BIN%:
  findstr /I /L "%~1" "%IMP_BODY%"
  exit /b 1
)
exit /b 0
