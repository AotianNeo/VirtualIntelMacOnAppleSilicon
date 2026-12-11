@echo off
rem Build viogpu3d.sys via MSBuild (inside VMPal "Windows 11 on ARM" VM or x64 Windows CI).
rem Usage: build-kmd.cmd <minor-version>   e.g. build-kmd.cmd 58074
setlocal enabledelayedexpansion
if "%~1"=="" (echo usage: build-kmd.cmd MINOR ^(e.g. 58074^) & exit /b 2)
set "MINOR=%~1"

if defined VAG_REPO (
  set "REPO=%VAG_REPO%"
) else (
  for %%I in ("%~dp0..\..\..\..") do set "REPO=%%~fI"
)

if not defined VIOGPU_SRC set "VIOGPU_SRC=%REPO%\Source\Build\GPU-src\viogpu-wddm"
set "VCXPROJ=%VIOGPU_SRC%\viogpu3d\viogpu3d.vcxproj"

set "MSB="
for /f "delims=" %%i in ('where msbuild.exe 2^>nul') do if not defined MSB set "MSB=%%i"
if not defined MSB (
  set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
  if exist "!VSWHERE!" (
    for /f "usebackq delims=" %%i in (`"!VSWHERE!" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do (
      if not defined MSB set "MSB=%%i"
    )
  )
)
if not defined MSB set "MSB=C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
if not exist "%MSB%" (echo error: MSBuild.exe not found & exit /b 1)

set "HOST_ARCH=%PROCESSOR_ARCHITECTURE%"
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v PROCESSOR_ARCHITECTURE 2^>nul') do set "HOST_ARCH=%%a"
set "EXTRA_PROPS="
if /I "%HOST_ARCH%"=="ARM64" set "EXTRA_PROPS=/p:SkipPackageVerification=true /p:ApiValidator_Enable=false"

"%MSB%" "%VCXPROJ%" /p:Configuration="Win10 Release" /p:Platform=x64 /p:_BUILD_MINOR_VERSION_=%MINOR% %EXTRA_PROPS% /v:m /nologo
if errorlevel 1 (echo BUILD_FAILED & exit /b 1)
echo BUILD_OK
