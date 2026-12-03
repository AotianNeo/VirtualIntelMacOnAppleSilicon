@echo off
rem Build viogpu3d.sys inside the VMPal "Windows 11 on ARM" VM.
rem Sources come from the Mac through VMPal's Z: share; the build tree is VM-local.
rem Usage: build-kmd.cmd <minor-version>   e.g. build-kmd.cmd 58074
setlocal
if "%~1"=="" (echo usage: build-kmd.cmd MINOR ^(e.g. 58074^) & exit /b 2)
set MINOR=%~1
set REPO=Z:\Projects\VirtualAeroGlassOnAppleSilicon
set MSB="C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
%MSB% "%REPO%\Source\Build\GPU-src\viogpu-wddm\viogpu3d\viogpu3d.vcxproj" /p:Configuration="Win10 Release" /p:Platform=x64 /p:_BUILD_MINOR_VERSION_=%MINOR% /v:m /nologo
if errorlevel 1 (echo BUILD_FAILED & exit /b 1)
echo BUILD_OK
