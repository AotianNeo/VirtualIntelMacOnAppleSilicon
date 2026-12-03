@echo off
rem Runs d3dprobe from whichever folder this file sits in.
rem The report goes to this console, to %TEMP%\d3dprobe.txt and -- when the
rem driver answers escape 0x403 -- to COM1 via the display driver's own port
rem write, which is the only channel user mode can rely on in this guest.
setlocal
set "P=%~dp0d3dprobe.exe"
if not exist "%P%" ( echo d3dprobe.exe not found next to this script & pause & exit /b 1 )
echo ============================================================
echo  d3dprobe: asking the display driver directly
echo ============================================================
echo.
"%P%" all
echo.
echo ============================================================
echo  Report file: %TEMP%\d3dprobe.txt
echo  Keep this window open -- a screenshot of it is the report.
echo ============================================================
pause
