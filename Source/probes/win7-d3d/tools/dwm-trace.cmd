@echo off
rem Capture dwmcore's own ETW events while uxsms is restarted.
rem Run elevated (logman create and sc stop both need admin).
logman stop dwmtrace -ets >nul 2>&1
logman create trace dwmtrace -p "Microsoft-Windows-Dwm-Core" 0xFFFFFFFF 5 -o C:\dwm.etl -ets
sc stop uxsms
timeout /t 2 /nobreak >nul
sc start uxsms
timeout /t 10 /nobreak >nul
logman stop dwmtrace -ets
tracerpt C:\dwm.etl -o C:\dwm.csv -of CSV -y
echo DONE
