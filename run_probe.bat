@echo off
setlocal
cd /d "%~dp0"
rem Python 3 interpreter to use. Default: python from PATH.
rem Override with:  set DNS_PROBE_PYTHON=D:\path\to\python.exe
if not defined DNS_PROBE_PYTHON set "DNS_PROBE_PYTHON=python"
if not exist "%~dp0probe_logs" mkdir "%~dp0probe_logs"
set "LOG=%~dp0probe_logs\log_%RANDOM%.txt"
ipconfig /all > "%LOG%" 2>&1
"%DNS_PROBE_PYTHON%" "%~dp0dns_split_probe.py" %* >> "%LOG%" 2>&1
if errorlevel 1 echo Probe failed, see log: %LOG% & exit /b 1
echo Probe log: %LOG%
endlocal
