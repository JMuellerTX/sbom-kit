@echo off
rem TESTBED ONLY: Orbit CLI stand-in, see orbit-mock.ps1
setlocal
rem a PowerShell 7 parent leaks its PSModulePath; Windows PowerShell then cannot load its own modules
set "PSModulePath="
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0orbit-mock.ps1" %*
exit /b %ERRORLEVEL%
