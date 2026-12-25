@echo off
rem Register the yggdrasil-c daemon as a Windows service.
rem
rem Mirrors the yggdrasil-go 0.5.16 MSI ServiceInstall/ServiceControl
rem (contrib/msi/build-msi.sh in the yggdrasil-go tree): same account
rem (LocalSystem), start type (auto), service type (own process), load
rem order group (NetworkProvider), error control (normal), display name
rem style and configuration layout:
rem   config: %ALLUSERSPROFILE%\Yggdrasil\yggdrasil.conf
rem   log:    %ALLUSERSPROFILE%\Yggdrasil\yggdrasil.log   (-logto)
rem The original registers the service under the name "Yggdrasil"; this
rem script defaults to "YggdrasilC" so it can coexist with an installed
rem Go yggdrasil service (pass "Yggdrasil" as ServiceName to use that name).
rem
rem Usage:
rem   install-service.bat [install^|remove^|start^|stop] [ServiceName] [ConfigFile]
rem
rem When the service receives Stop/Shutdown from the Service Control
rem Manager the daemon shuts down cleanly; on Windows 7 it leaves the
rem wintun adapter in place for reuse (pinned, see docs/windows-service.md).
setlocal
set ACTION=%~1
if "%ACTION%"=="" set ACTION=install
set NAME=%~2
if "%NAME%"=="" set NAME=YggdrasilC
set CONF=%~3
if "%CONF%"=="" set CONF=%ALLUSERSPROFILE%\Yggdrasil\yggdrasil.conf
set LOG=%ALLUSERSPROFILE%\Yggdrasil\yggdrasil.log
set EXE=%~dp0yggdrasil-c.exe

if /i "%ACTION%"=="install" goto install
if /i "%ACTION%"=="remove" goto remove
if /i "%ACTION%"=="start" goto start
if /i "%ACTION%"=="stop" goto stop
echo Usage: %~nx0 [install^|remove^|start^|stop] [ServiceName] [ConfigFile]
exit /b 2

:install
if not exist "%EXE%" (
  echo yggdrasil-c.exe not found next to this script: %EXE%
  exit /b 1
)
if not exist "%~dp0wintunpin64.exe" (
  echo Note: wintunpin64.exe not found next to yggdrasil-c.exe.
  echo Only the 32-bit daemon needs it on 64-bit Windows 7; the 64-bit
  echo daemon sets the persistent-adapter pin directly. Without it the
  echo 32-bit daemon falls back to a fresh adapter + profile cleanup.
)
if not exist "%ALLUSERSPROFILE%\Yggdrasil" mkdir "%ALLUSERSPROFILE%\Yggdrasil"
if not exist "%CONF%" (
  echo Generating %CONF% ...
  "%EXE%" -genconf > "%CONF%"
)
sc create %NAME% binPath= "\"%EXE%\" --config \"%CONF%\" -logto \"%LOG%\"" start= auto type= own error= normal DisplayName= "Yggdrasil C Service"
if errorlevel 1 exit /b 1
sc description %NAME% "Yggdrasil Network router process (C port)"
sc config %NAME% group= "NetworkProvider"
echo Service %NAME% installed (LocalSystem, auto start, own process).
echo Config: %CONF%
echo Log:    %LOG%
echo Start it with: %~nx0 start %NAME%
exit /b 0

:remove
sc stop %NAME% >nul 2>&1
sc delete %NAME%
exit /b 0

:start
sc start %NAME%
exit /b 0

:stop
sc stop %NAME%
exit /b 0
