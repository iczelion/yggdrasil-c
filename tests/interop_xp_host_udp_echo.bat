@echo off
rem ============================================================
rem tests\interop_xp_host_udp_echo.bat
rem Milestone 4 gap 1 evidence: Core.ReadFrom packet delivery through
rem the host UDP endpoint to an ACTUAL host application socket.
rem
rem Two ephemeral C nodes peer directly over loopback TCP. Each runs a
rem -host-udp endpoint; a plain UDP-socket host application on each side
rem attaches with a zero-length datagram and exchanges raw IPv6/UDP echo
rem packets through the mesh (OS network stack on both ends).
rem
rem Usage:  tests\interop_xp_host_udp_echo.bat [COUNT] [INTERVAL_MS]
rem Result: HOST-UDP-TEST-PASS or HOST-UDP-TEST-FAIL on stdout.
rem ============================================================
setlocal enabledelayedexpansion
set PATH=C:\WINDOWS\system32;C:\WINDOWS
set RUNDIR=C:\yggdrasil-c
set T=C:\yggtemp
set COUNT=%1
if "%COUNT%"=="" set COUNT=30
set INTERVAL=%2
if "%INTERVAL%"=="" set INTERVAL=250
if not exist %T% mkdir %T%
cd /d %RUNDIR%
if not exist %RUNDIR%\host_udp_app.exe (echo HOST-UDP-TEST-FAIL no-host-app-build & exit /b 1)
if not exist %RUNDIR%\yggdrasil-c.exe (echo HOST-UDP-TEST-FAIL no-daemon-build & exit /b 1)
echo ==HUSTART %TIME% %DATE%==

rem --- two node configs: A listens, B peers to A (deterministic 1 hop) ---
yggdrasil-c.exe -genconf > %T%\ha.conf 2>nul
C:\Git\bin\perl.exe %RUNDIR%\tests\interop_xp_host_udp_conf.pl %T%\ha.conf - tcp://127.0.0.1:4399 9101
if errorlevel 1 (echo HOST-UDP-TEST-FAIL conf-a & goto cleanup)
yggdrasil-c.exe -genconf > %T%\hb.conf 2>nul
C:\Git\bin\perl.exe %RUNDIR%\tests\interop_xp_host_udp_conf.pl %T%\hb.conf tcp://127.0.0.1:4399 - 9102
if errorlevel 1 (echo HOST-UDP-TEST-FAIL conf-b & goto cleanup)

rem --- start both nodes with host UDP endpoints ---
start "RN-HostA" cmd /c "%RUNDIR%\yggdrasil-c.exe --config %T%\ha.conf -host-udp 127.0.0.1:9500 > %T%\ha.log 2>&1"
start "RN-HostB" cmd /c "%RUNDIR%\yggdrasil-c.exe --config %T%\hb.conf -host-udp 127.0.0.1:9502 > %T%\hb.log 2>&1"
C:\WINDOWS\system32\ping.exe -n 9 127.0.0.1 > nul

rem --- learn the nodes' Yggdrasil addresses (printed at startup) ---
set A_ADDR=
set B_ADDR=
for /f "tokens=5" %%a in ('findstr /c:"node address" %T%\ha.log') do set A_ADDR=%%a
for /f "tokens=5" %%a in ('findstr /c:"node address" %T%\hb.log') do set B_ADDR=%%a
if "!A_ADDR!"=="" (echo HOST-UDP-TEST-FAIL no-addr-a & goto cleanup)
if "!B_ADDR!"=="" (echo HOST-UDP-TEST-FAIL no-addr-b & goto cleanup)
echo ==HUADDRS A=!A_ADDR! B=!B_ADDR!==

rem --- host application B: echo server on a plain UDP socket ---
start "RN-HostSrv" cmd /c "%RUNDIR%\host_udp_app.exe --bind 127.0.0.1:9503 --endpoint 127.0.0.1:9502 --self !B_ADDR! --peer !A_ADDR! --serve %COUNT% > %T%\hb_app.log 2>&1"
C:\WINDOWS\system32\ping.exe -n 3 127.0.0.1 > nul

rem --- host application A: client on a plain UDP socket ---
%RUNDIR%\host_udp_app.exe --bind 127.0.0.1:9501 --endpoint 127.0.0.1:9500 --self !A_ADDR! --peer !B_ADDR! --count %COUNT% --interval %INTERVAL% > %T%\ha_app.log 2>&1
findstr /c:"HOSTAPP-PASS" %T%\ha_app.log > nul
if errorlevel 1 (
  type %T%\ha_app.log
  echo HOST-UDP-TEST-FAIL client
) else (
  type %T%\ha_app.log
  echo HOST-UDP-TEST-PASS count=%COUNT%
)

:cleanup
taskkill /fi "WINDOWTITLE eq RN-HostA" /t /f > nul 2>&1
taskkill /fi "WINDOWTITLE eq RN-HostB" /t /f > nul 2>&1
taskkill /fi "WINDOWTITLE eq RN-HostSrv" /t /f > nul 2>&1
del %T%\ha.conf %T%\hb.conf > nul 2>&1
exit /b 0
