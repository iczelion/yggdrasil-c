@echo off
rem ============================================================
rem tests\interop_xp_service_forward.bat
rem Milestone 4 evidence: Windows XP service-forward over the REAL
rem Yggdrasil network (gaps 3 + 2).
rem
rem Starts an EPHEMERAL C node that peers ONLY to public peers (no
rem direct link to the daemon under test), maps local TCP 2299 to the
rem daemon's service-forward endpoint, and requires the SSH service
rem banner to traverse the mesh on every probe over a soak window.
rem The temp node's path to the daemon is therefore multi-hop through
rem the public network and its route must converge and stay converged.
rem
rem Usage:  tests\interop_xp_service_forward.bat [SOAK_SECONDS]
rem Result: RN-TEST-PASS or RN-TEST-FAIL on stdout.
rem ============================================================
setlocal enabledelayedexpansion
rem NOTE: keep w64devkit/mingw32 OFF this PATH: its BusyBox ping lacks -n,
rem which silently destroys the probe interval. Use the system ping only.
set PATH=C:\WINDOWS\system32;C:\WINDOWS
set SOAK=%1
if "%SOAK%"=="" set SOAK=300
set TARGET=[200:122f:5d33:15ac:8b84:d392:edf9:3522]:2222
set CONF=C:\yggtemp\rn_node.conf
set NODELOG=C:\yggtemp\rn_node.log
set PROBELOG=C:\yggtemp\rn_probe.log
set LOCALPORT=2299
set RUNDIR=C:\yggdrasil-c
if not exist C:\yggtemp mkdir C:\yggtemp

rem --- find an ssh client for the banner probe ---
set SSH=ssh
%SSH% -V > nul 2>&1
if errorlevel 1 set SSH=C:\Git\bin\ssh.exe
%SSH% -V > nul 2>&1
if errorlevel 1 set SSH=C:\cygwin\bin\ssh.exe
%SSH% -V > nul 2>&1
if errorlevel 1 (echo RN-TEST-FAIL no-ssh-client & exit /b 1)
echo ==RN-START %TIME% %DATE%==

rem --- generate and patch the ephemeral node config ---
cd /d %RUNDIR%
yggstack-c.exe -genconf > %CONF% 2>nul
if not exist %CONF% (echo RN-TEST-FAIL genconf & exit /b 1)
C:\Git\bin\perl.exe %RUNDIR%\tests\interop_xp_service_forward_conf.pl %CONF%
if errorlevel 1 (echo RN-TEST-FAIL conf-patch & exit /b 1)

rem --- start the ephemeral node: only public peers, local map to target ---
start "RN-Ephemeral" cmd /c "%RUNDIR%\yggstack-c.exe -useconffile %CONF% -local-tcp 127.0.0.1:%LOCALPORT%:%TARGET% > %NODELOG% 2>&1"
C:\WINDOWS\system32\ping.exe -n 6 127.0.0.1 > nul

rem --- probe loop: SSH banner must cross the real mesh on every probe ---
set /a SUCC=0
set /a FAIL=0
set /a FLAP=0
set /a FIRSTOK=0
set /a ELAPSED=0
set SEENOK=0
:probe
C:\WINDOWS\system32\ping.exe -n 2 127.0.0.1 > nul
%SSH% -v -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -p %LOCALPORT% nobody@127.0.0.1 exit > %PROBELOG% 2>&1
findstr /c:"Remote protocol version" %PROBELOG% > nul
if errorlevel 1 (
  set /a FAIL+=1
  if !SEENOK!==1 set /a FLAP+=1
  echo RN-PROBE-FAIL t=!ELAPSED!
) else (
  set /a SUCC+=1
  if !FIRSTOK!==0 set /a FIRSTOK=!ELAPSED!
  set SEENOK=1
  echo RN-PROBE-OK t=!ELAPSED!
)
set /a ELAPSED+=30
if !ELAPSED! GEQ %SOAK% goto done
C:\WINDOWS\system32\ping.exe -n 31 127.0.0.1 > nul
goto probe

:done
echo ==RN-DONE succ=!SUCC! fail=!FAIL! first-ok=!FIRSTOK!=
rem --- cleanup: kill the ephemeral node tree by its window title only ---
taskkill /fi "WINDOWTITLE eq RN-Ephemeral" /t /f > nul 2>&1
del %CONF% > nul 2>&1
rem success: route converged (first banner) and never dropped once up
if !SUCC! LSS 1 (echo RN-TEST-FAIL no-convergence & exit /b 1)
if !FLAP! GTR 0 (echo RN-TEST-FAIL route-flap succ=!SUCC! fail=!FAIL! flap=!FLAP! & exit /b 1)
echo RN-TEST-PASS succ=!SUCC! fail=!FAIL! first-ok=!FIRSTOK!s soak=%SOAK%s
exit /b 0
