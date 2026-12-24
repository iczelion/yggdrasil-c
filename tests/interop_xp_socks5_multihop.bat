@echo off
rem ============================================================
rem tests\interop_xp_socks5_multihop.bat
rem Contract item C6: multi-hop SOCKS5 over the REAL Yggdrasil network.
rem
rem Starts an ephemeral C node that peers ONLY to public peers (no
rem LAN link to the daemon under test) with a local SOCKS5 endpoint,
rem then drives a SOCKS5 CONNECT through it to the XP daemon's
rem -remote-tcp forward ([200:122f:5d33:15ac:8b84:d392:edf9:3522]:2222,
rem same target as interop_xp_service_forward.bat). The route to the
rem daemon is multi-hop through the public network on every probe.
rem
rem PRECONDITION: the yggstackd service on this host must run with
rem   -remote-tcp 2222:127.0.0.1:22
rem (the daemon under test provides the SSH banner at :2222).
rem
rem Usage:  tests\interop_xp_socks5_multihop.bat
rem Result: RN-TEST-PASS or RN-TEST-FAIL on stdout.
rem ============================================================
setlocal enabledelayedexpansion
rem NOTE: keep w64devkit/mingw32 OFF this PATH: its BusyBox ping lacks -n.
set PATH=C:\WINDOWS\system32;C:\WINDOWS
set TARGET=200:122f:5d33:15ac:8b84:d392:edf9:3522
set TARGETPORT=2222
set CONF=C:\yggtemp\s5m_node.conf
set NODELOG=C:\yggtemp\s5m_node.log
set GET=C:\yggtemp\socks5get.exe
set RUNDIR=C:\yggdrasil-c
set LOCALPORT=11082
set PROBES=10
if not exist C:\yggtemp mkdir C:\yggtemp

rem --- build the SOCKS5 probe client (no inet_pton on XP: ygg_addr_parse) ---
set GCC=C:\w64devkit\bin\gcc.exe
if not exist %GCC% (echo RN-TEST-FAIL no-gcc & exit /b 1)
cd /d %RUNDIR%
%GCC% -O1 -w -I %RUNDIR%\include -o %GET% %RUNDIR%\tests\socks5get.c %RUNDIR%\src\ygg\addr.c -lws2_32 > C:\yggtemp\s5m_gcc.log 2>&1
if not exist %GET% (echo RN-TEST-FAIL socks5get-build & exit /b 1)

rem --- generate and patch the ephemeral node config ---
yggstack-c.exe -genconf > %CONF% 2>nul
if not exist %CONF% (echo RN-TEST-FAIL genconf & exit /b 1)
C:\Git\bin\perl.exe %RUNDIR%\tests\interop_xp_socks5_multihop_conf.pl %CONF%
if errorlevel 1 (echo RN-TEST-FAIL conf-patch & exit /b 1)
if not exist %RUNDIR%\yggstack-c.exe (echo RN-TEST-FAIL no-yggstack-c & exit /b 1)

rem --- start the ephemeral node: public peers only, local SOCKS5 endpoint ---
start "S5M-Ephemeral" cmd /c "%RUNDIR%\yggstack-c.exe -useconffile %CONF% -socks 127.0.0.1:%LOCALPORT% > %NODELOG% 2>&1"

rem --- warm-up: wait until a multi-hop SOCKS5 CONNECT succeeds (max ~120s) ---
set /a TRIES=0
:WARM
set /a TRIES+=1
%GET% 127.0.0.1 %LOCALPORT% %TARGET% %TARGETPORT% > C:\yggtemp\s5m_probe.txt 2>&1
findstr BANNER C:\yggtemp\s5m_probe.txt > nul
if not errorlevel 1 goto WARMOK
if %TRIES% GEQ 24 (echo RN-TEST-FAIL warmup & type C:\yggtemp\s5m_probe.txt & exit /b 1)
C:\WINDOWS\system32\ping.exe -n 6 127.0.0.1 > nul
goto WARM
:WARMOK
echo ==WARMUP-OK after %TRIES% tries==

rem --- the probe window: every probe must carry the SSH banner ---
set /a OK=0
for /l %%i in (1,1,%PROBES%) do (
  %GET% 127.0.0.1 %LOCALPORT% %TARGET% %TARGETPORT% > C:\yggtemp\s5m_probe.txt 2>&1
  if not errorlevel 1 findstr BANNER C:\yggtemp\s5m_probe.txt > nul && set /a OK+=1
  type C:\yggtemp\s5m_probe.txt
  C:\WINDOWS\system32\ping.exe -n 4 127.0.0.1 > nul
)
echo ==OK=%OK% of %PROBES%==
if %OK% EQU %PROBES% (echo RN-TEST-PASS & exit /b 0)
echo RN-TEST-FAIL %OK%/%PROBES%
exit /b 1
