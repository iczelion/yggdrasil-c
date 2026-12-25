@echo off
rem Build the 64-bit Windows binaries on DEV-PC with C:\w64devkit-x64
rem (multilib kit: plain gcc defaults to x86_64). Usage:
rem   tools\windows\build64.bat [clean]
setlocal
set PATH=C:\w64devkit-x64\bin;C:\Git\bin;%PATH%
cd /d %~dp0..\..
if /i "%~1"=="clean" mingw32-make WIN64=1 CC=gcc clean
mingw32-make WIN64=1 CC=gcc yggdrasil-c.exe yggdrasilctl-c.exe test_ygg_wintun.exe
echo BUILD64-RC=%ERRORLEVEL%
endlocal
