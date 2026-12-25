@echo off
rem Registers a Task Scheduler task: on every start/stop of the Yggdrasil
rem service (SCM event 7036) it removes stale "Yggdrasil N" network profiles
rem and restores the active profile name "Yggdrasil" plus the user category
rem (Private). Log: C:\yggtest\cleanup-task.log
schtasks /Create /TN "Yggdrasil Profile Cleanup" /SC ONEVENT /EC System /MO "*[System[Provider[@Name='Service Control Manager'] and EventID=7036]] and *[EventData[Data[@Name='param1']='Yggdrasil Service']]" /TR "cmd /c echo ==== %%DATE%% %%TIME%% >> C:\yggtest\cleanup-task.log 2>&1 && powershell -NoProfile -ExecutionPolicy Bypass -File C:\yggtest\cleanup-yggdrasil-profiles.ps1 -AfterServiceStart >> C:\yggtest\cleanup-task.log 2>&1" /RU "NT AUTHORITY\SYSTEM" /RL HIGHEST /F
if errorlevel 1 (
  echo TASK-CREATE-FAILED
) else (
  echo TASK-CREATED
)
