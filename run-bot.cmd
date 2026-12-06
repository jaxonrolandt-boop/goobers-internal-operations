@echo off
setlocal

rem Launcher for the scheduled task that starts this bot at logon.
rem
rem It deliberately BLOCKS for as long as the bot runs rather than spawning
rem and exiting. Task Scheduler then sees the task as still running, and its
rem "do not start a new instance" setting genuinely prevents a second copy.
rem That matters more than it looks: Discord allows one gateway session per
rem shard, so two processes sharing this token would fight over which one
rem receives each interaction and the bot would misbehave in ways that are
rem miserable to diagnose.
rem
rem Output goes to data\bot.log because a scheduled task has no console to
rem print to. Nothing secret is logged: the token is never printed, and the
rem passwords exist only as hashes.

set "ROOT=%~dp0"
cd /d "%ROOT%"

if not exist "%ROOT%data" mkdir "%ROOT%data"

set "LOG=%ROOT%data\bot.log"
set "PY=%ROOT%.venv\Scripts\python.exe"

if not exist "%PY%" goto :nopython

rem Second guard, for the case Task Scheduler cannot cover: someone running
rem this file by hand while the bot is already up. The panel binds 127.0.0.1
rem only while the bot is live, so a listener there means it is running.
netstat -ano -p tcp | findstr /C:"127.0.0.1:8787" | findstr /C:"LISTENING" >nul 2>&1
if not errorlevel 1 goto :already

echo.>>"%LOG%"
echo ==================================================================>>"%LOG%"
echo starting %DATE% %TIME%>>"%LOG%"
echo ==================================================================>>"%LOG%"

"%PY%" "%ROOT%bot.py" >>"%LOG%" 2>&1
set "RC=%ERRORLEVEL%"

echo exited %DATE% %TIME% with code %RC%>>"%LOG%"
exit /b %RC%

:already
echo.>>"%LOG%"
echo skipped %DATE% %TIME% - already running, panel port 8787 is listening>>"%LOG%"
exit /b 0

:nopython
echo.>>"%LOG%"
echo FAILED %DATE% %TIME% - no interpreter at %PY%>>"%LOG%"
echo Recreate the virtual environment, then try again.>>"%LOG%"
exit /b 1
