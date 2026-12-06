@echo off
setlocal

rem Starts the tray icon for this bot.
rem
rem The tray is what owns the bot: it starts it on launch, and its menu is
rem how you stop and restart it. So the tray is the thing that needs to run
rem at logon, not the bot directly. The scheduled task points straight at
rem pythonw.exe and tray.py; this file is here for starting it by hand.
rem
rem pythonw.exe rather than python.exe, so the tray has no console of its own
rem and nothing flashes a black window onto the desktop at logon.

set "ROOT=%~dp0"
cd /d "%ROOT%"

set "PYW=%ROOT%.venv\Scripts\pythonw.exe"
if not exist "%PYW%" goto :nopython

start "" "%PYW%" "%ROOT%tray.py"
exit /b 0

:nopython
echo No interpreter at %PYW%
echo Recreate the virtual environment, then run this again.
pause
exit /b 1
