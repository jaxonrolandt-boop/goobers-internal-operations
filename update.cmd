@echo off
title Goobers Internal Operations - update

rem One-click update. Double-click this file, or drop an update zip onto it.
rem
rem It finds the newest goobers-update-*.zip, stops the bot, backs up your
rem settings and database, installs the new code, runs the self-test, and
rem starts the bot again. If the self-test fails, everything is put back
rem the way it was. update.py has the details.
rem
rem The line that runs it is a single line on purpose. Windows reads a script
rem like this from the file one line at a time as it goes, so an update that
rem replaced this file part-way through would otherwise carry on from the
rem middle of the new one.

if not exist "%~dp0.venv\Scripts\python.exe" goto :nopython

"%~dp0.venv\Scripts\python.exe" "%~dp0update.py" --pause %* && exit /b 0 || exit /b 1

:nopython
echo No interpreter at "%~dp0.venv\Scripts\python.exe"
echo Recreate the virtual environment, then run this again.
pause
exit /b 1
