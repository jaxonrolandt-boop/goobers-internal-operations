@echo off
rem Opens the owner window: the control panel in a window of its own, signed
rem in as the owner, with the tools the web panel does not have.
rem
rem The tray opens it for you when the bot starts. This is for opening it by
rem hand. It only works on the PC the bot runs on, and only while it runs.

if not exist "%~dp0.venv\Scripts\pythonw.exe" goto :nopython

start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0window.py"
exit /b 0

:nopython
echo No interpreter at "%~dp0.venv\Scripts\pythonw.exe"
echo Recreate the virtual environment, then run this again.
pause
exit /b 1
