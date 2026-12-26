@echo off
setlocal
cd /d "%~dp0"
py -3 -m rot4_webscan.gui
if errorlevel 1 (
  echo.
  echo ROT4 Web Security Scanner could not open. Check Python 3.11+ and Tkinter.
  pause
)
