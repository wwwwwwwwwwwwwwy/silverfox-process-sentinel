@echo off
chcp 936 >nul
title SilverFox Process Sentinel
setlocal
cd /d "%~dp0"

set "DATA=%LOCALAPPDATA%\SilverFoxSentinel"
if not exist "%DATA%" mkdir "%DATA%" >nul 2>nul
if exist "%DATA%\watchdog.pause" del /q "%DATA%\watchdog.pause" >nul 2>nul

rem Pick a pythonw interpreter: python_path.txt -> bundled runtime -> pyw -3
set "PYW="
if exist "%~dp0python_path.txt" set /p PYW=<"%~dp0python_path.txt"
if not defined PYW if exist "%~dp0runtime\pythonw.exe" set "PYW=%~dp0runtime\pythonw.exe"

if defined PYW (
  start "" /b "%PYW%" "%~dp0watchdog.py"
) else (
  start "" /b pyw -3 "%~dp0watchdog.py"
)

rem Always open/attach the UI. 启动界面.bat checks for a running instance and
rem opens that window instead of starting a second monitor.
call "%~dp0启动界面.bat"
endlocal
