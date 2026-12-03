@echo off
setlocal
cd /d "%~dp0"
if not exist "backend\.venv\Scripts\python.exe" (echo Run 1-SETUP.cmd first. & pause & exit /b 1)
if not exist "frontend\FORENXAI.Desktop\publish\FORENXAI.Desktop.exe" (echo Windows desktop executable is missing. See README.txt. & pause & exit /b 1)
call "%~dp0windows-settings.cmd"
start "" "%~dp0frontend\FORENXAI.Desktop\publish\FORENXAI.Desktop.exe"
