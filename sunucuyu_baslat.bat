@echo off
REM KriptoChat sunucusunu baslatir (durdurmak icin Ctrl+C)
cd /d "%~dp0"
set PYTHONUTF8=1
.venv\Scripts\python -m server
pause
