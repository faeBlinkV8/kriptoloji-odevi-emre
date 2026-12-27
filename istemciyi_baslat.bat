@echo off
REM KriptoChat istemcisini (arayuz) baslatir. Once sunucu calisiyor olmali.
cd /d "%~dp0"
set PYTHONUTF8=1
start "" .venv\Scripts\pythonw -m client
