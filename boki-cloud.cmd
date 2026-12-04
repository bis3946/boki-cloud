@echo off
setlocal
set "BOKI_ROOT=%~dp0"
if exist "%BOKI_ROOT%.venv\Scripts\python.exe" (
    "%BOKI_ROOT%.venv\Scripts\python.exe" "%BOKI_ROOT%boki_cloud_cli.py" %*
) else (
    python "%BOKI_ROOT%boki_cloud_cli.py" %*
)
exit /b %ERRORLEVEL%
