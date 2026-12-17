@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "%~dp0GeminiDesktopBridge.exe" (
    start "" "%~dp0GeminiDesktopBridge.exe" --replace %*
    exit /b 0
)
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0daemon.py" --replace %*
) else (
    python "%~dp0daemon.py" --replace %*
)
