@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -c "import PyInstaller" >nul 2>nul
if not %errorlevel%==0 (
    echo [build] Installing PyInstaller...
    python -m pip install pyinstaller
)
python "%~dp0build_exe.py"
