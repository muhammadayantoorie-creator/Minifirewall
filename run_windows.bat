@echo off
REM MiniFW launcher for Windows: re-launches itself as Administrator,
REM installs pydivert if missing, starts the firewall and opens the dashboard.
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator rights...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
python -c "import pydivert" 2>nul || python -m pip install pydivert
start "" http://127.0.0.1:8080
python -m minifw run --backend windivert --rules demo\demo_rules.json
pause
