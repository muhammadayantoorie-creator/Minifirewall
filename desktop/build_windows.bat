@echo off
REM Builds dist\MiniFW\MiniFW.exe. Keep the whole dist\MiniFW folder together.
cd /d "%~dp0.."
python -m venv build\venv || exit /b 1
build\venv\Scripts\python -m pip install pywebview pyinstaller pydivert || exit /b 1
build\venv\Scripts\python -m PyInstaller --noconfirm --clean --windowed --name MiniFW ^
  --icon "%cd%\desktop\minifw.ico" --paths . --paths demo --hidden-import servers --hidden-import traffic ^
  --collect-all pydivert --add-data "%cd%\demo\demo_rules.json;demo" --add-data "%cd%\demo\threat_list.txt;demo" --specpath build desktop\launcher.py || exit /b 1
echo.
echo Done: dist\MiniFW\MiniFW.exe
