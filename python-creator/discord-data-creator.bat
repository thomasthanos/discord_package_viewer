@echo off
REM Builds dist\generate_discord_viewer.exe with PyInstaller.
REM Paths are relative to this folder, so the repo can live anywhere.
REM checkpoint_data.py / checkpoint_ui.py are picked up automatically as imports;
REM the bundled Chart.js, the ui folder and the favicon must be added explicitly.
set ROOT=%~dp0..
pushd "%~dp0"
pyinstaller --noconfirm --onefile --windowed --clean --log-level "INFO" --optimize "1" ^
  --icon "%ROOT%\icon.ico" ^
  --add-binary "%ROOT%\icon.ico;." ^
  --add-binary "%ROOT%\browser-icon.ico;." ^
  --add-data "%ROOT%\vendor\chart.umd.min.js;vendor" ^
  --add-data "%ROOT%\ui;ui" ^
  "%ROOT%\generate_discord_viewer.py"
popd
pause
