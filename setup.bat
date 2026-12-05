@echo off
rem CIPHER setup for Windows: creates .venv and installs the tested dependency versions.
setlocal
cd /d "%~dp0"
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY (where python >nul 2>nul && set PY=python)
if not defined PY (
  echo Python 3.11 or newer is required. Install it from https://www.python.org/downloads/ and run this again.
  exit /b 1
)
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if errorlevel 1 (
  echo CIPHER needs Python 3.11 or newer.
  exit /b 1
)
echo Creating virtual environment in .venv ...
%PY% -m venv .venv || exit /b 1
.venv\Scripts\python -m pip install --upgrade pip >nul
if "%1"=="--dev" (
  .venv\Scripts\python -m pip install -r requirements-dev.txt || exit /b 1
  .venv\Scripts\python -m playwright install chromium
) else (
  .venv\Scripts\python -m pip install -r requirements.lock || exit /b 1
)
if not exist cipher.toml copy cipher.example.toml cipher.toml >nul
.venv\Scripts\python run.py --check
echo.
echo Setup complete. Start CIPHER with:  start.bat
