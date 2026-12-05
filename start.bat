@echo off
rem Start CIPHER (serves on 127.0.0.1 only). Extra arguments are passed through.
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo CIPHER is not set up yet. Run setup.bat first.
  exit /b 1
)
if exist cipher.toml (
  .venv\Scripts\python run.py --config cipher.toml %*
) else (
  .venv\Scripts\python run.py %*
)
