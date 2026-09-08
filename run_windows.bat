@echo off
setlocal
if not exist ".venv\Scripts\python.exe" py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
if "%~1"=="" (
  .venv\Scripts\python.exe fortqrf.py --help
) else (
  .venv\Scripts\python.exe fortqrf.py %*
)
