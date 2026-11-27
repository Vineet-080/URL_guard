@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv" (
    echo Creating Python virtual environment...
    python -m venv .venv
)

call .venv\Scripts\activate.bat

echo Installing dependencies...
python -m pip install --upgrade pip >nul
pip install -r requirements.txt

echo Starting URL Guard local inference server at http://127.0.0.1:8000 ...
uvicorn app:app --host 127.0.0.1 --port 8000 --reload
