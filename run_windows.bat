@echo off
py -m pip install -r requirements.txt
if errorlevel 1 (
  echo Could not install dependencies. Check your internet connection and Python installation.
  pause
  exit /b 1
)
py app.py
pause
