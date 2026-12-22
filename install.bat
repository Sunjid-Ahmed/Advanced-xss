@echo off
title Advanced-xss - One Click Install
echo ============================================
echo   Advanced-xss — Unified XSS Testing Tool
echo   Developed by: r00t_d3f4ult
echo   GitHub: https://github.com/Sunjid-Ahmed
echo ============================================
echo.

echo [*] Checking Python installation...
python --version >nul 2>&1
if errorlevel 1 (
    echo [!] Python not found. Please install Python from https://python.org
    pause
    exit /b 1
)
echo [+] Python found.

echo [*] Installing required packages...
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo [!] Failed to install requirements.
    pause
    exit /b 1
)
echo [+] All packages installed successfully.

echo.
echo ============================================
echo   Installation Complete!
echo ============================================
echo.
echo [*] To run a full scan:
echo     python main.py -u "https://target.com/page?id=1" --all
echo.
echo [*] To run only reflected/stored XSS scan:
echo     python main.py -u "https://target.com/page?id=1" --scan
echo.
echo [*] For help:
echo     python main.py --help
echo.
pause
