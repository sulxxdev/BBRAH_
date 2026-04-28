@echo off
title Bug Bounty Agent
color 0A
echo.
echo  ██████╗ ██╗   ██╗ ██████╗     ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
echo  ██╔══██╗██║   ██║██╔════╝     ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
echo  ██████╔╝██║   ██║██║  ███╗    ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
echo  ██╔══██╗██║   ██║██║   ██║    ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
echo  ██████╔╝╚██████╔╝╚██████╔╝    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
echo  ╚═════╝  ╚═════╝  ╚═════╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
echo.
echo  by Yoosuf -- Titan
echo  59 modules + 12,957 Nuclei templates
echo.
echo ============================================================
echo   COMMANDS
echo ============================================================
echo.
echo   Full Monster Scan:
echo   python cli.py bughunt TARGET.com
echo.
echo   Quick Scan (no Nuclei):
echo   python cli.py bughunt TARGET.com --profile quick
echo.
echo   Stealth Mode:
echo   python cli.py bughunt TARGET.com --profile stealth
echo.
echo   Generate Reports:
echo   python gen_report.py
echo.
echo   Web UI (browser dashboard):
echo   python web_ui.py
echo   Then open: http://localhost:8001
echo.
echo   Auto-Hunt (HackerOne programs):
echo   python cli.py hunt
echo.
echo ============================================================
echo.
cd /d "%~dp0"
C:\Python314\python.exe cli.py %*
