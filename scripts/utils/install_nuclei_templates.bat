@echo off
echo =========================================
echo Installing Nuclei Templates for Bounty Hunter
echo =========================================
echo.
echo Step 1: Creating templates directory...
set TEMPLATES_DIR=%APPDATA%\nuclei\templates\nuclei-templates-main
if not exist "%TEMPLATES_DIR%" mkdir "%TEMPLATES_DIR%"
echo Created: %TEMPLATES_DIR%
echo.
echo Step 2: Downloading Nuclei templates...
cd /d "%TEMPLATES_DIR%"
echo Cloning from https://github.com/projectdiscovery/nuclei-templates.git...
git clone https://github.com/projectdiscovery/nuclei-templates.git .
echo.
echo =========================================
echo Installation Complete!
echo Templates at: %TEMPLATES_DIR%
echo =========================================
pause