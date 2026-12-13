@echo off
rem Installs MortalBow (service + firewall) from a source build. Asks for administrator.
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
  if "%~1"=="elevated" (
    echo Could not get administrator rights.
    echo Right-click this file and choose "Run as administrator".
    echo.
    pause
    exit /b 1
  )
  echo Opening an administrator window...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'elevated' -Verb RunAs"
  exit /b
)
rem Optional local settings (not published): local.bat can set
rem CARGO_TARGET_DIR and MB_OUTPUT_DIR. See local.example.bat.
if exist "%~dp0local.bat" call "%~dp0local.bat"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%~dp0target"
set "EXE=%~dp0mortalbow.exe"
if not exist "%EXE%" set "EXE=%CARGO_TARGET_DIR%\release\mortalbow.exe"
if not exist "%EXE%" (
  echo mortalbow.exe not found. Run build.bat first.
  echo.
  pause
  exit /b 1
)
"%EXE%" install
if errorlevel 1 (
  echo.
  echo INSTALL FAILED. See the message above.
) else (
  echo.
  echo Installed. Check with: "%ProgramFiles%\MortalBow\mortalbow.exe" status
)
echo.
pause
