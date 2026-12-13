@echo off
rem Read-only audits: change nothing and need no administrator.
setlocal
rem Optional local settings (not published): local.bat can set
rem CARGO_TARGET_DIR and MB_OUTPUT_DIR. See local.example.bat.
if exist "%~dp0local.bat" call "%~dp0local.bat"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%~dp0target"
set "EXE=%~dp0mortalbow.exe"
if not exist "%EXE%" set "EXE=%CARGO_TARGET_DIR%\release\mortalbow.exe"
if not exist "%EXE%" set "EXE=%ProgramFiles%\MortalBow\mortalbow.exe"
"%EXE%" drivers
echo.
"%EXE%" harden
echo.
pause
