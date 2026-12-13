@echo off
rem Builds MortalBow (command line + interface).
setlocal
cd /d "%~dp0"
rem Optional local settings (not published): local.bat can set
rem CARGO_TARGET_DIR and MB_OUTPUT_DIR. See local.example.bat.
if exist "%~dp0local.bat" call "%~dp0local.bat"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%~dp0target"
where cargo >nul 2>&1
if errorlevel 1 (
  echo cargo was not found. Install Rust from https://rustup.rs and open a new terminal.
  pause
  exit /b 1
)
echo Building MortalBow. The first build takes a while.
echo.
cargo build --release --locked -p mb-cli -p mb-ui
if errorlevel 1 goto failed
echo.
echo Done:
echo   %CARGO_TARGET_DIR%\release\mortalbow.exe
echo   %CARGO_TARGET_DIR%\release\mortalbow-ui.exe
echo.
pause
exit /b 0

:failed
rem Runs again only to save the error to a file (fast: stops at the same point).
cargo --version > build-log.txt 2>&1
rustc --version >> build-log.txt 2>&1
rustup show active-toolchain >> build-log.txt 2>&1
cargo build --release --locked -p mb-cli -p mb-ui >> build-log.txt 2>&1
echo.
echo FAILED. The error was saved to build-log.txt in this folder.
echo.
pause
exit /b 1
