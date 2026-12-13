@echo off
rem Builds the single installer MortalBow-Setup.exe (both programs go inside it).
setlocal
cd /d "%~dp0"
rem Optional local settings (not published): local.bat can set
rem CARGO_TARGET_DIR and MB_OUTPUT_DIR. See local.example.bat.
if exist "%~dp0local.bat" call "%~dp0local.bat"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%~dp0target"
if not defined MB_OUTPUT_DIR set "MB_OUTPUT_DIR=%CARGO_TARGET_DIR%\dist"
where cargo >nul 2>&1
if errorlevel 1 (
  echo cargo was not found. Install Rust from https://rustup.rs and open a new terminal.
  pause
  exit /b 1
)
echo [1/2] Building the programs. The first build takes a while.
echo.
cargo build --release --locked -p mb-cli -p mb-ui
if errorlevel 1 goto failed
echo.
echo [2/2] Putting the installer together.
echo.
set "MB_PAYLOAD_DIR=%CARGO_TARGET_DIR%\release"
cargo build --release --locked -p mb-setup
if errorlevel 1 goto failed
if not exist "%MB_OUTPUT_DIR%" mkdir "%MB_OUTPUT_DIR%"
copy /y "%CARGO_TARGET_DIR%\release\mortalbow-setup.exe" "%MB_OUTPUT_DIR%\MortalBow-Setup.exe" >nul
if errorlevel 1 goto failed
certutil -hashfile "%MB_OUTPUT_DIR%\MortalBow-Setup.exe" SHA256 > "%MB_OUTPUT_DIR%\MortalBow-Setup.exe.sha256.txt"
echo.
echo Done. The installer is in:
echo   %MB_OUTPUT_DIR%\MortalBow-Setup.exe
echo Its SHA-256 is in the .sha256.txt file next to it.
echo.
start "" explorer.exe "%MB_OUTPUT_DIR%"
pause
exit /b 0

:failed
cargo --version > build-log.txt 2>&1
rustc --version >> build-log.txt 2>&1
cargo build --release --locked -p mb-cli -p mb-ui >> build-log.txt 2>&1
set "MB_PAYLOAD_DIR=%CARGO_TARGET_DIR%\release"
cargo build --release --locked -p mb-setup >> build-log.txt 2>&1
echo.
echo FAILED. The error was saved to build-log.txt in this folder.
echo.
pause
exit /b 1
