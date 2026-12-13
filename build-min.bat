@echo off
rem Builds without YARA: far fewer dependencies in the program that runs as a service.
setlocal
cd /d "%~dp0"
rem Optional local settings (not published): local.bat can set
rem CARGO_TARGET_DIR and MB_OUTPUT_DIR. See local.example.bat.
if exist "%~dp0local.bat" call "%~dp0local.bat"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%~dp0target"
cargo test --locked --workspace --no-default-features || exit /b 1
cargo build --release --locked -p mb-cli --no-default-features || exit /b 1
cargo build --release --locked -p mb-ui || exit /b 1
echo.
echo Done: %CARGO_TARGET_DIR%\release\mortalbow.exe and mortalbow-ui.exe
endlocal
