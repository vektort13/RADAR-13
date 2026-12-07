@echo off
rem Runs cargo from the toolchain installed by tools\dev\bootstrap-rust.mjs.
rem On a machine with rustup in PATH you can call cargo directly instead.
setlocal
set "R13DEV=%LOCALAPPDATA%\Radar13Dev"
if not exist "%R13DEV%\rust\current.txt" (
  echo Rust toolchain not found. Run: node tools\dev\bootstrap-rust.mjs
  exit /b 1
)
set /p R13RUST=<"%R13DEV%\rust\current.txt"
set "PATH=%R13DEV%\rust\%R13RUST%\bin;%PATH%"
set "CARGO_HOME=%R13DEV%\cargo-home"
cargo %*
exit /b %ERRORLEVEL%
