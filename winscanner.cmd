@echo off
setlocal
cd /d "%~dp0WinScanner"
if exist "%~dp0WinScanner\bin\Release\net8.0\WinScanner.exe" (
  "%~dp0WinScanner\bin\Release\net8.0\WinScanner.exe" %*
) else (
  dotnet run -- %*
)
