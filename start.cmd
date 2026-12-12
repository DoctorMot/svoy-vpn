@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
title Свой VPN
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "result=1"
if not exist "%~dp0upgrade.ps1" goto unpack
if not exist "%~dp0check.ps1" goto unpack
if not exist "%~dp0server\upgrade.py" goto unpack
if not exist "%ps%" goto nopowershell
set "action="
if /i "%~1"=="-Download" set "action=-Download"
"%ps%" -NoLogo -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0upgrade.ps1" %action%
set "result=%errorlevel%"
goto finish

:unpack
echo Не хватает файлов для запуска.
echo Открой ZIP в Проводнике и нажми «Извлечь всё».
echo Затем открой новую папку и дважды нажми start.cmd.
goto finish

:nopowershell
echo Не удалось найти Windows PowerShell. Проверь установку PowerShell 5.1.
:finish
echo(
set /p "close=Нажми Enter, чтобы закрыть окно. "
exit /b %result%
