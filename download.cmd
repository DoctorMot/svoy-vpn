@echo off
setlocal DisableDelayedExpansion
if not exist "%~dp0start.cmd" goto unpack
"%~dp0start.cmd" -Download
:unpack
chcp 65001 >nul
echo Распакуй весь ZIP в одну папку. Нужен файл start.cmd.
set /p "close=Нажми Enter, чтобы закрыть окно. "
exit /b 1
