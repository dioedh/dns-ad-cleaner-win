@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Delete^& DNS Filter 卸载
net session >nul 2>&1
if errorlevel 1 (
  echo [*] 需要管理员权限，正在申请提权...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
echo ============================================
echo    Delete^& DNS Filter  停用并还原
echo ============================================
echo.
"%~dp0dnsfilter.exe" uninstall
echo.
echo [i] config 目录保留，重新双击 install.bat 可直接续用
pause