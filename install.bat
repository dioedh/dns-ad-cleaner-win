@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Delete^& DNS Filter 安装
net session >nul 2>&1
if errorlevel 1 (
  echo [*] 需要管理员权限，正在申请提权...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
echo ============================================
echo    Delete^& DNS Filter  一键启用
echo ============================================
echo.
if not exist "%~dp0bin\mosdns.exe" (
  echo [x] 缺少 bin\mosdns.exe，无法启用
  pause & exit /b 1
)
"%~dp0dnsfilter.exe" install
echo.
echo [i] 面板：双击右下角托盘图标，或浏览器打开 http://127.0.0.1:8099/
echo [i] 已注册开机自启与托盘守护（计划任务 DNSFilter-PC / Guard）
pause