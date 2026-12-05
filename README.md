# DNS 广告净化器（Windows 电脑版）

Windows 10/11 上的 DNS 层广告拦截器。系统 DNS 指向本机，内置 mosdns 按订阅与手动规则拦掉广告、跟踪域名，不走 VPN、不挂驱动、不设系统代理，可与任意代理软件共存。

## 它做什么

- **DNS 层拦截**：命中黑名单的域名直接返回 NXDOMAIN，浏览器和 App 都生效
- **双源规则**：在线订阅 + 本地手动规则，支持 AdGuard 语法、hosts 与纯域名列表
- **白名单优先**：白名单命中的域名连同其子域一律放行，避免误杀
- **双栈接管**：IPv4 与 IPv6 的 DNS 同时指向本机，AAAA 查询同样过规则
- **离线可用**：规则全部落盘，断网时按上次的规则继续拦
- **日志可查**：面板里分开看处理日志与拦截日志，行数与占用都有显示

## 三个进程，各管一件事

| 进程 | 运行身份 | 职责 |
|---|---|---|
| `dnsfilter.exe daemon` | SYSTEM（计划任务） | DNS 引擎：接管 53、加载规则、挂载网卡 DNS |
| `dnsfilter.exe panel` | 普通用户 | 只提供 `127.0.0.1:8099` 面板与 `/cgi-bin/api` |
| `DNSFilterTray.exe` | 普通用户 | 纯 GUI 托盘：图标、菜单、健康自检 |

托盘是窗口子系统程序，不会弹出控制台黑窗；面板是独立进程，关掉浏览器、关掉任何窗口都不会影响后台。托盘退出菜单也分两种：只退托盘（后台保留）或连引擎一起停。

## 托盘菜单

打开面板（双击图标同样）· 重启面板 · 重启引擎 · 打开日志目录 · 退出托盘（后台保留）· 完全退出（引擎+面板）

## 自愈

- 常驻守护循环每 15 秒检查一次：托盘的 3 秒自检负责面板，守护负责引擎
- 引擎没在 53 端口监听时，先把网卡 DNS 还原成自动（保证不断网），再重新接管
- 面板进程僵死只重启面板，不牵连托盘
- 托盘被结束后由登录任务重新拉起；计划任务被清理时，启动文件夹的快捷方式兜底

## 安装

1. 双击 `DNSFilter-PC-Setup.exe`，在向导里点「安装」（会请求一次 UAC）
2. 安装完成后托盘图标出现在通知区，双击打开面板
3. 卸载用同一安装器的「卸载」，或运行目录里的 `uninstall.bat`

绿色便携版解压后双击 `install.bat` 亦可，卸载运行 `uninstall.bat`。

## 拦不住的情况（技术上限，不是缺陷）

- 浏览器自带 DoH（Chrome/Edge 的「安全 DNS」）绕过系统 DNS
- 部分游戏、软件内置解析器
- 同一域名下的视频广告、信息流广告
- 网页广告位会留白，不像 AdGuard 那样把版面挤掉

Windows 没有 iptables 透明重定向，本工具是「系统 DNS 指向 127.0.0.1 + 本机 53 转发」，所以走系统 DNS 的程序全拦，自带 DoH 的拦不到。

## 目录结构

```
dnsfilter.exe        引擎与 CLI（daemon / panel / stop / status / rulec / install / uninstall / version）
DNSFilterTray.exe    托盘外壳（C# WinForms，窗口子系统）
bin/mosdns.exe       规则引擎
bin/dnsfilter.ico    图标
webroot/             面板前端（index.html + app.js）
config/              运行配置
rules/               规则与订阅落盘
run/state.json       运行状态（用于区分异常死亡与主动停止）
log/                 引擎与 mosdns 日志
src/                 引擎源码（Go）
src/TrayShell.cs     托盘源码（C#）
setup/               安装器源码与打包脚本
```

## 构建

引擎（需 Go 1.21+）：

```
cd src
set GOOS=windows && set GOARCH=amd64 && set CGO_ENABLED=0
go build -trimpath -ldflags "-s -w" -o ..\dnsfilter.exe .
```

托盘（只需系统自带 .NET Framework 4 编译器）：

```
powershell -ExecutionPolicy Bypass -File src\build_tray.ps1
```

安装器（payload + Setup.exe）：

```
powershell -ExecutionPolicy Bypass -File setup\build.ps1
```

## 免责

只做本机 DNS 层过滤，不改系统文件、不装驱动、不接管 HTTPS。请自行确认所在地区对 DNS 过滤的合规要求。
