# 编译托盘外壳：只依赖系统自带 .NET Framework 4 编译器
# 产物直接覆盖仓库上一级目录的 DNSFilterTray.exe
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$root = Split-Path -Parent $src
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "找不到 csc.exe：$csc" }

& $csc /nologo /target:winexe /platform:anycpu /optimize+ `
    "/win32icon:$root\bin\dnsfilter.ico" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Management.dll `
    "/out:$root\DNSFilterTray.exe" "$src\TrayShell.cs"
if ($LASTEXITCODE -ne 0) { throw '托盘编译失败' }

$exe = Get-Item (Join-Path $root 'DNSFilterTray.exe')
Write-Host ("完成：{0}  ({1:N0} 字节)" -f $exe.FullName, $exe.Length)
