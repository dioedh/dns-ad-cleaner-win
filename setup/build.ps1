# 一键重建安装器：payload -> Setup.exe
# 只依赖系统自带的 .NET Framework 4 编译器，不需要装工具链
$ErrorActionPreference = 'Stop'
$src    = $PSScriptRoot
$root   = Split-Path -Parent $src
$dist   = Join-Path $root 'dist'
$payload = Join-Path $src 'payload.zip'
$csc    = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'

if (-not (Test-Path $csc)) { throw "找不到 csc.exe：$csc" }
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Write-Host '[1/2] 生成 payload.zip'
& (Join-Path $src 'make_payload.ps1') -root $root -out $payload

Write-Host '[2/2] 编译安装器'
& $csc /nologo /target:winexe /optimize+ /platform:x64 "/out:$dist\DNSFilter-PC-Setup.exe" "$src\Setup.cs" `
    "/win32manifest:$src\app.manifest" "/resource:$payload,payload.zip" `
    /r:System.Windows.Forms.dll /r:System.Drawing.dll `
    /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll
if ($LASTEXITCODE -ne 0) { throw '安装器编译失败' }

Remove-Item $payload -Force -ErrorAction SilentlyContinue
$exe = Get-Item (Join-Path $dist 'DNSFilter-PC-Setup.exe')
Write-Host ("完成：{0}  ({1:N2} MB)" -f $exe.FullName, ($exe.Length / 1MB))
