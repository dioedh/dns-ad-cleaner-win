param(
    [Parameter(Mandatory = $true)][string]$root,
    [Parameter(Mandatory = $true)][string]$out
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

# 只打运行必需：不带 config（首次安装由 dnsfilter.exe init 生成，升级时不覆盖用户配置）
# 不带 src / setup / dist / run / log / rules / data
$list = @(
    'dnsfilter.exe',
    'DNSFilterTray.exe',
    'bin\mosdns.exe',
    'bin\dnsfilter.ico',
    'webroot\index.html',
    'webroot\app.js',
    'install.bat',
    'uninstall.bat',
    'panel.bat',
    '托盘.bat',
    '使用说明.txt'
)

if (Test-Path $out) { Remove-Item $out -Force }
$zip = [IO.Compression.ZipFile]::Open($out, 'Create')
try {
    foreach ($rel in $list) {
        $src = Join-Path $root $rel
        if (-not (Test-Path $src)) { throw "缺少文件：$src" }
        $entry = $rel.Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, $src, $entry, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally { $zip.Dispose() }

$z = [IO.Compression.ZipFile]::OpenRead($out)
try { $n = $z.Entries.Count; $size = (Get-Item $out).Length } finally { $z.Dispose() }
"payload 条目 $n 个，$([math]::Round($size/1MB,2)) MB"
