# ClamAV для комплекта smoky: скачать официальную сборку для Windows с
# GitHub (Cisco-Talos/clamav), сверить SHA-256 и разложить в
# target\clamav\ только то, что нужно для работы: clamd, freshclam, их DLL,
# сертификат для проверки подписи базы и лицензии.
#
# Запуск: pwsh -File .\scripts\fetch-clamav.ps1
# Архив кэшируется в target\clamav-dl\ — повторный запуск не качает заново.
#
# Новая версия ClamAV: поменять $Version и $Sha256 (поле digest ассета
# clamav-<версия>.win.x64.zip в API релизов GitHub).
$ErrorActionPreference = 'Stop'
$Version = '1.5.5'
$Sha256 = '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4'

$root = Split-Path -Parent $PSScriptRoot
$name = "clamav-$Version.win.x64"
$cache = Join-Path $root 'target\clamav-dl'
$zip = Join-Path $cache "$name.zip"
$out = Join-Path $root 'target\clamav'
$url = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$Version/$name.zip"

function Test-Hash($path) {
    (Test-Path $path) -and ((Get-FileHash $path -Algorithm SHA256).Hash.ToLower() -eq $Sha256)
}

New-Item -ItemType Directory -Force $cache | Out-Null
if (-not (Test-Hash $zip)) {
    Write-Host "Скачиваю $url"
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest $url -OutFile "$zip.part"
    Move-Item "$zip.part" $zip -Force
    if (-not (Test-Hash $zip)) {
        Remove-Item $zip -Force
        throw "SHA-256 архива ClamAV не совпал с ожидаемым $Sha256"
    }
}

# Только нужное: без отладочных .pdb (сотни МБ), .lib, заголовков,
# документации, clamscan и утилит разработчика
function Test-Keep([string]$rel) {
    ($rel -match '^(clamd|freshclam)\.exe$') -or
    ($rel -match '^[^/]+\.dll$' -and $rel -ne 'pdcurses.dll') -or
    ($rel -match '^(certs|COPYING)/') -or
    ($rel -in 'COPYING.txt', 'README.md')
}

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force $out | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    foreach ($e in $archive.Entries) {
        $slash = $e.FullName.IndexOf('/')
        if ($slash -lt 0) { continue }
        $rel = $e.FullName.Substring($slash + 1)
        if (-not $rel -or $rel.EndsWith('/') -or -not (Test-Keep $rel)) { continue }
        $target = Join-Path $out $rel
        New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
        [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $true)
    }
} finally {
    $archive.Dispose()
}
foreach ($f in 'clamd.exe', 'freshclam.exe', 'libclamav.dll', 'libfreshclam.dll', 'certs\clamav.crt') {
    if (-not (Test-Path (Join-Path $out $f))) { throw "в архиве ClamAV нет $f" }
}
# Откуда эти файлы: GPL-2.0 требует указать, где взять исходный код
@"
ClamAV $Version for Windows x64, unmodified, from
https://github.com/Cisco-Talos/clamav/releases/tag/clamav-$Version
(SHA-256 of $name.zip: $Sha256).

ClamAV is licensed under the GNU General Public License, version 2
(see COPYING.txt and COPYING\). Its source code is published on the same
release page: clamav-$Version.tar.gz. smoky runs clamd and freshclam as
separate programs and does not link to libclamav.
"@ | Set-Content (Join-Path $out 'SOURCE.txt') -Encoding utf8

$mb = (Get-ChildItem $out -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("ClamAV {0}: {1:N1} МБ → {2}" -f $Version, $mb, $out)
