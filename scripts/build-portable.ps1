# Портативная сборка smoky: dist\smoky-portable\ со всем нужным для запуска
# с флешки. Запуск: pwsh -File .\scripts\build-portable.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Интерфейс встраивается в smoky.exe при компиляции
Push-Location apps\smoky-ui
if (-not (Test-Path node_modules)) { npm ci; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
npm run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Pop-Location

# ClamAV из комплекта (clamd, freshclam): target\clamav\
& (Join-Path $PSScriptRoot 'fetch-clamav.ps1')

cargo build --release -p smoky-cli
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# Без tauri/custom-protocol Tauri собирает dev-вариант: окно грузит devUrl
# (127.0.0.1:1430) вместо встроенного dist. tauri build включает фичу сам,
# голый cargo build — нет.
cargo build --release -p smoky-ui --features tauri/custom-protocol
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$dist = Join-Path $root 'dist\smoky-portable'
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist | Out-Null

Copy-Item target\release\smoky.exe, target\release\smoky-cli.exe $dist
Copy-Item target\clamav (Join-Path $dist 'clamav') -Recurse
Copy-Item README.md, README.ru.md, CHANGELOG.md, LICENSE, NOTICE $dist
# Пример правил: переименуйте в rules.toml, чтобы smoky взял его вместо встроенных
Copy-Item rules\default.toml (Join-Path $dist 'rules.example.toml')
# Метка портативного режима: данные и результаты хранятся рядом с exe
New-Item -ItemType File -Path (Join-Path $dist 'portable') | Out-Null

Write-Host "Готово: $dist"
