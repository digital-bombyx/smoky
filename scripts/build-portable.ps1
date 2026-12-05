# Портативная сборка smoky: dist\smoky-portable\ со всем нужным для запуска
# с флешки. Запуск: pwsh -File .\scripts\build-portable.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

cargo build --release -p smoky-cli
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$dist = Join-Path $root 'dist\smoky-portable'
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist | Out-Null

Copy-Item target\release\smoky-cli.exe $dist
Copy-Item README.md, README.ru.md, LICENSE, NOTICE $dist
# Пример правил: переименуйте в rules.toml, чтобы smoky взял его вместо встроенных
Copy-Item rules\default.toml (Join-Path $dist 'rules.example.toml')
# Метка портативного режима: данные и результаты хранятся рядом с exe
New-Item -ItemType File -Path (Join-Path $dist 'portable') | Out-Null

Write-Host "Готово: $dist"
