<div align="center">

<img src="assets/icon.png" width="160" alt="smoky" />

# smoky

**Антивирус по запросу для Windows с открытым исходным кодом**

Не висит в фоне: запускаете, когда нужно проверить систему или конкретный файл. Ищет следы взлома в процессах, сети, автозапуске, задачах и службах, сопоставляет находки с MITRE ATT&CK и умеет не шуметь на подписанном софте. Постоянную защиту оставляем встроенному Defender.

![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-e0103a?style=flat&labelColor=0a0508)
![Rust](https://img.shields.io/badge/Rust-stable-e0103a?style=flat&labelColor=0a0508)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-b0179c?style=flat&labelColor=0a0508)
![License](https://img.shields.io/badge/license-GPL--3.0-e0103a?style=flat&labelColor=0a0508)
[![Claude Code](https://img.shields.io/badge/built%20with-Claude%20Code-d97757?style=flat&labelColor=0a0508)](https://claude.com/claude-code)

</div>

> [!NOTE]
> **Ранняя разработка.** Сейчас есть только командная строка `smoky-cli triage` — IR-триаж системы, перенесённый из IRScout. Сканер файлов и интерфейс — дальше по плану (см. ниже).

## 🧩 Возможности

### 🔎 Триаж системы

`smoky-cli triage` собирает снимок системы и оценивает каждый процесс по набору эвристик:

- **Откуда запущен.** Temp, AppData, Downloads, рискованный родитель (Word, mshta, PowerShell…).
- **Что в аргументах.** Обфускация по энтропии, base64-блобы, `-enc`, IEX, загрузки из сети.
- **Кем притворяется.** Маскарад под системные процессы, известные «плохие» имена, туннели и прокси.
- **С кем говорит.** Внешние соединения, прослушивание подозрительных портов.
- **Кем подписан.** Authenticode-подпись (встроенная и каталожная) и SHA-256 каждого exe.

### 🧷 Закрепление и следы

- Нестандартные задачи планировщика и службы. Задачи с подписанными программами отделяются от неподписанных.
- Run/RunOnce, Winlogon Shell/Userinit, IFEO-перехваты (с отличием «замены диспетчера задач» и твиков телеметрии от настоящего перехвата).
- Скрипты в папках автозагрузки, профили PowerShell, COM-объекты в HKCU с DLL из Temp/Downloads.
- DGA-домены и редкие TLD в DNS-кэше, именованные каналы известных C2-фреймворков, свежие запуски LOLBin по Prefetch.

### 🧠 Без лишнего шума

Подавление ложных срабатываний как в IRScout:

- балл группы процессов — максимум по экземплярам, а не сумма;
- подписанный процесс без сильных индикаторов понижается до INFO;
- оболочки, запущенные доверенным подписанным приложением (например, Claude Code), тоже INFO;
- мелкие эвристики сворачиваются в одну INFO-запись.

Результат — `scans\IR_Scan_<дата_время>\scan.json` рядом с exe. Код выхода: **0** — чисто, **1** — есть WARN, **2** — есть ALERT.

## 📦 Запуск

Портативную сборку собирает GitHub Actions при каждом пуше — артефакт `smoky-portable` на странице [Actions](https://github.com/digital-bombyx/smoky/actions). Установщика пока нет.

```powershell
.\smoky-cli.exe triage
```

> [!IMPORTANT]
> Запускайте от имени администратора: без прав часть процессов, служб, задач и DNS-кэша не видна.

## 🛠️ Сборка из исходников

Нужен Rust stable (MSVC):

```powershell
# запуск из исходников
cargo run --release -p smoky-cli -- triage

# портативная сборка в dist\smoky-portable\
pwsh -File .\scripts\build-portable.ps1
```

Анализ не зависит от Windows, поэтому тесты гоняются и на Linux (`cargo test --workspace`); сбор данных — только на Windows.

| Крейт | Что делает |
|---|---|
| `crates/smoky-core` | Типы: находка, отчёт, правила, снимок системы; энтропия |
| `crates/smoky-collectors` | Сбор данных Windows: процессы, сеть, реестр, задачи, подписи, DNS |
| `crates/smoky-analysis` | Анализ снимка: скоринг процессов, проверки закрепления, MITRE ATT&CK |
| `apps/smoky-cli` | Командная строка |

## 📜 Правила

Правила детектирования лежат в [`rules/default.toml`](rules/default.toml) и встроены в бинарник. Чтобы поменять их, положите рядом с exe свой `rules.toml` или передайте `--rules путь`. Отправная точка:

```powershell
.\smoky-cli.exe dump-rules > rules.toml
```

- **Свои программы**, которые не нужно анализировать (VPN-клиент, свои утилиты), — в `processes.user_whitelist`.
- **Свои задачи планировщика** — в `persistence.task_whitelist`.
- **Доверенные запускающие приложения** — в `processes.trusted_launchers`.
- **Правила MITRE** — это данные (`[[mitre]]` с условиями `when`), новые техники добавляются без правки кода.

## 🗺️ План

1. ~~Каркас~~ и порт IRScout в CLI — **идёт**. Готовы процессы, сеть, автозапуск, задачи, службы, DNS, Prefetch, pipes, Winlogon, IFEO, Startup, PS-профили, COM. Дальше WMI-подписки, Defender, события безопасности, BITS, оборона (RDP, админы, фаервол), сравнение с прошлым снимком.
2. Файловый сканер: YARA-X + YARA Forge, хэши, карантин, обновление баз.
3. Интерфейс на Tauri 2 + React ([палитра](docs/palette.md)).
4. «Проверить в smoky» в контекстном меню проводника, установщик и портативная версия.

## 🙏 Благодарности

- **IRScout** — PowerShell-скрипт IR-триажа, из которого перенесены проверки, правила и подавление ложных срабатываний.
- **[MITRE ATT&CK](https://attack.mitre.org/)** — классификация техник, к которым привязаны находки.
- **[LOLBAS](https://lolbas-project.github.io/)** — список системных программ, которыми злоупотребляют атакующие.
- Крейты **[sysinfo](https://github.com/GuillaumeGomez/sysinfo)**, **[netstat2](https://github.com/ohadravid/netstat2-rs)**, **[winreg](https://github.com/gentoo90/winreg-rs)**, **[wmi](https://github.com/ohadravid/wmi-rs)** и **[windows-rs](https://github.com/microsoft/windows-rs)** — сбор данных Windows.

## 🤝 Сделано вместе с Claude

<img src="docs/claude-code.png" width="72" align="right" alt="Claude Code" />

Код, проверки и разбор ложных срабатываний на живой системе я делаю в паре с [Claude](https://claude.com/claude-code) (Anthropic): от переноса эвристик IRScout на Rust до сбора данных через WinAPI. Спасибо, Claude, за помощь в проекте.

## ⚖️ Лицензия

[GPL-3.0](LICENSE) с дополнительными условиями по пункту 7 ([NOTICE](NOTICE)):

- в любой копии и производной версии сохраняются файл NOTICE и копирайт;
- если программа показывает сведения об авторах в интерфейсе («О программе», настройки), там должна быть строка «Based on smoky by digital-bombyx» со ссылкой на репозиторий;
- изменённые версии помечаются как отличные от оригинала (другое название или суффикс версии).

Форки и производные работы остаются открытыми под GPL-3.0.
