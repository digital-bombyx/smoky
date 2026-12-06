<div align="center">

<img src="assets/icon.png" width="160" alt="smoky" />

# smoky

**Open-source antivirus for Windows**

It doesn't sit in the background: run it when you want to check the system or a particular file. It scans files with YARA signatures, hunts for signs of compromise in processes, network, autoruns, scheduled tasks, services and event logs, checks security settings, maps findings to MITRE ATT&CK and stays quiet on signed software. Always-on protection is left to the built-in Defender.

[Русский](README.ru.md) · **English**

![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-e0103a?style=flat&labelColor=0a0508)
![Rust](https://img.shields.io/badge/Rust-stable-e0103a?style=flat&labelColor=0a0508)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-b0179c?style=flat&labelColor=0a0508)
![YARA-X](https://img.shields.io/badge/YARA--X-YARA%20Forge-b0179c?style=flat&labelColor=0a0508)
![License](https://img.shields.io/badge/license-GPL--3.0-e0103a?style=flat&labelColor=0a0508)
[![Claude Code](https://img.shields.io/badge/built%20with-Claude%20Code-d97757?style=flat&labelColor=0a0508)](https://claude.com/claude-code)

</div>

> [!NOTE]
> **Early development.** Only the command line `smoky-cli` exists for now: system triage and a file scanner. The UI comes next (see the plan below).

## 🧩 Features

### 🔎 System triage

`smoky-cli triage` takes a snapshot of the system and scores every process with a set of heuristics:

- **Where it runs from.** Temp, AppData, Downloads, a risky parent (Word, mshta, PowerShell…).
- **What's in the arguments.** Entropy-based obfuscation, base64 blobs, `-enc`, IEX, downloads.
- **What it pretends to be.** System process masquerading, known bad names, tunnels and proxies.
- **Who it talks to.** External connections, listening on suspicious ports.
- **Who signed it.** Authenticode signature (embedded and catalog) and SHA-256 of every exe.

### 🧷 Persistence and traces

- Non-standard scheduled tasks and services. Tasks running signed programs are separated from unsigned ones.
- Run/RunOnce, Winlogon Shell/Userinit, IFEO hijacks (telling a Task Manager replacement and telemetry tweaks apart from a real hijack).
- Scripts in Startup folders, PowerShell profiles, HKCU COM objects with a DLL in Temp/Downloads.
- WMI event subscriptions and BITS jobs downloading from anything but update servers.
- DGA domains and rare TLDs in the DNS cache, named pipes of known C2 frameworks, recent LOLBin runs from Prefetch.

### 🛡️ System protection

- **Defender:** real-time protection, tamper protection, signature age, exclusions. If a third-party antivirus is registered in Security Center, Defender being off isn't flagged.
- **Event logs, last 24 hours:** password brute force, new user accounts, security log cleared, summary of key events.
- **Configuration:** RDP and NLA, members of the Administrators group, the built-in Administrator, Windows Firewall profiles (aware of third-party firewalls) and inbound-allow rules for programs in Temp, Downloads and AppData.

### 🕰️ What changed since last time

Every run saves `scans\baseline.json`: autoruns, services, tasks, WMI, listening ports, IFEO, Defender exclusions, administrators, firewall. The next run shows what was added and removed; new persistence entries are WARN. Turn off with `--no-baseline`.

### 🧠 Low noise

False-positive suppression:

- a process group's score is the maximum over its instances, not the sum;
- a signed process with no strong indicators is lowered to INFO;
- shells started by a trusted signed application (for example, Claude Code) are INFO too;
- minor heuristic hits are folded into one INFO entry.

The result is `scans\IR_Scan_<date_time>\scan.json` in the [data folder](#-where-data-lives). Exit code: **0** clean, **1** WARN found, **2** ALERT found.

### 🧪 File scanning

`smoky-cli scan <files and folders>` checks files with [YARA-X](https://github.com/VirusTotal/yara-x) signatures:

- **Database:** a [YARA Forge](https://github.com/YARAHQ/yara-forge) package: `core` (≈5k rules, few false positives), `extended` or `full`. `update-rules` downloads it into `signatures\` in the data folder; it compiles in a couple of seconds and is cached.
- **Stored encoded.** YARA rules are full of malware strings by design, so other antiviruses (Defender included) used to flag the database itself. The YARA Forge package and the compiled cache are kept XOR-encoded on disk and decoded only in memory. A database from older versions is converted automatically.
- **Your own rules:** any `.yar` in `signatures\custom\` is picked up automatically.
- **Built-in EICAR rule** works even without a database, handy to check the scanner is alive.
- **Severity** follows the rule's score (`score` ≥ 80 is ALERT, lower is WARN). A valid trusted signature lowers it one step: hack-tool and packer rules often fire on legitimate signed software.
- **Quarantine:** with `--quarantine` files with an ALERT are moved to `quarantine\` in altered form (they can't be run by accident). `smoky-cli quarantine list | restore <id> | delete <id>`.

Files are scanned in parallel on all cores; files over 100 MB are skipped (`--max-size-mb`). The result is `scans\File_Scan_<date_time>\scan.json`.

### 🖥️ Interface

`smoky.exe` is a desktop app on Tauri 2 + React, in English and Russian:

- **Overview:** last triage and file scan, quarantine, signature database status and update.
- **System triage:** one button, live progress by step, findings grouped by severity with filters and MITRE ATT&CK links, changes since the last run.
- **File scan:** pick files and folders or drop them onto the window; progress, cancel, detections with a "to quarantine" button.
- **Quarantine:** restore or delete isolated files.
- **Reports:** every saved triage and scan, open any of them.
- **Explorer menu:** "Scan with smoky" on files, folders and drives opens the app and starts the scan; several selected files go into one scan. The installer adds the item, the portable version turns it on in About. On Windows 11 it is under "Show more options".

The window runs without administrator rights, so files can be dragged in from Explorer. Triage asks for rights through UAC and runs as a separate hidden process; progress and the report come back to the window. The CLI and the app share the same code and data.

## 📦 Running

GitHub Actions builds two artifacts on every push, on the [Actions](https://github.com/digital-bombyx/smoky/actions) page:

- `smoky-setup`: the installer. Installs for the current user without administrator rights, into `%LOCALAPPDATA%\smoky` (next to its data), and adds the Explorer menu item. Uninstalling keeps reports, the signature database and quarantine.
- `smoky-portable`: `smoky.exe` (the app) and `smoky-cli.exe` (command line) in one folder, data is kept next to them.

```powershell
.\smoky-cli.exe triage                         # check the system
.\smoky-cli.exe update-rules                   # download the YARA Forge database (core)
.\smoky-cli.exe scan C:\Users\me\Downloads      # scan a folder
.\smoky-cli.exe scan D:\file.exe --quarantine  # and isolate what's found
```

> [!IMPORTANT]
> Run triage as administrator: without it some processes, services, tasks, the DNS cache and the security log aren't visible.

### 📁 Where data lives

Reports, `baseline.json`, the signature database and quarantine are kept in:

- the folder next to the exe, if there is a `portable` file next to it (the portable build has one, so it works from a USB stick);
- `%LOCALAPPDATA%\smoky` otherwise;
- `SMOKY_DATA_DIR` overrides both.

## 🛠️ Building from source

You need Rust stable (MSVC) and Node.js 20+ for the app:

```powershell
# CLI from source
cargo run --release -p smoky-cli -- triage

# the app in dev mode (hot reload)
cd apps\smoky-ui
npm install
npm run tauri dev

# portable build into dist\smoky-portable\
pwsh -File .\scripts\build-portable.ps1
```

Analysis doesn't depend on Windows, so tests also run on Linux (`cargo test --workspace --exclude smoky-ui`); data collection is Windows-only.

| Crate | What it does |
|---|---|
| `crates/smoky-core` | Types: finding, report, rules, system snapshot; entropy |
| `crates/smoky-collectors` | Windows data collection: processes, network, registry, tasks, signatures, DNS, logs |
| `crates/smoky-analysis` | Snapshot analysis: process scoring, persistence checks, MITRE ATT&CK |
| `crates/smoky-scanner` | File scanner: YARA-X, signature databases, quarantine |
| `crates/smoky-app` | Shared logic of the CLI and the app: triage, scan, reports, data paths |
| `apps/smoky-cli` | Command line |
| `apps/smoky-ui` | Desktop app: Tauri 2 + React |

## 📜 Rules

Detection rules live in [`rules/default.toml`](rules/default.toml) and are built into the binary. To change them, put your own `rules.toml` next to the exe or pass `--rules path`. A starting point:

```powershell
.\smoky-cli.exe dump-rules > rules.toml
```

- **Your own programs** that shouldn't be analyzed (VPN client, your tools) go to `processes.user_whitelist`.
- **Your own scheduled tasks** go to `persistence.task_whitelist`.
- **Trusted launcher applications** go to `processes.trusted_launchers`.
- **MITRE rules** are data (`[[mitre]]` with `when` conditions): new techniques are added without code changes.

## 🗺️ Plan

1. ~~Skeleton and IR triage in the CLI~~ — done.
2. ~~File scanner: YARA-X + YARA Forge, quarantine, database updates~~ — done.
3. ~~App on Tauri 2 + React ([palette](docs/palette.md))~~ — done.
4. "Scan with smoky" in the Explorer context menu, installer and portable version — **in progress**.

## 🙏 Acknowledgements

- **[MITRE ATT&CK](https://attack.mitre.org/)** — the technique taxonomy findings are mapped to.
- **[LOLBAS](https://lolbas-project.github.io/)** — the list of system binaries abused by attackers.
- **[YARA-X](https://github.com/VirusTotal/yara-x)** (VirusTotal, BSD-3-Clause) — the signature engine of the file scanner.
- **[YARA Forge](https://github.com/YARAHQ/yara-forge)** (YARAHQ) — curated YARA rule packages; they are downloaded by `update-rules` and are not part of the repository, every rule keeps its author's license.
- Crates **[sysinfo](https://github.com/GuillaumeGomez/sysinfo)**, **[netstat2](https://github.com/ohadravid/netstat2-rs)**, **[winreg](https://github.com/gentoo90/winreg-rs)**, **[wmi](https://github.com/ohadravid/wmi-rs)** and **[windows-rs](https://github.com/microsoft/windows-rs)** — Windows data collection.

## ⚖️ License

[GPL-3.0](LICENSE) with additional terms under section 7 ([NOTICE](NOTICE)):

- every copy and derivative keeps the NOTICE file and the copyright;
- if the program shows author information in its UI ("About", settings), it must include the line "Based on smoky by digital-bombyx" with a link to the repository;
- modified versions are marked as different from the original (another name or a version suffix).

Forks and derivative works stay open under GPL-3.0.
