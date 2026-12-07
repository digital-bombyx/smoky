# Changelog

All notable changes to smoky are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- ClamAV ships with smoky. The installer and the portable build include unmodified `clamd` and `freshclam` (ClamAV 1.5.5) in `clamav\`. The signature database (~110 MB) isn't shipped: you download it from Settings → ClamAV or with `smoky-cli update-clamav`.
- Files are scanned through `clamd` on 127.0.0.1. The database loads once per scan instead of once per `clamscan` run, and `clamd` stops when the scan ends. Your own `clamscan.exe` still works when you give its path.
- Proxy setting (Settings → Network) for YARA Forge, the ClamAV database and hash lookups: `http`, `https`, `socks4` and `socks5`. When it's empty, the Windows system proxy is used.
- `CONTRIBUTING.md`, `SECURITY.md` and this changelog.

### Changed

- The YARA update on the Overview page is now labelled "YARA rules (YARA Forge)", so it isn't confused with the ClamAV database.
- Turning off "Connect to Claude" explains that Claude sessions already open keep smoky's MCP server running until they close.

## [0.1.0] — not released yet

The first version, built up to the planned v0.1.0 release.

### Added

- **System triage** (`smoky-cli triage` and the app), ported from the IRScout incident-response script:
  - processes, network connections and persistence: Run keys, services, scheduled tasks, WMI, BITS;
  - DNS cache, Prefetch, event logs, RDP, local admins, firewall;
  - Defender state: exclusions, tamper protection, real-time protection, signature age;
  - MITRE ATT&CK rules defined as data in `rules/default.toml`;
  - a diff against the previous run (`baseline.json`) and file integrity monitoring of system binaries, drivers and `hosts` (`fim.json`);
  - YARA scanning of the executable memory of running processes.
- **File scanner:**
  - YARA-X with the YARA Forge packages (core, extended, full) and your own `.yar` rules;
  - the signature database is stored encoded on disk, and the app reminds you when it is stale;
  - quarantine stores files in altered form, with restore and delete;
  - optional hash reputation through MalwareBazaar and VirusTotal, using your own keys; keys are encrypted with DPAPI.
- **Desktop app** on Tauri 2 + React:
  - Overview, System check, File scan, Quarantine, Reports and Settings pages;
  - English and Russian;
  - the window runs without administrator rights, and triage elevates through UAC.
- **Explorer menu** "Scan with smoky" on files, folders and drives.
- **NSIS installer** for all users in `Program Files\smoky`, and a **portable build** that keeps its data next to the exe.
- **MCP server** (`smoky.exe --mcp`). Claude Desktop and Claude Code get read-only access to reports, quarantine and file scans. One checkbox in Settings connects both.
- ClamAV as an optional second engine through an installed `clamscan`.

[Unreleased]: https://github.com/digital-bombyx/smoky/commits/main
[0.1.0]: https://github.com/digital-bombyx/smoky/commits/main
