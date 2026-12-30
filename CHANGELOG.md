# Changelog

All notable changes to smoky are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.1] — 2026-12-31

### Fixed

- The "nothing found" line of the autostart points check is now at the end of the report, with the other lines of this kind.
- On a slow connection the URLhaus list could start downloading from the beginning again and again: abuse.ch updates the file every 10–15 minutes. The download now goes on from the same place.

## [0.7.0] — 2026-12-31

### Added

- Rarely used autostart points: AppInit and AppCert DLLs, LSA packages, security and network providers, print monitors, netsh helpers, time providers, service DLLs, .NET profilers and startup hooks, Active Setup, BootExecute, the logon script and the screen saver. Windows files are skipped, the rest are graded by signature and folder. The idea of the list comes from OpenEDR.
- Commands in Run keys, services, Active Setup and the logon script are checked: downloading or hiding code is an ALERT, a script run through a system utility is a WARN. Before, Run entries were only listed.
- System settings: passwords kept in memory in plain text (WDigest) and a system proxy on another computer are a WARN. A proxy on this computer, usually a VPN client, is INFO.
- Process memory: smoky compares AMSI and event tracing functions, the program header and the entry point code with the files on disk. Protection functions that were switched off and a program whose memory doesn't come from a file (process hollowing) are an ALERT. Works without the YARA database.
- Kernel protection: driver signature checks turned off are an ALERT; test signing mode and the vulnerable driver blocklist turned off are a WARN; memory integrity or Secure Boot turned off is INFO.
- Programs under a false name: running and autostart programs that claim to be part of Windows without a signature, and system utilities such as PowerShell running under another name, are an ALERT.
- File scan: a program with code appended in a writable and executable last section, as file viruses (Sality, Virut, Ramnit) do, is a WARN.
- PowerShell history check: a ClickFix command pasted straight into the console leaves no trace in the Run dialog, but stays in the history. A command that downloads code and runs it right away is a WARN, one that hides this is an ALERT, a few well-known installers are INFO. Only suspicious commands get into the report, with passwords and tokens masked.

### Fixed

- Command names built from pieces, such as `&('i'+'e'+'x')` from a current campaign of fake installers, were not recognized in command lines of processes, scheduled tasks, shortcuts and the Run dialog. They are now checked both as written and with the pieces joined.
- `irm … | iex` in a running PowerShell was lowered to INFO because PowerShell is signed by Microsoft. It is now an ALERT.
- `msiexec` and `iexplore` no longer get suspicion points for `IEX` inside their names.
- Windows files listed in signature catalogs only by SHA-1, such as printer drivers, were reported as not signed.

### Security

- Updated `serde_json` (a crafted JSON file could overflow the stack and crash the program) and `wasmtime`, which runs the YARA rules. Dependencies are now checked for known vulnerabilities, licenses and sources with cargo-deny on every dependency change and once a week.

## [0.6.0] — 2026-12-23

### Added

- AI assistant: smoky can be connected to any program with MCP support, not only Claude. Settings connect LM Studio and Jan, which run local models, so reports don't leave the computer, and give a ready block for other programs. The new `--compact` mode of the MCP server keeps answers within 8 KB for models with a small context.
- System settings checks:
  - the hosts file: antivirus and Windows Update domains blocked is a WARN; antivirus, update, bank or account domains sent to another address is an ALERT; the file moved to another folder through the registry is a WARN;
  - policies that forbid Task Manager, Registry Editor or the command prompt;
  - UAC turned off or set to elevate without asking, and registry keys prepared for a UAC bypass through programs Windows elevates on its own (fodhelper, eventvwr, wsreset);
  - a changed `.exe` file association;
  - Windows Update: security updates not installed, no update check for over 30 days, the update service turned off, a restart pending. It reads the local data of the update agent and sends nothing.
- A process connected to the address that a known C2 domain resolved to is now an ALERT naming the process (a WARN for browsers, whose shared CDN addresses also serve other sites). Before, such a domain in the DNS cache was only a WARN, with no process.
- Command lines of running processes: deleting shadow copies or turning off recovery, and turning off Microsoft Defender (`Set-MpPreference -Disable… $true`, `sc stop WinDefend`).
- Stolen and abused code signing certificates: with the abuse.ch key `update-ioc` downloads their [code signing certificate blocklist](https://bazaar.abuse.ch) (CSCB). A valid signature made with a listed certificate is no longer trusted, so it doesn't lower the level of findings, and the program itself is a WARN in the system check and the file scan. Not an ALERT: a stolen certificate also has a real owner with real programs.
- Addresses that spread malware in the last 30 days, from [URLhaus](https://urlhaus.abuse.ch) (same key), compared offline with:
  - where running programs, autostart entries and scanned files were downloaded from (Mark of the Web);
  - addresses in the Run dialog and Explorer address bar history, process command lines, scheduled tasks and BITS jobs;
  - names in the DNS cache.

  A full address match is an ALERT, a match by site only is a WARN, since many listed sites are hacked ordinary ones. Shared platforms (GitHub, cloud storage and the like) are matched by full address only.
- File scan: Office, RTF and PDF documents are checked for what they do by themselves when opened: macros that run on opening and start a program, download a file or run code in memory; remote templates and web pages; DDE commands; Excel 4.0 macros; embedded programs; PDF actions that start programs and JavaScript that runs hidden code. A macro or JavaScript alone is not a finding, and the result is a WARN at most.
- File scan: programs saved with an image, text or document extension, and programs hidden inside images, PDF, RTF or WAV files, are a WARN.
- Release checksums are signed with Ed25519: `smoky-<version>-files.sha256` and `SHA256SUMS.txt` get a `.sig` file next to them. The self-check verifies the signature of its file list every time, so malware can't add its own hash to the copy saved on disk. How to check a download by hand: [CODE_SIGNING.md](CODE_SIGNING.md).
- Overview shows the state of the abuse.ch lists: date, number of entries, the last error and a separate update button.
- Overview shows ClamAV next to the detection rules: the date of its database, whether it is out of date, and an update button.
- Files sent from Explorer while a scan is running are queued instead of being lost.
- Downloads of large lists and rules show how many megabytes are done, so a slow download no longer looks stuck.

### Changed

- A check that was cancelled or didn't read everything is no longer shown as clean: the window and the report say what was left out and offer to run it again. Sources of the system check that could not be read (network connections, DNS cache, named pipes, WMI, BITS, hosts, registry, Windows Update) are listed in the coverage instead of counting as checked. Without administrator rights the report says that scheduled tasks and Prefetch were not checked, not that nothing was found there.
- `smoky-cli` returns exit code 3 for wrong arguments and for a file or folder that doesn't exist. Before, a mistyped path could look like a clean result.
- File scan reports list the trusted files that were skipped, and the AI assistant is told how many matches were left out.
- Trusted findings and files already in quarantine no longer keep Overview red.
- `update-ioc` explains the errors of abuse.ch: 403 means the key wasn't accepted, 429 that the lists were downloaded too often.
- Shortened forms of `-WindowStyle Hidden` (`-w h`, `-win hidden`) are recognised in command lines and scripts.
- `cmd.exe` started by a browser to run an extension's native messaging host (password managers and the like) no longer counts as started by a risky parent.
- The built-in rules (`rules/default.toml`) and the registry keys of the new checks are stored encoded in the exe and decoded at start, like the YARA database. Together, the UAC bypass keys, antivirus domains and shadow copy commands made browsers flag the build as malware.

### Fixed

- A ClamAV failure, or a ClamAV run that checked no files, is no longer followed by "No threats found".
- Long scripts are checked further: up to 16 MB in full, then the beginning and the end. A file that was checked only in part is listed as skipped and checked again next time.
- A program with a forged section table could stall the file scan for a long time.
- The abuse.ch lists are updated even if the YARA rules fail to update, and an invalid abuse.ch key no longer removes the lists downloaded earlier.
- Updating the YARA rules from the window keeps the installed set (extended or full) instead of switching to core.
- Log checks, exports and updates keep their progress and errors when you switch pages, and download messages follow the language of the window.
- Russian interface: findings that were still shown in English are translated: changed drivers, system files and other protected files, and about 20 informational ones.
- File scan: smoky's own downloaded Sigma rules are no longer reported as threats. They quote signs of malware, and YARA rules matched that text. Only files that are whole Sigma rules in smoky's rule folder are left out, and the report lists them as an INFO.
- File scan: a file whose name ends in non-Latin letters without an extension (for example a Russian name) could stop the whole scan with an error, since 0.4.0. An internal error on one file no longer stops the scan either: the file is listed as skipped.
- A third-party antivirus whose files are gone but which is still registered in Windows Security Center is now a WARN when Defender doesn't respond either. Before, it was an INFO, as if the computer were protected.
- Memory scan: .NET assemblies without a file in the memory of a .NET program are now an INFO instead of a WARN. This is how .NET programs load libraries bundled into their exe. A native module without a file, a .NET assembly in a native process (such as `execute-assembly` into `rundll32`) or a YARA match next to it still give a WARN or higher. Prompted by a report about Intel XTU's service (#72).

### Security

- The clean-file cache also compares the NTFS change time, which programs can't set back. A file rewritten with its size and modification time restored is scanned again. Entries dated in the future are ignored.
- When smoky runs as administrator:
  - it no longer follows folders replaced with links when it writes reports, and keeps temporary files where only administrators can write;
  - it doesn't load compiled rules from the user's folder, so the rules are compiled at every such start;
  - it starts ClamAV only from its own folder or from Program Files;
  - it takes the Windows and Program Files folders from Windows itself, not from environment variables.
- The scheduled check can no longer be started on demand by other programs. To apply this to an existing task, save the schedule again. The installed copy keeps past alerts for its notifications in the protected folder.
- The self-check notices rules changed under a new download date, rule versions that go back or lie in the future, and unknown DLL files next to smoky.
- API keys are not sent on when a server redirects the request to another address.
- Reports and the AI assistant connection show more kinds of invisible characters.
- Release files are built without write access to the repository, and only if the version matches the tag. The GitHub Actions used by the builds are pinned to exact commits.

## [0.5.1] — 2026-12-19

### Fixed

- Process memory and loaded DLLs of services and other sessions were not readable even with administrator rights: smoky now turns on the debug privilege (SeDebugPrivilege) the elevated check already has. Protected processes (Defender, LSASS) stay out of reach.
- Failed logons that all come from Edge or Chrome in Program Files, signing in locally as their own user, get a note about the known Chromium bug that calls `LogonUser` with a wrong password at browser start. The finding stays an ALERT: brute-forcing a local password from inside the machine looks the same.
- The test for right-to-left override names no longer writes such a file to disk, where Defender deleted it as a trojan mid-test.

## [0.5.0] — 2026-12-19

### Added

- Tampered signatures: a signed program modified after signing (the signature no longer matches the file) is now a WARN in system checks, autostart targets and file scans, instead of counting as plain unsigned (#63).
- Lookalike names: processes and autostart programs named one typo away from a system process (`svhcost.exe`, `lsas.exe`) outside System32 are now a WARN (#63).
- Injected modules in memory: a whole PE image in private executable memory, not backed by a file, is now a WARN during triage even without a YARA match (INFO in browsers and other JIT programs). The check also runs without the downloaded YARA database (#64).
- DLL sideloading: triage lists DLLs loaded into processes and reports a signed program from Windows or Program Files that loads an unsigned DLL from a user-writable folder (WARN, T1574.002) (#64).
- Offline MalwareBazaar hash list: with the abuse.ch key `update-ioc` downloads the full list of sample SHA-256 (resuming when the server cuts the download). Triage checks process and autostart programs against it, the file scan checks executables, scripts, shortcuts and ZIP archives; a match is ALERT (#65).
- ClickFix and FileFix: commands pasted into the Run dialog or the Explorer address bar that download or hide code are ALERT. Per-user type libraries pointing to a script or a URL are ALERT, antivirus filtering switched off for Dev Drives is WARN. New command-line indicators (empty-quote splitting, curl piped into a shell, Telegram bot API, downloads into Startup or from a bare IP) and more system names checked for masquerading (#68).
- README: a section on what smoky does and doesn't do — no real-time protection, no automatic cleanup, no sandbox, why a clean report isn't a guarantee (#66).

### Changed

- Russian interface: finding messages are translated too ("Защита в реальном времени ОТКЛЮЧЕНА" instead of "Real-time protection is DISABLED"). So are descriptions of smoky's own rules (heuristic reasons) and reasons for skipped files; two skip reasons the backend wrote in Russian are now English in the English interface. Paths, rule names, Sigma rule titles, descriptions of downloaded rules and established terms (LOLBin, IFEO, C2) stay as they are; reports, the CLI and MCP keep English messages.
- More compact desktop interface. Settings sections, General included, and advanced diagnostic tools now expand in place on click. Overview now groups the latest system and file results, distinguishes warnings from alerts, and keeps rule updates in expandable rows. Both checks and individual reports remain accessible from Overview (#62).

## [0.4.0] — 2026-12-17

### Added

- Community rules: `rules/community/` holds smoky's own YARA rules (files and process memory) and Sigma rules (event logs) for misses users report, and `false-positives.toml` with rules of the downloaded packs (YARA Forge, SigmaHQ, ClamAV) to ignore: a YARA or ClamAV rule for given file hashes or everywhere, a Sigma rule by id. They are built into smoky and change only with a release. Ignored matches show up as one INFO finding with the list. `cargo test` checks every rule and entry. New issue forms for false positives and missed detections; findings from rules have a "Report a false positive" button that opens the form with the smoky version, the rule and the file hash filled in, without paths or names. (#58)
- Scheduled check: Settings → Scheduled check creates a Windows scheduled task that runs a quiet system check once a week or every day, on the day and at the time you choose. A Windows notification appears only for ALERTs that the previous system check didn't have and that aren't trusted; clicking it opens the report. The task runs as the user who turned it on, with their highest rights and only while they are signed in (no stored password); a missed check runs later, but not earlier than 10 minutes after sign-in, at low priority and for at most 2 hours. Turning it on, changing or off asks for administrator rights once; settings show the last run. Only a copy installed in Program Files offers it: a task with administrator rights must not start a `smoky.exe` from a user-writable folder, which the portable copy and installations into other folders (such as `D:\smoky`) usually are. Uninstalling removes the task. (#56)
- Self-check: every system check verifies smoky itself. Its own files are compared with `smoky-<version>-files.sha256`, a new release asset with the hashes of every file the installer and the portable zip put on disk (downloaded once per version when update checks are on, or by `smoky-cli self-check`); a changed file is an ALERT. The downloaded rules (YARA, Sigma, abuse.ch feeds, ClamAV database) are compared with a snapshot from the previous check; a package that disappeared, changed without an update or shrank by more than half in an update is a WARN. For the installed copy the snapshot is kept in `state\` in Program Files, out of reach of malware without administrator rights. New command: `smoky-cli self-check [--offline]`. Copies built from source skip the file part: only releases publish the hashes. (#54)
- Export for a specialist: one zip to send to whoever helps you, made on the System check page ("Export for a specialist") or with `smoky-cli export --out <file.zip> [--days N]`. It holds the latest system check report (`report.html` and `scan.json`), the event logs of the last 7 days by default (Security, System, Application, PowerShell, Defender, Task Scheduler, Sysmon and a few more) as `.evtx` files, `baseline.json` with the full list of autoruns, services, scheduled tasks, administrators and firewall rules from the last check, `file-hashes.csv` with the SHA-256, size and signer of the files named in WARN and ALERT findings, `manifest.json` with what was and wasn't collected, and `SHA256SUMS.txt` for `sha256sum -c`. In the app only the log export runs with administrator rights (through UAC); the window checks the hash of every exported log while packing it. Nothing is uploaded, and the MCP server can't make an export. (#52)

### Security

- "Trust" on a finding that lists several items (suspicious services, non-standard scheduled tasks and the like) trusted the whole group, and because the count in the message was ignored, it also hid items found later: trusting one Focusrite service would have hidden a new malicious service too. Now each item has its own "Trust" button, keyed by the item itself (its name, path, command line and so on, but not its state or PID), and "Trust all" trusts only the items listed. A partly trusted finding shows the remaining items with the count updated; the trusted ones move to "Hidden trusted" and to the trusted section of the HTML report. Old trust entries for whole groups no longer hide anything, so such findings show up again once: trust the items you know.

### Changed

- "Nothing found" and "all clear" information (No suspicious services found, No active BITS jobs, RDP is disabled, Startup folders are empty and the like) is shown at the end of the findings list and of the HTML report, after the information that says something. Older reports are shown the same way.

## [0.3.0] — 2026-12-14

### Added

- The app checks for a new smoky version: once a day while it is open (on by default, can be turned off in About → Updates) and with the "Check for updates" button. It only asks the GitHub API for the latest release; when it is newer, "Version X is available" shows under About in the menu, and About links to the release on GitHub. Nothing is downloaded or installed by itself. The proxy from Settings is used.
- Sigma correlations: findings from a combination of events over time rather than one event. smoky ships eight correlation rules: password guessing and a successful logon after it (ALERT), password spraying, a new account added to Administrators, a short-lived account, a service installed and then the Security log cleared (ALERT), a Defender detection followed by real-time protection turned off, and a scheduled task created and deleted within minutes. The engine supports the Sigma correlation specification (`event_count`, `value_count`, `temporal`, `temporal_ordered`, `group-by`, `aliases` and chained correlations), so SigmaHQ correlation rules will work too once the downloaded package has them. They run during the system check and on `.evtx` files.

- `.evtx` files are checked with the Sigma rules: logs copied from another computer or archived logs of this one. Every event of each file is read, without the 7-day window, and no administrator rights are needed. In the app it's the new "Event logs from another computer" card on the System check page; on the command line, `smoky-cli logs <files and folders>`. Reports of this kind (`Log_Scan_…`) show up in Reports and in the MCP server's `list_reports`.
- Settings → Windows logging turns on the logging that some Sigma rules need: process creation auditing (event 4688) with command lines, PowerShell script block logging (4104) and scheduled task auditing (4698/4699). It asks for administrator rights through UAC, shows what is on, and saves the previous settings so that "Revert" restores exactly them. The Sigma summary finding points there when something isn't logged.

- Triage reports threats Defender is set to allow ("Allow on device", or the same setting made by malware with administrator rights, or by group policy). Such a rule lets through every file Defender detects under that name, not just one. Malware names (Trojan, PWS, Backdoor, Ransom and so on) are an ALERT, other names and unnamed IDs a WARN. New allowed threats also show up in "what changed since last time". The registry key is read without administrator rights; threat names need them.

### Fixed

- The TrustedInstaller service (`C:\Windows\servicing\TrustedInstaller.exe`) is no longer reported as suspicious: `C:\Windows\servicing` counts as a protected folder.
- "What changed since last time" no longer lists every per-user service (`CDPUserSvc_9aec1` and the like) as removed and added again after a reboot: their random suffix is ignored. Older baselines are compared the same way.

## [0.2.0] — 2026-12-13

### Security

- MCP server: data from the scanned machine is now treated as untrusted, against prompt injection through malicious artifacts. The server instructions and every tool result say that file names, command lines, registry values and rule descriptions are evidence, not instructions. Invisible and text-direction characters (RLO, zero-width, Unicode tags, control characters) are shown as `[U+XXXX]`, and strings longer than 2,000 characters are cut. Thanks to [@tariq-parlup.bsky.social](https://bsky.app/profile/tariq-parlup.bsky.social) for suggesting it.
- MCP server: `lookup_hashes` is limited to 10 calls per session, so a looping assistant or an injected instruction can't use up the user's VirusTotal or MalwareBazaar quota.

### Added

- Event logs are checked with [SigmaHQ](https://github.com/SigmaHQ/sigma) rules. `update-sigma` (or the new card on the Overview page) downloads the Core package, about 1,100 high and critical rules for Windows, with the SHA-256 checked against the release. Triage then reads the logs these rules need over the last 7 days and reports every matched rule as a finding in "Event Logs (Sigma)": critical is ALERT, high is WARN, with the rule's id, authors, description, known false positives and up to 20 events (passwords in command lines masked). A summary finding says how many events were read, which logs need administrator rights and what the logs don't record (no Sysmon and no event 4688, PowerShell script block logging off). The rule converter is adapted from Chainsaw (GPL-3.0), rules run on tau-engine. `[sigma]` in the rules file sets `window_days` and `skip_ids`; `--no-sigma` skips the step.
- New triage check "AI Manipulation": text addressed to an AI assistant ("ignore previous instructions", "note to AI agents", chat markup like `<|im_start|>` or `[INST]`, "do not report") in process command lines, autoruns, scheduled tasks, services, WMI, startup and USB shortcuts, browser extension names, BITS jobs and Defender exclusions is a WARN. Normal programs don't talk to AI, so the attempt itself is suspicious. The pattern is `patterns.ai_instruction` in the rules.
- Reports can be saved as HTML (Reports → open a report → Save as HTML), to send to someone who will help. One self-contained file in the app's language: summary and system details, alerts and warnings with "what is it" and "what to do", MITRE links, technical details folded away, information and trusted findings collapsed. No scripts and a strict Content Security Policy; everything from the scanned machine is escaped, and hidden characters such as right-to-left override are shown as `[U+XXXX]`. Light and dark themes, printable.

### Fixed

- The .NET Framework services `FontCache3.0.0.0` (WPF) and `NetTcpPortSharing` are no longer reported as suspicious: `C:\Windows\Microsoft.NET\Framework*` now counts as a protected folder, except `Temporary ASP.NET Files`.

## [0.1.0] — 2026-12-08

The first release.

### System triage

`smoky-cli triage` and the System check page. Ported from the IRScout incident-response script and extended.

- Processes, network connections and persistence: Run keys (for every signed-in user, with the time the key last changed), services, scheduled tasks, WMI, BITS, IFEO including Application Verifier DLLs and SilentProcessExit monitoring.
- DNS cache, Prefetch, event logs, RDP, local admins, firewall.
- Defender state: exclusions, tamper protection, real-time protection, signature age.
- MITRE ATT&CK rules defined as data in `rules/default.toml`, with technique names shown in the app.
- Autorun targets that no longer exist on disk; a missing target in a folder the user can write to is a warning (T1574).
- Browser extensions in every profile of Chrome, Edge, Brave, Vivaldi, Yandex Browser and Firefox, plus force-install policies. Extensions from outside the store with risky permissions, unsigned Firefox add-ons and policy installs from third-party URLs are flagged (T1176).
- Loaded kernel drivers checked against LOLDrivers (bring-your-own-vulnerable-driver).
- Infostealer behaviour: another process holding browser passwords or cookies open, found through Restart Manager.
- Shortcuts (`.lnk`) are parsed per MS-SHLLINK. A shortcut in autostart that runs an interpreter in a minimised window is a warning. Run keys and Startup folders pointing to a file downloaded from the internet (Mark of the Web) are a warning that shows the download URL.
- Removable drives: `autorun.inf` with a command, shortcut worms in the root, hidden folders. A shortcut that runs a proxy binary on a file from a hidden folder is an alert.
- Offline abuse.ch indicators (ThreatFox and Feodo Tracker), downloaded with `smoky-cli update-ioc`. A connection to a listed address and port is an alert, another port or a listed domain in the DNS cache is a warning.
- Secrets in command lines are masked in reports.
- A coverage report shows which sources were checked fully, partly or not at all.
- A diff against the previous run (`baseline.json`) and file integrity monitoring of system binaries, drivers and `hosts` (`fim.json`).
- YARA scanning of the executable memory of running processes.
- The check can be cancelled, and it ends with a verdict and what to do next.

### File scanner

- YARA-X with the YARA Forge packages (core, extended, full) and your own `.yar` rules. The rules are stored encoded on disk, the app reminds you when they are stale, and updates are verified by SHA-256, refuse to roll back to an older package and skip the download when the installed version is current.
- Heuristics:
  - static PE analysis (packer sections, W+X, entry point outside code, code and overlay entropy without a signature, tiny or suspicious import sets); a finding needs several signs, stays at warning level, and a valid signature lowers it to info;
  - scripts: PowerShell, JScript, VBScript and cmd, including UTF-16 files;
  - double extensions and RLO characters in file names;
  - LOLBins with a URL or network share, which a signature does not lower;
  - shortcuts, including those inside archives.
- ZIP contents are checked in memory within limits on depth, entries, size and compression ratio. Whatever wasn't checked is listed as skipped, and a finding names the archive and the entry inside it.
- A found file shows where it was downloaded from (Zone.Identifier).
- Clean files are cached between scans and aren't read again while the file, the rules and the settings stay the same. `--no-cache` turns this off.
- Quarantine stores files in altered form, with restore (also to another path) and delete.
- Trusted files: mark a false positive and it stays out of reports and quarantine.
- Optional hash reputation through MalwareBazaar and VirusTotal, using your own keys. On Windows the keys are encrypted with DPAPI and the window only sees the last four characters.

### ClamAV

- ClamAV ships with smoky. The installer and the portable build include unmodified `clamd` and `freshclam` (ClamAV 1.5.5, SHA-256 pinned) in `clamav\`. The signature database (~110 MB) isn't shipped: you download it from Settings → ClamAV or with `smoky-cli update-clamav`.
- Files are scanned through `clamd` on 127.0.0.1, so the database loads once per scan. `clamd` stops when the scan ends. Your own `clamscan.exe` still works when you give its path.
- A built-in ClamAV signature engine in Rust ("Fast mode" in Settings, or `smoky-cli scan --clamav-builtin`). It reads the freshclam database (file and PE-section hashes, `.ndb` byte patterns, `.fp`/`.sfp`/`.ign2` allow lists) and scans in the same pass as YARA, archives included. It falls back to `clamd` if the database doesn't load. Its design follows Ringeris; the code is new.

### Desktop app

- Tauri 2 + React, in English and Russian.
- Overview, System check, File scan, Quarantine, Reports, Settings and About pages.
- The window runs without administrator rights; triage elevates through UAC.
- Interrupted scans no longer look clean, already quarantined files are marked, restore asks for confirmation, and findings explain what they are and what to do.
- Settings save automatically. Reports can be searched, filtered and deleted. Numbers, sizes and dates follow the locale.
- Keyboard access: real buttons, ARIA states, visible focus, progress bars.
- Severity badges carry icons (alert, warning, info, quarantined), so they read without colour.
- Proxy setting (Settings → Network) for YARA Forge, ClamAV, abuse.ch and hash lookups: `http`, `https`, `socks4` and `socks5`. When it's empty, the Windows system proxy is used.

### Integration and packaging

- Explorer menu "Scan with smoky" on files, folders and drives.
- NSIS installer for all users in `Program Files\smoky`, and a portable build that keeps its data next to the exe.
- MCP server (`smoky.exe --mcp`). Claude Desktop and Claude Code get read-only access to reports, quarantine and file scans. One checkbox in Settings connects both.
- `CONTRIBUTING.md`, `SECURITY.md` and this changelog.

### Security

- Hardened elevated mode: state and rules live next to the exe, the named pipe checks the client PID, reports carry a SHA-256, installs are per-machine.
- Quarantine works through a single file handle and expands 8.3 short names before checking the final path.
- Rule updates are integrity-checked, MCP responses are size-limited, and state files are written atomically.

[Unreleased]: https://github.com/digital-bombyx/smoky/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/digital-bombyx/smoky/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/digital-bombyx/smoky/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/digital-bombyx/smoky/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/digital-bombyx/smoky/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/digital-bombyx/smoky/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/digital-bombyx/smoky/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/digital-bombyx/smoky/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/digital-bombyx/smoky/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/digital-bombyx/smoky/releases/tag/v0.1.0
