# Privacy policy

Applies to smoky: the desktop app (`smoky.exe`), the command-line tool (`smoky-cli.exe`) and the built-in MCP server. Last updated: 1 January 2027.

**In short:** smoky has no accounts, no telemetry and no advertising, and its developer runs no server that receives data from it. Your files and reports stay on your computer unless you share them yourself. smoky goes online for the requests listed below.

## What smoky reads

To look for signs of compromise, smoky reads the files you choose and, during a system check, the state of Windows: running processes with their command lines and memory, network connections and the DNS cache, autostart entries, services, scheduled tasks, drivers, browser extensions, connected USB drives, event logs, PowerShell history, security settings, and the names of users and administrators. All of it is processed on your computer.

## What is stored on your computer

- **Reports and snapshots for comparison:** findings, the computer name, user names, file paths, command lines, network addresses and file hashes. Passwords and tokens that smoky recognizes in command lines are masked, but the masking can't catch everything.
- **Quarantine:** files you or smoky moved there, in encoded form.
- **Settings:** including your own API keys, if you enter them (on Windows they are encrypted for your user account), and your trusted items.
- **Downloaded databases** and a cache of files that were clean.

The data is kept in `%LOCALAPPDATA%\smoky`, or next to the program in the portable build. Snapshots made with administrator rights by an installed copy are in the `state` folder next to the program.

smoky has no time limit for reports: they stay until you delete them. Uninstalling keeps reports, settings, databases and quarantine; delete the folder above to remove them.

## What is sent, and where

| When | Where | What |
|---|---|---|
| Once a day while the app is open (can be turned off in Settings), or by a button | GitHub | A request for the latest version number |
| During a system check, until the list for this version is saved | GitHub | A request for the published list of hashes of smoky's own files |
| You update the databases | GitHub, abuse.ch, loldrivers.io, clamav.net | Requests for the files; to abuse.ch also your own abuse.ch key, if you entered one |
| Hash lookup. Off by default: it needs your own key, and then runs by a button or command, after every file scan if you turn that on, or when a connected AI assistant asks for it | MalwareBazaar (abuse.ch), VirusTotal | SHA-256 hashes and your key for that service. Never the file |

These services see your IP address and the smoky version, as with any download, and handle them under their own policies: [GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement), [abuse.ch](https://abuse.ch), [VirusTotal](https://docs.virustotal.com/docs/privacy-policy), [LOLDrivers](https://www.loldrivers.io), [ClamAV](https://www.clamav.net). If you set a proxy, the requests go through it.

The app window uses Microsoft Edge WebView2, a component that Microsoft maintains under [its own privacy statement](https://privacy.microsoft.com/privacystatement).

## What you share yourself

- **Export for a specialist** makes a zip file on your computer with a report, event logs and lists of programs and users. smoky doesn't upload it: you send the file yourself, so send it only to someone you trust.
- **AI assistants (MCP)** are connected only if you turn that on. The assistant can then read your reports, including paths, command lines and user names. With a local model they stay on your computer; with a cloud model they go to its provider, under that provider's policy.
- **GitHub issues** are public. Remove personal details from a report before you attach it.

## Your choices

You can turn off the daily version check, use smoky without any keys, delete reports and keys at any time, and work offline: scans and system checks run without a network. The developer has no copy of your data, so there is nothing to request or delete on our side.

## Changes and contact

Changes to this page are visible in its [history](https://github.com/digital-bombyx/smoky/commits/main/PRIVACY.md). Questions: [GitHub issues](https://github.com/digital-bombyx/smoky/issues). Please don't put personal data there.
