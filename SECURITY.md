# Security policy

smoky runs triage with administrator rights, handles malware samples and keeps API keys. Its own vulnerabilities are taken seriously.

## Supported versions

Only the latest release and the `main` branch receive security fixes.

## Reporting a vulnerability

**Please don't open a public issue for a vulnerability.** Report it privately through GitHub: the repository's **Security** tab → **Report a vulnerability** ([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).

Include:

- the smoky version or commit, and whether you used the installer or the portable build;
- what an attacker can do, and what they need first: a local user without rights, a crafted file to be scanned, and so on;
- steps or a proof of concept. Use harmless test files such as EICAR, not live malware.

You'll get an answer within 7 days. A fix comes in the next release, and the advisory is published after it, crediting you unless you ask otherwise.

## What counts

In scope:

- **Privilege escalation through the elevated triage:** swapping the exe, rules, `baseline.json` or `fim.json` that triage uses with administrator rights, or abusing the named pipe between the window and the elevated worker.
- **Scanning a crafted file that leads to code execution** in smoky, or to writing outside the data folder.
- **Quarantine escapes:** a quarantined file that can run, restore to a different path than intended, or overwrite other files.
- **The MCP server doing more than read-only access:** deleting, restoring or quarantining files, changing rules or settings, or returning the contents of files it scans.
- **Leaks of the MalwareBazaar or VirusTotal keys**, or data sent anywhere other than what the README describes (the file's hash only).
- **Tampering with downloads:** a YARA Forge package accepted despite a SHA-256 mismatch with the GitHub release, a ClamAV database accepted without a valid signature, or a list of smoky's file hashes accepted without a valid release signature.

Not vulnerabilities (please open a regular issue):

- A missed detection or a false positive. smoky is an on-demand scanner, not real-time protection.
- Problems that need administrator rights to begin with. An administrator can already change smoky's files.
- Bugs in ClamAV itself: report them to [Cisco Talos](https://github.com/Cisco-Talos/clamav/security). Bugs in YARA-X go to [VirusTotal](https://github.com/VirusTotal/yara-x/security), and bugs in YARA Forge rules go to [YARAHQ](https://github.com/YARAHQ/yara-forge).
