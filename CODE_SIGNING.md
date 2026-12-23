# Code signing policy

> [!NOTE]
> **Releases are not code-signed yet.** We applied to [SignPath Foundation](https://signpath.org), which signs open-source projects for free; it declined for now because the program is for projects that are already widely known, and invited us to apply again later. We will, or use another code signing service. Until then, [check a download](#checking-a-download) against `SHA256SUMS.txt` in the same release. Once signing is active, the release notes say which version is the first signed one.

This policy describes how signing will work and already applies to how releases are built.

## What is signed

- `smoky.exe` (the app), `smoky-cli.exe` (the command line) and the installer `smoky-<version>-setup-x64.exe`.
- Only files built from this repository's source code by [GitHub Actions](.github/workflows/release.yml). Nothing built on a developer's computer is signed.
- Every signing request is approved by hand, release by release.

**Not signed with this certificate:** the ClamAV programs `clamd.exe` and `freshclam.exe` and their libraries in the `clamav\` folder. They are unmodified builds of the upstream [ClamAV](https://www.clamav.net) project (Cisco Talos, GPL-2.0), shipped next to smoky and started as separate programs; see [NOTICE](NOTICE). Their own signatures, if any, are kept as they are.

## Checking a download

Since 0.6.0 the checksums are signed with smoky's own Ed25519 key. This is separate from Windows code signing: SmartScreen doesn't know the key, but it shows that the checksums come from smoky's release build and weren't replaced later.

1. Download `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` from the release and [`release-key.pub.pem`](assets/release-key.pub.pem) from this repository.
2. Check the signature with OpenSSL 3 (Git for Windows includes it): `openssl pkeyutl -verify -rawin -pubin -inkey release-key.pub.pem -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig`. It must print `Signature Verified Successfully`.
3. Compare `Get-FileHash .\smoky-<version>-setup-x64.exe` with the line in `SHA256SUMS.txt`.

`smoky-<version>-files.sha256`, the list the self-check uses, is signed the same way. The private key is a secret of this repository's GitHub Actions, and only the release job that signs reads it. So the signature protects against a changed file, not against a takeover of the repository itself. Nor does it prove that the build was clean: the release job signs the hashes of whatever the build job produced, so a compromised dependency or build tool would end up in signed files. To limit that, the build job runs without the key and without write access to the repository, dependency versions are pinned in `Cargo.lock` and `package-lock.json`, and the GitHub Actions used by the workflows are pinned to exact commits.

## Team roles

smoky is maintained by one person.

- **Committers and reviewers:** [digital-bombyx](https://github.com/digital-bombyx)
- **Approvers:** [digital-bombyx](https://github.com/digital-bombyx)

Changes from other people come in as pull requests and are merged only after review by a committer. Changes to build scripts and CI configuration (`.github/workflows/`, `scripts/`, `apps/smoky-ui/src-tauri/`) get the same review, since they decide what ends up in a signed file.

Multi-factor authentication is required for everyone with write access to this repository and for the code signing account.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

smoky has no telemetry, no accounts and no background service. It connects to the network only for actions the user starts or turns on, and for a once-a-day check for a new version, which can be turned off:

| Action | Where it goes | What is sent |
|---|---|---|
| Check for a new smoky version (on by default, once a day while the app is open, and the button in About; turn off in About → Updates) | GitHub API (`api.github.com`), latest release of this repository | a normal request for release information; nothing is downloaded |
| Update YARA rules (`update-rules`, button in the app) | GitHub releases of [YARA Forge](https://github.com/YARAHQ/yara-forge) | a normal download request |
| Update Sigma rules (`update-sigma`, button in the app) | GitHub releases of [SigmaHQ](https://github.com/SigmaHQ/sigma) | a normal download request |
| Update the ClamAV database (`update-clamav`, button in the app) | ClamAV mirrors (`database.clamav.net`) via the bundled `freshclam` | a normal download request |
| Update threat feeds (`update-ioc`) | [abuse.ch](https://abuse.ch) ThreatFox, Feodo Tracker, URLhaus and MalwareBazaar, [LOLDrivers](https://www.loldrivers.io) | a download request; requests to abuse.ch, except Feodo Tracker, include the user's own abuse.ch key |
| Hash reputation (off by default, needs the user's own key) | [MalwareBazaar](https://bazaar.abuse.ch) and/or [VirusTotal](https://www.virustotal.com) | SHA-256 hashes of found files only, never the files |
| AI assistant (off by default) | the AI program on the same computer that the user connected, then its provider, unless the model is local | whatever the assistant reads from reports: findings may contain paths, command lines and user names |

The privacy policies of these services apply to what they receive. A proxy set in Settings → Network is used for all of the above.

## System changes and uninstalling

- The installer puts smoky in `Program Files\smoky` and adds "Scan with smoky" to the Explorer context menu (it can be turned off in smoky's Settings). Uninstalling in Windows Settings → Apps removes both; reports, the signature database and quarantine stay in the data folder until you delete them.
- The portable build is a folder: to remove it, delete the folder. It changes nothing in the system unless you turn something on in Settings (the Explorer menu entry, the AI assistant connection); turn those off there before deleting it.
- smoky never deletes files on its own: found files go to quarantine only when the user asks, and persistence entries are shown, not removed.

## Reporting a problem

If you think a file signed under this policy is malicious or breaks the policy, report it privately as described in [SECURITY.md](SECURITY.md), or to the certificate's issuer.
