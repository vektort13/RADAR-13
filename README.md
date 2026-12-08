<p align="right">
  <a href="README.md"><img src=".github/assets/language-en.svg" alt="English" width="112" height="32"></a>
  <a href="README.ru.md"><img src=".github/assets/language-ru.svg" alt="Читать на русском" width="118" height="32"></a>
</p>

<p align="center"><img src=".github/assets/hero.png" alt="RADAR-13 by Vektor T13 — Windows security monitor" width="100%"></p>

<h1 align="center">RADAR-13</h1>
<p align="center"><strong>See sensitive activity. Know the program behind it.</strong><br>Follow the activity. Identify the program. Choose the rule.</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><img src="https://img.shields.io/github/v/release/vektort13/RADAR-13?style=flat-square&color=70c6e4&label=release" alt="Latest release"></a>
  <a href="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml"><img src="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml/badge.svg" alt="Windows checks"></a>
  <img src="https://img.shields.io/badge/Windows_11-x64-7198db?style=flat-square&logo=windows11&logoColor=white" alt="Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-c49256?style=flat-square" alt="GPL-3.0-or-later"></a>
</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><strong>Download for Windows</strong></a> ·
  <a href="#what-radar-13-detects">Detections</a> · <a href="#screenshots">Screenshots</a> ·
  <a href="docs/README.md">Documentation</a> · <a href="https://github.com/vektort13/RADAR-13/issues">Feedback</a>
</p>

RADAR-13 is a free, open-source security monitor for Windows 11. It connects sensitive application activity, Windows protection changes and behavioral findings with their executable identity and timeline.

Activity is processed locally, with a searchable history of applications, events and decisions.

<p align="center"><a href=".github/assets/overview-space.png"><img src=".github/assets/overview-space.png" alt="RADAR-13 Space theme: activity timeline, application groups and security events" width="100%"></a></p>

## Why it matters

A copied payment address changes. A website asks you to paste a command into a terminal. An unfamiliar background app starts using keyboard APIs. RADAR-13 brings the applications, timing and related events together so you can investigate the sequence and manage the program's network access.

| Your question | Where RADAR-13 takes you |
|---|---|
| **Who touched my clipboard?** | Reads, writes, suspected replacements and browser-to-shell sequences. |
| **Why is this program listening for input?** | Hook type, Raw Input registration, background polling and executable identity. |
| **What happened next?** | Related activity, blocked connection attempts, process history and remote sessions. |
| **What changed in Windows?** | Protection settings, startup entries, administrative access, drivers and recovery-related activity. |

## What RADAR-13 detects

<table>
  <tr>
    <td width="50%"><img src=".github/assets/feature-clipboard.svg" alt="" width="40" height="40"><br><strong>Clipboard activity</strong><br>Reads and writes, repeated access, suspected substitution and ClickFix-style browser → shell patterns.</td>
    <td width="50%"><img src=".github/assets/feature-keyboard.svg" alt="" width="40" height="40"><br><strong>Keyboard mechanisms</strong><br>Keyboard-capable hooks, foreground and background Raw Input, and intensive key-state polling.</td>
  </tr>
  <tr>
    <td width="50%"><img src=".github/assets/feature-network.svg" alt="" width="40" height="40"><br><strong>Network signals</strong><br>Blocked app attempts, connections cut by restrictions, rapid and cumulative inbound probing, and incoming-drop summaries.</td>
    <td width="50%"><img src=".github/assets/feature-remote.svg" alt="" width="40" height="40"><br><strong>Sessions and processes</strong><br>Remote Windows sessions, connection changes, process start and exit, parent and creator context.</td>
  </tr>
  <tr>
    <td width="50%"><img src=".github/assets/feature-identity.svg" alt="" width="40" height="40"><br><strong>Executable identity</strong><br>MD5, SHA-256, signature, publisher, run-as account, services and drivers; changed-file rule matching.</td>
    <td width="50%"><img src=".github/assets/feature-history.svg" alt="" width="40" height="40"><br><strong>Monitoring integrity</strong><br>Sensor health, self-checks, event loss, coverage gaps, journal-chain problems and timeline anomalies.</td>
  </tr>
</table>

### Seven OS security areas

| Area | Findings |
|---|---|
| **OS protection** | Defender and firewall changes, platform safeguards, broad exclusions, audit-policy changes and cleared logs. |
| **Startup and persistence** | Run/RunOnce, Startup folders, services, scheduled tasks and permanent WMI subscriptions. |
| **Accounts and remote access** | Administrative group membership and remote authentication with recent-account or failed-logon context. |
| **Drivers** | Registered-driver inventory, Sysmon driver-load events and exact matches against a bundled subset of 542 whole-image Authenticode SHA-256 indicators from Microsoft's vulnerable-driver policy. |
| **Credential access** | Sensitive rights to the verified LSASS process, observed through handle samples and available event telemetry. |
| **Execution chains** | Browser or document applications launching script tools with download-and-execute attributes; reported process-image tampering. |
| **Files and recovery** | Recovery-disabling commands and concentrated file changes, with stronger attention for related destructive activity. |

These detectors observe and notify. The **Windows** status tab shows current safeguard checks, uncertainty and inspection age. Related findings form one incident with notifications for escalation. A 24-hour notification exception can cover one file and action, matched by SHA-256 and path; events continue to be recorded in History.

**[Explore the complete detection catalog →](docs/DETECTIONS.md)** Individual signals, behavioral patterns, collection scope, thresholds and event sources.

## Built for investigation

- **Daily privacy:** find applications accessing the clipboard and input APIs while you work.
- **Incident investigation:** follow a finding through its executable, process context and event history.
- **Software testing:** inspect a program's observed API activity and the effect of network rules.
- **System oversight:** review services, drivers, remote sessions and incoming probes in one workspace.

Applications, rules and graphs share six color-coded groups: system components, installed apps, services, portable apps, drivers and other apps. The native Rust service runs in the background while the interface opens from the tray.

## Screenshots

<table>
  <tr>
    <td width="50%"><a href="docs/screenshots/windows-protection.png"><img src="docs/screenshots/windows-protection.png" alt="English Windows protection status with current, disabled and unknown safeguard checks"></a><br><strong>Check Windows safeguards</strong><br>Current state, inspection age and the Windows Security shortcut.</td>
    <td width="50%"><a href="docs/screenshots/security-history.png"><img src="docs/screenshots/security-history.png" alt="English Windows security event history with family filters and original event metadata"></a><br><strong>Investigate OS changes</strong><br>Security families, event identity and original evidence.</td>
  </tr>
  <tr>
    <td width="50%"><a href=".github/assets/history.png"><img src=".github/assets/history.png" alt="English event history with detection filters and behavioral findings"></a><br><strong>Follow the finding</strong><br>Search activity and investigate related events.</td>
    <td width="50%"><a href=".github/assets/app-details.png"><img src=".github/assets/app-details.png" alt="English application identity showing hashes, execution account and signature"></a><br><strong>Know the executable</strong><br>Path, hashes, execution account and signature.</td>
  </tr>
  <tr>
    <td><a href=".github/assets/port-scans.png"><img src=".github/assets/port-scans.png" alt="English inbound-network view with port-scan findings"></a><br><strong>See incoming probes</strong><br>Scan findings and compact incoming-drop summaries.</td>
    <td><a href=".github/assets/apps.png"><img src=".github/assets/apps.png" alt="English application list with colored program groups and filters"></a><br><strong>Focus on the right programs</strong><br>Shared categories, filters and application rules.</td>
  </tr>
</table>

<p align="center"><a href=".github/assets/popup.png"><img src=".github/assets/popup.png" alt="English compact notification with three horizontal decisions and a Details button" width="600"></a><br><strong>Decide at a glance</strong> · one question, horizontal choices, details on demand.</p>

<details>
<summary><strong>Inside a finding · themes and appearance</strong></summary>

<p><a href=".github/assets/detection-detail.png"><img src=".github/assets/detection-detail.png" alt="English clipboard-replacement finding with the process, time and evidence" width="100%"></a><br><strong>Inspect the evidence</strong> · the event and sequence behind a clipboard-replacement finding.</p>

<table>
  <tr>
    <td width="50%"><a href=".github/assets/overview-light.png"><img src=".github/assets/overview-light.png" alt="English overview in the Light theme"></a><br><strong>Light</strong> · a clear daytime view.</td>
    <td width="50%"><a href=".github/assets/settings-space.png"><img src=".github/assets/settings-space.png" alt="English appearance settings for themes, language and motion"></a><br><strong>Your workspace</strong> · themes, language, density and motion.</td>
  </tr>
</table>

</details>

**English and Russian · Light and Space themes · Smooth motion · Threat sounds with persistent mute.**

## Install

**Windows 11 x64, version 24H2 or later.** One installer includes RADAR-13 and the full Microsoft Edge WebView2 Runtime. Installation works offline; WebView2 is installed only if missing.

1. Download [RADAR-13-0.2.0-setup-x64.exe](https://github.com/vektort13/RADAR-13/releases/download/v0.2.0/RADAR-13-0.2.0-setup-x64.exe).
2. Run it and approve the administrator prompt.
3. Choose your language and click **Install**.

<p align="center"><a href=".github/assets/installer.png"><img src=".github/assets/installer.png" alt="RADAR-13 offline installer with a dark radar design and an Install button" width="720"></a></p>

Open RADAR-13 from the Start menu or system tray. The interface runs with administrator privileges; the `RADAR13` service runs as `LocalSystem`. Programs are installed in `C:\Program Files\RADAR-13`; data is stored in `%ProgramData%\RADAR-13`.

Run the new installer to update while retaining your journal and rules. Remove RADAR-13 through **Windows Settings → Apps → Installed apps**. See the [installation guide](docs/README.md#installation).

The installer's SHA-256 is published in [SHA256SUMS.txt](https://github.com/vektort13/RADAR-13/releases/download/v0.2.0/SHA256SUMS.txt).

## Build from source

Windows 11 x64, Visual Studio Build Tools with the Windows SDK, Rust 1.90+ and Node.js 22+.

```powershell
git clone https://github.com/vektort13/RADAR-13.git
cd RADAR-13
npm ci
cargo build --release --locked
npm run docs
npm run package
npm run installer
```

The single installer is created in `target\releases`. The installer build downloads pinned Inno Setup and WebView2 packages, verifying their SHA-256 hashes and publisher signatures.

See [CONTRIBUTING.md](CONTRIBUTING.md) for checks and the [developer guide](docs/README.md#build-from-source) for the build workflow.

| Directory | Contents |
|---|---|
| [`crates/`](crates) | Rust service, Windows adapters, analytics, policy, journal, WebView2 host and installer. |
| [`ui/`](ui) | Interface, themes, English/Russian translations and tests. |
| [`docs/`](docs) | User guide, detection catalog and technical reference. |
| [`lab/`](lab) | Test scenarios, event manifests and catalogs. |
| [`tools/`](tools) | Build, packaging and screenshot tools. |

---

<p align="center">Developed by <strong>Vektor T13</strong><br><a href="https://anti.bot">anti.bot</a> · <a href="https://antidetect.com">antidetect.com</a> · <a href="https://detect.expert">detect.expert</a></p>
<p align="center">Free software under <a href="LICENSE">GPL-3.0-or-later</a> · <a href="THIRD-PARTY-NOTICES.txt">Third-party notices</a></p>
