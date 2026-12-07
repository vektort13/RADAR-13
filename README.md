<p align="right">
  <a href="README.md"><img src=".github/assets/language-en.svg" alt="English" width="112" height="32"></a>
  <a href="README.ru.md"><img src=".github/assets/language-ru.svg" alt="Читать на русском" width="118" height="32"></a>
</p>

<p align="center"><img src=".github/assets/hero.png" alt="RADAR-13 by Vektor T13 — Windows security monitor" width="100%"></p>

<h1 align="center">RADAR-13</h1>
<p align="center"><strong>See which apps touch your clipboard, listen for input and try to connect.</strong><br>Follow the activity. Identify the program. Choose the rule.</p>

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

RADAR-13 is a free, open-source security monitor for Windows 11. It connects sensitive activity to the application behind it: clipboard access, keyboard hooks, background input, blocked network attempts and remote sessions. Behavioral patterns connect individual events into a sequence you can investigate.

Activity stays on your computer. The local journal records metadata: application, time, source and result.

<p align="center"><a href=".github/assets/overview-space.png"><img src=".github/assets/overview-space.png" alt="English overview: activity graph, application categories and event feed in the Space theme" width="100%"></a></p>

## Why it matters

Copied passwords, payment details and commands pass through the clipboard. Background applications can register input mechanisms while you work in another window. Remote sessions and inbound probing add another layer of activity to follow. RADAR-13 gives these events an application, a timestamp and a place in the history.

| Situation | The signal you can investigate |
|---|---|
| A copied value keeps changing | Clipboard writes, suspected replacements and the executable responsible for the observed calls. |
| A website tells you to paste a command into a terminal | A browser-to-shell clipboard pattern, with the applications and timing. |
| An unfamiliar application uses input APIs | Hook type, Raw Input mode, polling intensity, signature, path and execution account. |
| Sensitive activity is followed by a connection attempt | Clipboard or keyboard activity followed by a blocked outbound attempt. |
| Someone probes your computer or opens a remote session | Port-scan findings, incoming-drop summaries and Windows remote-session history. |

Open a finding, inspect its application and history, then create a rule or restrict that application's network access.

## What RADAR-13 detects

### Clipboard and keyboard activity

| Signal | What appears | Why it matters |
|---|---|---|
| **Clipboard reads and writes** | Reading and writing applications, call counts, delayed rendering, format conversion and refused writes. | Follow which programs interact with copied information. |
| **Repeated or intensive clipboard access** | Repeated read occasions, high call counts and sustained reading patterns. | Bring persistent clipboard readers into view. |
| **Suspected clipboard replacement** | Read/rewrite sequences and repeated writes soon after another application. | Investigate possible substitution of copied values. |
| **Browser → shell** | Clipboard transfer from a browser to a shell or script host within two minutes. | Surface ClickFix-style copy-and-run sequences. |
| **Keyboard hooks** | Keyboard-capable hook registrations, hook types and successful or failed calls. | Identify programs installing input interception mechanisms. |
| **Raw Input registrations** | Foreground and background keyboard input, visible-window context, registration and removal. | See which programs request input outside the active window. |
| **Background key-state polling** | Polling events and unusually intensive background calls. | Find programs repeatedly checking key state. |
| **Input activity → network attempt** | An outbound blocked attempt after clipboard or keyboard activity, on first contact or after network silence. | Connect sensitive activity with an attempt to communicate. |

### Network, sessions and executable changes

| Signal | What appears | Why it matters |
|---|---|---|
| **Application network restrictions** | Attempts denied by RADAR-13 rules and existing connections interrupted by a new restriction. | See the effect of a rule and subsequent attempts. |
| **Rapid port sweeps** | Windows-refused inbound probes across at least 15 protocol/port pairs in 60 seconds. | Reveal concentrated probing of local services. |
| **Cumulative port probing** | A separate detector follows refused first contacts across different ports over time. | Surface probing spread across a longer interval. |
| **Inbound drop summaries** | Per-minute Windows-refused traffic summaries; LAN and Internet context for scan findings. | Understand incoming activity without one row per packet. |
| **Windows remote sessions** | Session appearance, state changes, user/client/address changes and session end. | Follow remote access and reconnections. |
| **Process lifecycle and creation context** | Start, exit, existing processes, parent and actual creator where Windows reports them. | Trace activity to a specific process instance. |
| **Executable identity and changed files** | MD5, SHA-256, digital signature, signer, location, age, version and run-as account; changed content is identified again. | Recognize the exact executable behind sensitive activity. |
| **Pinned-rule mismatches** | Content or signer changes affect matching; a changed-file network exception can return to the underlying block. | Keep access decisions tied to the program they covered. |

### Monitoring and journal integrity

| Signal | What appears | Why it matters |
|---|---|---|
| **Source health and coverage gaps** | Source failures, stale signals, failed self-checks, event loss and interrupted coverage. | Know when observation was interrupted. |
| **Event delivery and filtering state** | Event schema/decode issues, session failures and Windows filtering configuration status. | Diagnose changes in event delivery. |
| **Journal and timeline anomalies** | Hash-chain, sequence, record and anchor problems; timestamp regressions. | See when history changed, was damaged or moved backwards in time. |

The [complete detection catalog](docs/DETECTIONS.md) lists individual signals, thresholds, hook types and operational diagnostics.

## Screenshots

Click an image to open it at full size.

<table>
  <tr>
    <td width="50%"><a href=".github/assets/history.png"><img src=".github/assets/history.png" alt="English event history with detection filters and behavioral findings"></a><br><strong>Follow the finding</strong><br>Search events and inspect activity behind an alert.</td>
    <td width="50%"><a href=".github/assets/app-details.png"><img src=".github/assets/app-details.png" alt="English application dossier showing identity, hashes, execution account and behavioral context"></a><br><strong>Identify the program</strong><br>Path, hashes, execution account and behavioral context together.</td>
  </tr>
  <tr>
    <td width="50%"><a href=".github/assets/port-scans.png"><img src=".github/assets/port-scans.png" alt="English inbound-network view with port-scan findings"></a><br><strong>See incoming probes</strong><br>Port-scan findings and incoming-drop activity.</td>
    <td width="50%"><a href=".github/assets/apps.png"><img src=".github/assets/apps.png" alt="English program list with colored application groups and filters"></a><br><strong>Keep applications organized</strong><br>System, installed, service, portable and driver groups.</td>
  </tr>
</table>

<p align="center"><a href=".github/assets/popup.png"><img src=".github/assets/popup.png" alt="English compact notification with a network destination, three horizontal decisions and a Details button" width="720"></a><br><strong>Decide at a glance</strong> · one question, clear choices, details on demand.</p>

<p align="center"><a href=".github/assets/detection-detail.png"><img src=".github/assets/detection-detail.png" alt="English clipboard-replacement finding with process, timestamp and evidence" width="100%"></a><br><strong>Inspect the evidence</strong> · the event, process and timing behind a clipboard-replacement finding.</p>

<details>
<summary><strong>Light theme and appearance settings</strong></summary>

<table>
  <tr>
    <td width="50%"><a href=".github/assets/overview-light.png"><img src=".github/assets/overview-light.png" alt="English overview in the Light theme"></a><br><strong>Light</strong> · a clear daytime view.</td>
    <td width="50%"><a href=".github/assets/settings-space.png"><img src=".github/assets/settings-space.png" alt="English appearance settings for themes, language and motion"></a><br><strong>Your workspace</strong> · themes, language, density and motion.</td>
  </tr>
</table>

</details>

English and Russian, Light and Space themes, smooth transitions, adjustable density and threat sounds with persistent mute.

## Install

**Windows 11 x64, version 24H2 or later.** One installer includes RADAR-13 and the full Microsoft Edge WebView2 Runtime. Installation works offline; WebView2 is installed only if missing.

1. Download [RADAR-13-0.1.3-setup-x64.exe](https://github.com/vektort13/RADAR-13/releases/download/v0.1.3/RADAR-13-0.1.3-setup-x64.exe).
2. Run it and approve the administrator prompt.
3. Choose your language and click **Install**.

<p align="center"><a href=".github/assets/installer.png"><img src=".github/assets/installer.png" alt="RADAR-13 offline installer with a dark radar design and an Install button" width="720"></a></p>

Open RADAR-13 from the Start menu or system tray. The interface runs with administrator privileges; the `RADAR13` service runs as `LocalSystem`. Programs are installed in `C:\Program Files\RADAR-13`; data is stored in `%ProgramData%\RADAR-13`.

Run the new installer to update while retaining your journal and rules. Remove RADAR-13 through **Windows Settings → Apps → Installed apps**. See the [installation guide](docs/README.md#installation).

The installer's SHA-256 is published in [SHA256SUMS.txt](https://github.com/vektort13/RADAR-13/releases/download/v0.1.3/SHA256SUMS.txt).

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
