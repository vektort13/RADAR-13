# RADAR-13 documentation

<p align="right"><a href="README.md"><img src="../.github/assets/language-en.svg" alt="English" width="112" height="32"></a> <a href="src/index.md"><img src="../.github/assets/language-ru.svg" alt="Русское руководство" width="118" height="32"></a></p>

RADAR-13 connects Windows events to the applications behind them. Use the activity chart and event history to understand application behavior, inspect file identity and manage application network restrictions.

## Installation

1. Download [RADAR-13-0.1.3-setup-x64.exe](https://github.com/vektort13/RADAR-13/releases/download/v0.1.3/RADAR-13-0.1.3-setup-x64.exe).
2. Run the installer and approve the administrator prompt.
3. Choose English or Russian and click **Install**.

The single EXE includes RADAR-13 and the full Microsoft Edge WebView2 Runtime. Installation works without an Internet connection; the bundled Runtime is installed only if missing.

RADAR-13 requires Windows 11 x64, version 24H2 or later. The `RADAR13` service runs as LocalSystem; the elevated interface starts when an administrator signs in.

Open RADAR-13 from the Start menu or system tray. Program files are in `C:\Program Files\RADAR-13`; the journal and rules are in `%ProgramData%\RADAR-13`.

To update, run the new installer. Your journal and rules are retained. To remove RADAR-13, open **Windows Settings → Apps → Installed apps**, choose RADAR-13 and click **Uninstall**.

Compare the installer's SHA-256 with [SHA256SUMS.txt](https://github.com/vektort13/RADAR-13/releases/download/v0.1.3/SHA256SUMS.txt).

## Find your way around

| View | What you can do |
|---|---|
| **Overview** | Follow activity over time, filter by application category and open related events. |
| **Apps** | Browse system components, installed applications, services, portable applications and drivers. Inspect paths, hashes, execution accounts, signatures and behavioral risk. |
| **History** | Search clipboard, keyboard, process, network and remote-session events. |
| **Rules** | Review application decisions and manage network restrictions through Windows Filtering Platform. |
| **Status** | Inspect event-source health, data freshness and journal integrity. |
| **Settings** | Choose Light or Space, English or Russian, interface density, animation and threat-alert sound. |

A file's digital signature and its behavioral risk appear separately. Application-category colors connect the graph, application list and filters, helping you move from an activity spike to the software behind it.

Read the [complete detection catalog](DETECTIONS.md) for individual signals and thresholds, or explore the [screenshots](../README.md#screenshots).

## Build from source

Use Windows 11 x64, Visual Studio Build Tools with the Windows SDK, Rust 1.90+ and Node.js 22+:

```powershell
git clone https://github.com/vektort13/RADAR-13.git
cd RADAR-13
npm ci
cargo build --release --locked
npm run docs
npm run package
npm run installer
```

`npm run package` prepares the native payload in `target\dist\RADAR-13-0.1.3`. `npm run installer` creates `target\releases\RADAR-13-0.1.3-setup-x64.exe` and `SHA256SUMS.txt`.

The installer build downloads pinned Inno Setup and WebView2 packages and verifies their SHA-256 hashes and publisher signatures before using them. Downloaded prerequisites are cached locally for later builds. [CONTRIBUTING.md](../CONTRIBUTING.md) lists the development checks.

## Technical reference

<details>
<summary>🇷🇺 Detailed technical reference in Russian</summary>

| Topic | Pages |
|---|---|
| Installation and development | [Installer](src/algorithms/installer.md), [build guide](src/dev/build.md), [contributing](../CONTRIBUTING.md) |
| Architecture and application identity | [Architecture](src/properties/architecture.md), [identity](src/properties/identity.md), [observation states](src/properties/observation-states.md) |
| Event collection | [Clipboard](src/algorithms/clipboard.md), [keyboard](src/algorithms/keyboard.md), [processes](src/algorithms/processes.md), [remote sessions](src/algorithms/remote-access.md), [Windows event reference](src/reference/events.md) |
| Analysis and decisions | [Behavioral risk](src/algorithms/risk.md), [correlation](src/algorithms/correlation.md), [rules](src/algorithms/policy.md), [prompts](src/algorithms/prompts.md), [notifications](src/algorithms/notifications.md) |
| Network restrictions | [Network filters](src/algorithms/network.md), [port-scan analysis](src/algorithms/port-scan.md) |
| Data and communication | [Journal](src/algorithms/journal.md), [source health](src/algorithms/health.md), [freshness](src/algorithms/freshness.md), [privacy](src/properties/privacy.md), [IPC](src/algorithms/ipc.md), [message format](src/reference/ipc-messages.md) |

Build the local manual with `npm ci` followed by `npm run docs`, then open `docs/site/index.html`.

</details>

Developed by **Vektor T13** · [anti.bot](https://anti.bot) · [antidetect.com](https://antidetect.com) · [detect.expert](https://detect.expert).
