<p align="center">
  <img src=".github/assets/hero.png" alt="RADAR-13 — local Windows security monitor" width="100%">
</p>

<h1 align="center">RADAR-13</h1>
<p align="center"><strong>Keep Windows activity on your radar.</strong><br>Applications, events and rules — one clear view.</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><img src="https://img.shields.io/github/v/release/vektort13/RADAR-13?style=flat-square&color=70c6e4&label=release" alt="Latest release"></a>
  <a href="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml"><img src="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml/badge.svg" alt="Windows checks"></a>
  <img src="https://img.shields.io/badge/Windows_11-x64-7198db?style=flat-square&logo=windows11&logoColor=white" alt="Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-c49256?style=flat-square" alt="GPL-3.0-or-later"></a>
  <a href="README.md"><img src="https://img.shields.io/badge/languages-RU_%7C_EN-b3b9c9?style=flat-square" alt="Russian and English"></a>
</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><strong>Download for Windows</strong></a> ·
  <a href="docs/src/index.md">Documentation</a> ·
  <a href="https://github.com/vektort13/RADAR-13/issues">Feedback</a> ·
  <a href="README.md">Русский</a>
</p>

RADAR-13 is a free, open-source security monitor for Windows 11. It connects events to the applications behind them, highlights suspicious behavior and helps you manage application network restrictions. A background service collects events; the interface shows who did what and when.

All processing happens on your computer. The journal stores activity metadata: application, time, source and result.

## The essentials, in view

| | Features |
|---|---|
| **◉ Live overview** | Activity charts, an event feed, a timeline and filters by application category. |
| **⌘ Application behavior** | Clipboard access, keyboard hooks, Raw Input and background key-state polling. |
| **↗ Network control** | Application restrictions through Windows Filtering Platform, denied-connection records and analysis of inbound drops. |
| **▦ Organized applications** | System components, installed apps, services, portable apps and drivers, each with a color, icon and filter. |
| **⌕ Application details** | File path, MD5 and SHA-256, execution account, digital signature and a separate behavioral risk score. |
| **⇄ Remote sessions** | Windows remote-session history and related events. |
| **◇ Protection and integrity** | Restricted access to processes and the service channel, Windows process mitigations and a hash-chained journal. |
| **♪ Meaningful alerts** | Sound for suspicious events and important prompts, with mute and sound preview in Settings. |

## Two looks. One radar.

<table>
  <tr>
    <td width="50%"><a href=".github/assets/overview-space.png"><img src=".github/assets/overview-space.png" alt="RADAR-13 overview in the Space theme"></a><br><strong>Space</strong> · deep blue, cool light and red accents</td>
    <td width="50%"><a href=".github/assets/overview-light.png"><img src=".github/assets/overview-light.png" alt="RADAR-13 overview in the Light theme"></a><br><strong>Light</strong> · a clean canvas and calm typography</td>
  </tr>
</table>

Russian and English, compact density, smooth transitions and an animation setting. The interface has been checked at 125%, 150% and 200% scaling.

<p align="center"><a href=".github/assets/apps.png"><img src=".github/assets/apps.png" alt="Application groups, search and identity details in RADAR-13" width="100%"></a></p>

## Install

**Windows 11 x64, version 24H2 or later.** The installer and interface request administrator privileges. The `RADAR13` service runs as `LocalSystem`; the elevated interface starts when an administrator signs in.

1. Download [RADAR-13-0.1.0-windows-x64.zip](https://github.com/vektort13/RADAR-13/releases/download/v0.1.0/RADAR-13-0.1.0-windows-x64.zip).
2. Extract the whole archive. Keep `radar13-setup.exe`, `payload.sha256` and the `payload` directory together.
3. Open PowerShell in the extracted directory and run:

```powershell
.\radar13-setup.exe install --dry-run
.\radar13-setup.exe install
.\radar13-setup.exe status
```

The first command previews the installation plan. Programs are installed in `C:\Program Files\RADAR-13`; data is stored in `%ProgramData%\RADAR-13`. Open the interface from the system tray.

To update, run `install` from the new package. Your journal and rules are retained. To uninstall:

```powershell
.\radar13-setup.exe uninstall
```

## Build from source

You need Windows 11 x64, Visual Studio Build Tools with the Windows SDK, Rust 1.90+ and Node.js 22+. The interface uses WebView2 Runtime.

```powershell
git clone https://github.com/vektort13/RADAR-13.git
cd RADAR-13
npm ci
cargo build --release --locked
cargo test --workspace --locked
npm run ui:test
npm run docs
npm run package
```

The package is written to `target\dist\RADAR-13-0.1.0\`. Packaging uses the configured `tools\dev\cargo.cmd` wrapper or standard `cargo` from PATH. See the [build guide](docs/src/dev/build.md) for local toolchain setup and offline builds.

## Inside the project

| Directory | Contents |
|---|---|
| [`crates/`](crates) | Rust service, Windows APIs, analytics, rules, journal, WebView2 host and installer. |
| [`ui/`](ui) | JavaScript and CSS interface, themes, translations and tests. |
| [`docs/src/`](docs/src) | Architecture, algorithms, formats and design decisions. |
| [`lab/`](lab) | Test scenarios, manifests and catalogs. |
| [`tools/`](tools) | Build, packaging, screenshots and interface checks. |

Report bugs and suggest features in [Issues](https://github.com/vektort13/RADAR-13/issues). Read [CONTRIBUTING.md](CONTRIBUTING.md) to work on the code.

---

<p align="center">
  Developed by <strong>Vektor T13</strong><br>
  <a href="https://anti.bot">anti.bot</a> · <a href="https://antidetect.com">antidetect.com</a> · <a href="https://detect.expert">detect.expert</a>
</p>

<p align="center">Free software under <a href="LICENSE">GPL-3.0-or-later</a> · <a href="THIRD-PARTY-NOTICES.txt">Third-party notices</a></p>
