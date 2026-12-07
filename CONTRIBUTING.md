# Contributing to RADAR-13

<p align="right"><a href="CONTRIBUTING.md"><img src=".github/assets/language-en.svg" alt="English" width="112" height="32"></a> <a href="CONTRIBUTING.ru.md"><img src=".github/assets/language-ru.svg" alt="Русский" width="118" height="32"></a></p>

Bug reports and proposals are welcome in English or Russian in [Issues](https://github.com/vektort13/RADAR-13/issues). For a substantial change, open an issue describing the problem and expected behavior first.

## Set up the project

Use Windows 11 x64, Visual Studio Build Tools with the Windows SDK, Rust 1.90 or later and Node.js 22 or later. See the [build guide](docs/README.md#build-from-source) for the build workflow.

```powershell
npm ci
cargo build --locked
```

For a project-local toolchain, run `node tools/dev/bootstrap-rust.mjs` and `node tools/dev/mirror-crates.mjs`. You can then use `tools\dev\cargo.cmd` in place of `cargo`, including for offline builds with `--offline`.

## Prepare a change

- Keep the change focused on a clear problem.
- Update both interface locales: `ui/js/i18n/ru` and `ui/js/i18n/en`.
- Cover behavior changes with relevant checks and update the corresponding page in `docs/src`.
- Explain every Rust `unsafe` block with a `// SAFETY:` comment.
- Handle malformed events, files and IPC messages without crashing the service.
- When adding a dependency, update the lockfile and `THIRD-PARTY-NOTICES.txt`.

## Run the checks

Run the checks relevant to your change. For the full local suite:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
npm run ui:test
npm run docs:check
```

Windows test scenarios are in [`lab/`](lab). Include commands to reproduce the checks in your pull request. For visual changes, include screenshots of both themes and languages.

Contributions use the project's [GPL-3.0-or-later license](LICENSE).
