# Участие в RADAR-13 / Contributing

Ошибки и предложения принимаются на русском и английском в [Issues](https://github.com/vektort13/RADAR-13/issues). Для крупного изменения сначала опишите задачу и ожидаемое поведение в issue.

Bug reports and proposals are welcome in Russian or English. For a substantial change, open an issue describing the problem and expected behavior first.

## Подготовка / Setup

Windows 11 x64, Visual Studio Build Tools с Windows SDK, Rust 1.90+, Node.js 22+. Подробности: [сборка и запуск](docs/src/dev/build.md).

```powershell
npm ci
cargo build --locked
```

Локальный компилятор проекта настраивается командами `node tools/dev/bootstrap-rust.mjs` и `node tools/dev/mirror-crates.mjs`. После этого вместо `cargo` можно использовать `tools\dev\cargo.cmd`, в том числе с `--offline`.

The project-local toolchain is initialized by those two scripts. Then use `tools\dev\cargo.cmd` in place of `cargo`, including for offline builds.

## Изменения / Changes

- Сохраняйте небольшую и понятную область изменения. / Keep changes focused.
- Обновляйте обе локализации интерфейса: `ui/js/i18n/ru` и `ui/js/i18n/en`. / Update both UI locales.
- Для изменений поведения добавляйте подходящую проверку и обновляйте соответствующую страницу `docs/src`. / Cover behavior changes with relevant checks and documentation.
- Каждый блок Rust `unsafe` должен содержать обоснование `// SAFETY:`. / Explain each `unsafe` block with a `// SAFETY:` comment.
- Обрабатывайте некорректные внешние события, файлы и сообщения канала без аварийного завершения службы. / Handle malformed events, files and IPC messages without crashing the service.
- При добавлении зависимости обновляйте `Cargo.lock` или `package-lock.json` и `THIRD-PARTY-NOTICES.txt`. / Update the lockfile and third-party notices when adding a dependency.

## Проверки / Validation

Запустите проверки, относящиеся к изменению; для полного локального прогона:

Run the checks relevant to your change. A full local pass is:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
npm run ui:test
npm run docs:check
```

Живые лабораторные сценарии описаны в [`lab/`](lab) и [`docs/src/lab/`](docs/src/lab). В pull request укажите выполненные проверки, а для визуальных изменений приложите снимки обеих тем и локализаций.

Live laboratory scenarios are documented in those directories. Include the checks you ran in your pull request. For visual changes, include screenshots of both themes and languages.

Изменения распространяются на условиях [GPL-3.0-or-later](LICENSE). / Contributions use the project's GPL-3.0-or-later license.
