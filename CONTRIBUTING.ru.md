# Участие в RADAR-13

[![English](https://img.shields.io/badge/🇬🇧-English-173246?style=for-the-badge)](CONTRIBUTING.md)

Ошибки и предложения принимаются на русском и английском в [Issues](https://github.com/vektort13/RADAR-13/issues). Для крупного изменения сначала опишите задачу и ожидаемое поведение в issue.

## Подготовка проекта

Нужны Windows 11 x64, Visual Studio Build Tools с Windows SDK, Rust 1.90 или новее и Node.js 22 или новее. Подробности — в [руководстве по сборке](docs/src/dev/build.md).

```powershell
npm ci
cargo build --locked
```

Локальный компилятор проекта настраивается командами `node tools/dev/bootstrap-rust.mjs` и `node tools/dev/mirror-crates.mjs`. После этого вместо `cargo` можно использовать `tools\dev\cargo.cmd`, в том числе с `--offline` для сборки без сети.

## Подготовка изменения

- Сохраняйте небольшую и понятную область изменения.
- Обновляйте обе локализации интерфейса: `ui/js/i18n/ru` и `ui/js/i18n/en`.
- Для изменений поведения добавляйте подходящие проверки и обновляйте соответствующую страницу `docs/src`.
- Каждый блок Rust `unsafe` должен содержать обоснование `// SAFETY:`.
- Обрабатывайте некорректные события, файлы и сообщения канала без аварийного завершения службы.
- При добавлении зависимости обновляйте файл фиксации версий и `THIRD-PARTY-NOTICES.txt`.

## Запуск проверок

Запустите проверки, относящиеся к изменению. Полный локальный набор:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
npm run ui:test
npm run docs:check
```

Проверочные сценарии Windows находятся в [`lab/`](lab). В pull request укажите команды для воспроизведения проверок. Для визуальных изменений приложите снимки обеих тем и локализаций.

Изменения распространяются на условиях [GPL-3.0-or-later](LICENSE).
