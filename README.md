<p align="center">
  <img src=".github/assets/hero.png" alt="RADAR-13 — локальный монитор безопасности Windows" width="100%">
</p>

<h1 align="center">RADAR-13</h1>
<p align="center"><strong>Держите активность Windows в поле зрения.</strong><br>Программы, события и правила — на одном радаре.</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><img src="https://img.shields.io/github/v/release/vektort13/RADAR-13?style=flat-square&color=70c6e4&label=release" alt="Последний релиз"></a>
  <a href="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml"><img src="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml/badge.svg" alt="Проверки Windows"></a>
  <img src="https://img.shields.io/badge/Windows_11-x64-7198db?style=flat-square&logo=windows11&logoColor=white" alt="Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-c49256?style=flat-square" alt="GPL-3.0-or-later"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/languages-RU_%7C_EN-b3b9c9?style=flat-square" alt="Русский и английский"></a>
</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><strong>Скачать для Windows</strong></a> ·
  <a href="docs/src/index.md">Документация</a> ·
  <a href="https://github.com/vektort13/RADAR-13/issues">Обратная связь</a> ·
  <a href="README.en.md">English</a>
</p>

RADAR-13 — бесплатный монитор безопасности Windows 11 с открытым исходным кодом. Он связывает события с конкретными программами, выделяет подозрительное поведение и помогает управлять сетевыми ограничениями. Служба собирает события в фоне, а интерфейс показывает главное: кто, что и когда сделал.

Вся обработка происходит на вашем компьютере. Журнал хранит метаданные действий: программу, время, источник и результат.

## Всё важное — перед глазами

| | Возможности |
|---|---|
| **◉ Живая картина** | График активности, лента событий, шкала времени и фильтры по категориям программ. |
| **⌘ Поведение программ** | Обращения к буферу обмена, клавиатурные хуки, Raw Input и фоновый опрос клавиш. |
| **↗ Контроль сети** | Сетевые ограничения приложений через Windows Filtering Platform, журнал отклонённых соединений и анализ входящих отказов. |
| **▦ Порядок в приложениях** | Системные и установленные программы, службы, portable-версии и драйверы — с отдельными цветами, значками и фильтрами. |
| **⌕ Карточка программы** | Путь, MD5 и SHA-256, учётная запись запуска, цифровая подпись и отдельная оценка поведенческого риска. |
| **⇄ Удалённые сеансы** | История удалённых сеансов Windows и связанные события. |
| **◇ Защита и целостность** | Ограничение доступа к процессам и каналу службы, механизмы защиты Windows и журнал с цепочкой хешей. |
| **♪ Сигналы по делу** | Звук при подозрительных событиях и важных запросах; мьют и проверка звука в настройках. |

## Два настроения одного радара

<table>
  <tr>
    <td width="50%"><a href=".github/assets/overview-space.png"><img src=".github/assets/overview-space.png" alt="Обзор RADAR-13 в теме Космос"></a><br><strong>Космос</strong> · глубокий синий, холодный свет, красные акценты</td>
    <td width="50%"><a href=".github/assets/overview-light.png"><img src=".github/assets/overview-light.png" alt="Обзор RADAR-13 в светлой теме"></a><br><strong>Светлая</strong> · чистый фон и спокойная типографика</td>
  </tr>
</table>

Русский и английский интерфейс, компактная плотность, плавные переходы и настройка анимаций. Масштабы 125%, 150% и 200% проверены отдельно.

<p align="center"><a href=".github/assets/apps.png"><img src=".github/assets/apps.png" alt="Группы, поиск и сведения о программах в RADAR-13" width="100%"></a></p>

## Установка

**Windows 11 x64, версия 24H2 или новее.** Установщик и интерфейс запрашивают права администратора. Служба `RADAR13` работает от `LocalSystem`; окно запускается с повышенными правами при входе администратора.

1. Скачайте [RADAR-13-0.1.0-windows-x64.zip](https://github.com/vektort13/RADAR-13/releases/download/v0.1.0/RADAR-13-0.1.0-windows-x64.zip).
2. Распакуйте архив целиком: `radar13-setup.exe`, `payload.sha256` и папка `payload` должны оставаться рядом.
3. Откройте PowerShell в распакованной папке и выполните:

```powershell
.\radar13-setup.exe install --dry-run
.\radar13-setup.exe install
.\radar13-setup.exe status
```

Первый вызов показывает план установки. Программа устанавливается в `C:\Program Files\RADAR-13`, данные — в `%ProgramData%\RADAR-13`. Окно доступно из области уведомлений.

Для обновления запустите `install` из нового пакета: журнал и правила сохраняются. Для удаления:

```powershell
.\radar13-setup.exe uninstall
```

## Сборка из исходников

Нужны Windows 11 x64, Visual Studio Build Tools с Windows SDK, Rust 1.90+ и Node.js 22+. Интерфейс использует WebView2 Runtime.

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

Готовый пакет: `target\dist\RADAR-13-0.1.0\`. Упаковщик использует настроенную обёртку `tools\dev\cargo.cmd` или обычный `cargo` из PATH. Настройка локального компилятора и сборка без сети описаны в [руководстве по сборке](docs/src/dev/build.md).

## Внутри проекта

| Каталог | Содержимое |
|---|---|
| [`crates/`](crates) | Служба, Windows API, аналитика, правила, журнал, оболочка WebView2 и установщик на Rust. |
| [`ui/`](ui) | Интерфейс, темы, локализации и тесты на JavaScript и CSS. |
| [`docs/src/`](docs/src) | Архитектура, алгоритмы, форматы и решения. |
| [`lab/`](lab) | Проверочные сценарии, манифесты и каталоги. |
| [`tools/`](tools) | Сборка, упаковка, снимки и проверки интерфейса. |

Идеи и ошибки — в [Issues](https://github.com/vektort13/RADAR-13/issues). Для изменений кода есть [руководство участника](CONTRIBUTING.md).

---

<p align="center">
  Разработано <strong>Vektor T13</strong><br>
  <a href="https://anti.bot">anti.bot</a> · <a href="https://antidetect.com">antidetect.com</a> · <a href="https://detect.expert">detect.expert</a>
</p>

<p align="center">Свободное ПО под <a href="LICENSE">GPL-3.0-or-later</a> · <a href="THIRD-PARTY-NOTICES.txt">Сторонние компоненты</a></p>
