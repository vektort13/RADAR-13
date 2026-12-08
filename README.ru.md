<p align="right">
  <a href="README.md"><img src=".github/assets/language-en.svg" alt="Read in English" width="112" height="32"></a>
  <a href="README.ru.md"><img src=".github/assets/language-ru.svg" alt="Русский" width="118" height="32"></a>
</p>

<p align="center"><img src=".github/assets/hero.png" alt="RADAR-13 от Vektor T13 — монитор безопасности Windows" width="100%"></p>

<h1 align="center">RADAR-13</h1>
<p align="center"><strong>Чувствительные действия. Конкретные программы. Понятная история.</strong><br>Проследите действия. Определите программу. Выберите правило.</p>

<p align="center">
  <a href="https://github.com/vektort13/RADAR-13/releases/latest"><img src="https://img.shields.io/github/v/release/vektort13/RADAR-13?style=flat-square&color=70c6e4&label=release" alt="Последний релиз"></a>
  <a href="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml"><img src="https://github.com/vektort13/RADAR-13/actions/workflows/ci.yml/badge.svg" alt="Проверки Windows"></a>
  <img src="https://img.shields.io/badge/Windows_11-x64-7198db?style=flat-square&logo=windows11&logoColor=white" alt="Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-c49256?style=flat-square" alt="GPL-3.0-or-later"></a>
</p>

<p align="center"><a href="https://github.com/vektort13/RADAR-13/releases/latest"><strong>Скачать для Windows</strong></a> · <a href="#что-обнаруживает-radar-13">Детекты</a> · <a href="#скриншоты">Скриншоты</a> · <a href="docs/src/index.md">Документация</a> · <a href="https://github.com/vektort13/RADAR-13/issues">Обратная связь</a></p>

RADAR-13 — бесплатный монитор безопасности Windows 11 с открытым исходным кодом. Он связывает чувствительные действия программ, изменения защиты Windows и поведенческие находки с исполняемым файлом и временем события.

Обработка идёт локально; программы, события и решения сохраняются в истории с поиском.

<p align="center"><a href=".github/assets/overview-space.png"><img src=".github/assets/overview-space.png" alt="RADAR-13 в теме Космос: график активности, группы программ и события безопасности" width="100%"></a></p>

## Почему это важно

Скопированный платёжный адрес меняется. Сайт просит вставить команду в терминал. Незнакомое фоновое приложение использует клавиатурные API. RADAR-13 собирает программы, время и связанные события вместе: можно изучить последовательность и управлять сетевым доступом программы.

| Ваш вопрос | Что покажет RADAR-13 |
|---|---|
| **Кто обращался к буферу?** | Чтения, записи, подозрение на подмену и последовательности «браузер → оболочка». |
| **Почему программа использует клавиатурный ввод?** | Вид хука, регистрацию Raw Input, фоновый опрос и данные исполняемого файла. |
| **Что произошло дальше?** | Связанные действия, заблокированные соединения, историю процессов и удалённые сеансы. |
| **Что изменилось в Windows?** | Параметры защиты, автозапуск, административный доступ, драйверы и действия, связанные с восстановлением. |

## Что обнаруживает RADAR-13

<table>
  <tr>
    <td width="50%"><img src=".github/assets/feature-clipboard.svg" alt="" width="40" height="40"><br><strong>Буфер обмена</strong><br>Чтение и запись, повторные обращения, подозрение на подмену и последовательности «браузер → оболочка», характерные для ClickFix.</td>
    <td width="50%"><img src=".github/assets/feature-keyboard.svg" alt="" width="40" height="40"><br><strong>Механизмы клавиатуры</strong><br>Клавиатурные хуки, Raw Input активного окна и фона, интенсивный опрос состояния клавиш.</td>
  </tr>
  <tr>
    <td width="50%"><img src=".github/assets/feature-network.svg" alt="" width="40" height="40"><br><strong>Сетевые сигналы</strong><br>Заблокированные попытки программ, разрывы по ограничению, быстрый и накопленный перебор портов, сводки входящих отказов.</td>
    <td width="50%"><img src=".github/assets/feature-remote.svg" alt="" width="40" height="40"><br><strong>Сеансы и процессы</strong><br>Удалённые сеансы Windows, изменения подключений, запуск и завершение процессов, контекст родителя и создателя.</td>
  </tr>
  <tr>
    <td width="50%"><img src=".github/assets/feature-identity.svg" alt="" width="40" height="40"><br><strong>Идентификация файла</strong><br>MD5, SHA-256, подпись, издатель, пользователь запуска, службы и драйверы; применение правил к изменённому файлу.</td>
    <td width="50%"><img src=".github/assets/feature-history.svg" alt="" width="40" height="40"><br><strong>Целостность наблюдения</strong><br>Источники и самопроверки, потери событий, перерывы наблюдения, ошибки цепочки журнала и аномалии времени.</td>
  </tr>
</table>

### Семь направлений безопасности ОС

| Направление | Находки |
|---|---|
| **Защита ОС** | Изменения Defender и брандмауэра, средства защиты платформы, широкие исключения, политика аудита и очистка журналов. |
| **Автозапуск и закрепление** | Run/RunOnce, папки автозагрузки, службы, задания планировщика и постоянные подписки WMI. |
| **Учётные записи и удалённый доступ** | Состав административных групп и удалённая аутентификация с контекстом новой учётной записи или ошибок входа. |
| **Драйверы** | Список зарегистрированных драйверов, события загрузки Sysmon и точные совпадения со встроенным подмножеством из 542 индикаторов Authenticode SHA-256 полных образов из политики уязвимых драйверов Microsoft. |
| **Доступ к учётным данным** | Чувствительные права к проверенному LSASS из выборок дескрипторов и доступной телеметрии событий. |
| **Цепочки запуска** | Запуск интерпретаторов из браузера или офисной программы с признаками загрузки и исполнения; сообщения о подмене образа процесса. |
| **Файлы и восстановление** | Команды отключения восстановления и серии изменений файлов с повышением внимания при связанном разрушительном поведении. |

Эти детекторы наблюдают и уведомляют. Вкладка **Windows** показывает актуальные проверки средств защиты, неизвестные состояния и возраст проверки. Связанные находки объединяются в инцидент с уведомлением при усилении. Исключение уведомлений на 24 часа относится к одному файлу и действию с проверкой SHA-256 и пути; события продолжают записываться в историю.

**[Полный каталог детектов →](docs/DETECTIONS.ru.md)** Отдельные сигналы, поведенческие закономерности, область наблюдения, пороги и источники событий.

## Для повседневной работы и расследований

- **Личная приватность:** найдите приложения, которые обращаются к буферу и API ввода во время работы.
- **Расследование инцидента:** проследите находку через исполняемый файл, контекст процесса и историю событий.
- **Тестирование программ:** изучите наблюдаемые вызовы API и действие сетевых правил.
- **Контроль системы:** изучите службы, драйверы, удалённые сеансы и входящие обращения в одном интерфейсе.

Программы, правила и графики используют шесть цветных групп: системные компоненты, установленные программы, службы, portable, драйверы и прочие. Нативная служба на Rust работает в фоне; интерфейс открывается из трея.

## Скриншоты

<table>
  <tr>
    <td width="50%"><a href="docs/screenshots/windows-protection.png"><img src="docs/screenshots/windows-protection.png" alt="Состояние защиты Windows с актуальными, отключёнными и неизвестными параметрами"></a><br><strong>Проверьте защиту Windows</strong><br>Текущее состояние, возраст проверки и переход к безопасности Windows.</td>
    <td width="50%"><a href="docs/screenshots/security-history.png"><img src="docs/screenshots/security-history.png" alt="История безопасности Windows с фильтрами направлений и исходными метаданными событий"></a><br><strong>Изучите изменения ОС</strong><br>Направления защиты, сведения о событии и исходные факты.</td>
  </tr>
  <tr>
    <td width="50%"><a href=".github/assets/history.png"><img src=".github/assets/history.png" alt="История событий с фильтрами и поведенческими находками"></a><br><strong>Проследите находку</strong><br>Поиск активности и изучение связанных событий.</td>
    <td width="50%"><a href=".github/assets/app-details.png"><img src=".github/assets/app-details.png" alt="Сведения о программе с хешами, учётной записью и подписью"></a><br><strong>Узнайте исполняемый файл</strong><br>Путь, хеши, пользователь и подпись.</td>
  </tr>
  <tr>
    <td><a href=".github/assets/port-scans.png"><img src=".github/assets/port-scans.png" alt="Входящие сетевые события и находки сканирования портов"></a><br><strong>Увидьте входящее сканирование</strong><br>Находки перебора портов и компактные сводки отказов.</td>
    <td><a href=".github/assets/apps.png"><img src=".github/assets/apps.png" alt="Список программ с цветными группами и фильтрами"></a><br><strong>Выделите нужные программы</strong><br>Общие категории, фильтры и правила приложений.</td>
  </tr>
</table>

<p align="center"><a href=".github/assets/popup.png"><img src=".github/assets/popup.png" alt="Компактное уведомление с тремя решениями в один ряд и кнопкой подробностей" width="600"></a><br><strong>Решение с первого взгляда</strong> · один вопрос, варианты в строку, подробности по кнопке.</p>

<details>
<summary><strong>Внутри находки · темы и оформление</strong></summary>

<p><a href=".github/assets/detection-detail.png"><img src=".github/assets/detection-detail.png" alt="Находка подмены буфера с процессом, временем и основанием" width="100%"></a><br><strong>Изучите основание</strong> · событие и последовательность за находкой подмены буфера.</p>

<table>
  <tr>
    <td width="50%"><a href=".github/assets/overview-light.png"><img src=".github/assets/overview-light.png" alt="Обзор в светлой теме"></a><br><strong>Светлая тема</strong> · ясное дневное оформление.</td>
    <td width="50%"><a href=".github/assets/settings-space.png"><img src=".github/assets/settings-space.png" alt="Настройки темы, языка и анимаций"></a><br><strong>Ваше рабочее пространство</strong> · темы, язык, плотность и анимации.</td>
  </tr>
</table>

</details>

**Русский и английский · Светлая тема и Космос · Плавные анимации · Звук при угрозах с сохраняемым мьютом.**

## Установка

**Windows 11 x64, версия 24H2 или новее.** Один установщик содержит RADAR-13 и полный Microsoft Edge WebView2 Runtime. Интернет для установки не нужен; WebView2 устанавливается только при его отсутствии.

1. Скачайте [RADAR-13-0.2.0-setup-x64.exe](https://github.com/vektort13/RADAR-13/releases/download/v0.2.0/RADAR-13-0.2.0-setup-x64.exe).
2. Запустите файл и подтвердите запрос прав администратора.
3. Выберите язык и нажмите **Установить**.

<p align="center"><a href=".github/assets/installer.png"><img src=".github/assets/installer.png" alt="Автономный установщик RADAR-13 с тёмным оформлением и радаром" width="720"></a></p>

Откройте RADAR-13 через меню «Пуск» или область уведомлений. Интерфейс работает с правами администратора, служба `RADAR13` — от `LocalSystem`. Программа устанавливается в `C:\Program Files\RADAR-13`, данные — в `%ProgramData%\RADAR-13`.

Для обновления запустите новый установщик: журнал и правила сохранятся. Для удаления откройте **Параметры Windows → Приложения → Установленные приложения** и выберите RADAR-13. Подробности — в [руководстве установщика](docs/src/algorithms/installer.md).

SHA-256 установщика опубликован в [SHA256SUMS.txt](https://github.com/vektort13/RADAR-13/releases/download/v0.2.0/SHA256SUMS.txt).

## Сборка из исходников

Windows 11 x64, Visual Studio Build Tools с Windows SDK, Rust 1.90+ и Node.js 22+.

```powershell
git clone https://github.com/vektort13/RADAR-13.git
cd RADAR-13
npm ci
cargo build --release --locked
npm run docs
npm run package
npm run installer
```

Единый установщик создаётся в `target\releases`. При его сборке загружаются закреплённые версии Inno Setup и WebView2 с проверкой SHA-256 и подписей издателей.

Команды проверок — в [руководстве участника](CONTRIBUTING.ru.md), настройка компилятора — в [руководстве по сборке](docs/src/dev/build.md).

| Каталог | Содержимое |
|---|---|
| [`crates/`](crates) | Служба, Windows API, аналитика, правила, журнал, оболочка WebView2 и установщик на Rust. |
| [`ui/`](ui) | Интерфейс, темы, русский и английский языки и тесты. |
| [`docs/`](docs) | Руководство, каталог детектов и техническая документация. |
| [`lab/`](lab) | Тестовые сценарии, манифесты событий и каталоги. |
| [`tools/`](tools) | Сборка, упаковка и инструменты снимков интерфейса. |

---

<p align="center">Разработано <strong>Vektor T13</strong><br><a href="https://anti.bot">anti.bot</a> · <a href="https://antidetect.com">antidetect.com</a> · <a href="https://detect.expert">detect.expert</a></p>
<p align="center">Свободное ПО под <a href="LICENSE">GPL-3.0-or-later</a> · <a href="THIRD-PARTY-NOTICES.txt">Сторонние компоненты</a></p>
