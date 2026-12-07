# Монитор атак для Windows 11 с открытым кодом: что реально обнаружить, что реально заблокировать и как это построить

Короткий ответ: такую программу можно сделать без драйвера: служба SYSTEM читает ETW, системные журналы и опрашивает API, а приложение в трее показывает поп-апы в стиле GlassWire. Кейлоггеры (хуки, опрос клавиш, Raw Input), чтение и запись буфера обмена, удалённый доступ, WMI-закрепление, сканирование портов и короткоживущие процессы так обнаруживаются надёжно. С блокировкой хуже. «Спросить и удержать операцию до ответа пользователя» не выйдет для буфера, скриншотов и клавиатуры без внедрения DLL или драйвера. В первой версии реалистична схема «обнаружить → уведомить → приостановить процесс / отрезать ему сеть через WFP». Захват экрана атрибутируется к процессу хуже всего: документированного ETW-события для него нет.

## TL;DR

- **Архитектура MVP:** служба SYSTEM на ETW и журналах событий плюс UI в трее. Драйвер не нужен. Без драйвера доступны провайдер Microsoft-Windows-Win32k (события 1001/1002/1003 по клавиатуре и 459/460/463 по буферу обмена), Kernel-Process, WMI-Activity, журналы RDP и WFP. Провайдер Microsoft-Windows-Threat-Intelligence требует статуса PPL-AntiMalware и ELAM-драйвера, подписанного Microsoft. Для независимого open source проекта это нереалистично.
- **Обнаружить и заблокировать — разные задачи.** Обнаружение по большинству категорий надёжное. Синхронная блокировка с поп-апом реальна только для сети (WFP) и, частично, для захвата экрана через встроенные настройки приватности Windows (только для WGC). Буфер, клавиатура и GDI-скриншоты блокируются лишь постфактум: приостановка или завершение процесса, отключение сети, снятие хука.
- **Ниша свободна.** Ближайший аналог, SpyShelter, коммерческий и закрытый. Objective-See (OverSight, ReiKey, BlockBlock, LuLu) задаёт эталон открытых «простых защитных утилит», но только для macOS. Открытого HIPS для приватности под Windows 11 (буфер, экран, клавиатура, удалённый доступ, поп-апы в стиле GlassWire) мы не нашли.

## Ключевые выводы

1. **Клавиатура — самая сильная часть детекта.** Win32k ETW сообщает о RegisterRawInputDevices (1001), SetWindowsHookEx (1002) и GetAsyncKeyState (1003) с PID и параметрами. На этом построена защита Elastic Defend: по статье Elastic Security Labs «Protecting your devices from information theft» (май 2024), начиная с версии 8.12 Elastic Defend отслеживает и записывает вызовы типичных для кейлоггеров Windows API («Starting with Elastic Defend 8.12, we have enhanced the detection of keyloggers… by monitoring and recording the calls to representative Windows APIs used by keyloggers»), а поверх этой телеметрии работают правила «GetAsyncKeyState API Call from Suspicious Process» и «…from Unusual Process». Слепая зона одна: RegisterHotKey. По исследованию Elastic Security Labs «Detecting Hotkey-Based Keyloggers», ETW-событий для этих API нет вовсе («we found no evidence that these APIs trigger any ETW events when executed»): в NtUserRegisterHotKey нет вызова EtwTrace*, в отличие от NtUserGetAsyncKeyState.
2. **Буфер обмена атрибутируется к процессу.** В дампе манифеста Win32k есть ReadClipboard (ID 463, поля CallerPid, OwnerPid, ClipboardSequenceNumber, keyword 0x80000000000) и WriteClipboard (459/460, keyword 0x40000000000). Это позволяет ловить и «тихих накопителей», и клипперы, подменяющие кошельки. Событие проверено по стороннему дампу, а не по документации Microsoft, поэтому его наличие на 24H2/25H2 нужно подтвердить экспериментом.
3. **Скриншоты — самое слабое место.** Источников, связывающих GDI BitBlt, Desktop Duplication или WGC с процессом через ETW, найти не удалось. Остаются три пути: косвенные признаки, внедрение DLL с хуками и встроенный переключатель приватности Windows «Screenshots and screen recording» (graphicsCaptureProgrammatic), который управляет только Windows.Graphics.Capture.
4. **Удалённый доступ детектится очень хорошо**, если объединить журналы RDP, слушающие порты, новые службы, сигнатуры LOLRMM и признаки активной сессии.
5. **Регуляторика 2026 года против драйвера.** 26 марта 2026 года Microsoft объявила (Tech Community, по данным igorslab.de), что с апрельского обновления 2026 года Windows 11 24H2/25H2/26H1 и Windows Server 2025 перестают доверять драйверам из старой программы кросс-подписи. Сначала политика работает в режиме оценки (не менее 100 часов работы и 2–3 перезагрузки, события CodeIntegrity 3089/3091), затем переходит в принудительный режим; для небольшого числа распространённых «репутационных» старых драйверов сохраняется allowlist. Новым драйверам нужен WHCP или attestation через Partner Center с EV-сертификатом. Параллельно Microsoft переводит антивирусы в user mode: в блоге Windows 26 июня 2025 года Дэвид Уэстон анонсировал «Next month, we will deliver a private preview of the Windows endpoint security platform to a set of MVI partners… security products… can run in user mode just as apps do», то есть private preview для партнёров MVI идёт с июля 2025 года. Вывод: драйвер стоит откладывать как можно дольше.

## Детали

### 1. GlassWire как образец UX и логики

**Что перенимать.** У GlassWire три режима фаервола: **Click to block** (всё разрешено, блокировка вручную), **Ask to connect** (поп-ап в правом нижнем углу при первом подключении нового приложения) и **Block all** (аварийная изоляция). Поп-ап предлагает Allow или Block. Новая версия программы считается новым приложением и запрашивается заново.

Набор алертов: First Network Access, System File Monitor, Device List Change, Application Info Change, ARP Spoofing, Proxy Monitor, DNS Changes, Internet Access Changes, Suspicious Hosts, Network Scanner (новое устройство в сети), Wi-Fi Evil Twin, RDP Connection Detection, VirusTotal, Security Setting Changes, «While You Were Away». Монитор камеры и микрофона платный и фиксирует доступ только у приложений, выходящих в сеть.

**Что критикуют пользователи:** одни пишут, что первое соединение разрывается, пока пользователь думает, другие — что трафик идёт до нажатия Deny; представитель GlassWire утверждает, что новые соединения блокируются по умолчанию. Значит, поведение «во время ожидания ответа» нужно явно задать и показать в UI. Также жаловались на поп-апы не поверх окон (исправлено в 2.3.449) и на неубираемый баннер режима Block all.

**Перенос на наш продукт:**
- поп-ап «кто → что → риск» с кнопками **Разрешить (один раз) / Разрешить всегда / Запретить**;
- вкладка правил: строка — субъект, столбцы — возможности (Сеть, Буфер-чтение, Буфер-запись, Скриншот, Клавиатура, Удалённый доступ, Камера/Мик, Автозапуск); каждая ячейка — «Спросить / Разрешено / Запрещено»;
- режимы: «Обучение» (тихо копить), «Спрашивать», «Строгий».

### 2. Буфер обмена

**Способы чтения:** OpenClipboard/GetClipboardData; подписка AddClipboardFormatListener (WM_CLIPBOARDUPDATE) или устаревшая SetClipboardViewer (WM_DRAWCLIPBOARD); опрос GetClipboardSequenceNumber (так делает RAT PHANTOMPULSE, разобранный Elastic); OleGetClipboard и WinRT Clipboard, которые доходят до тех же вызовов win32k; утилиты clip.exe и Get-Clipboard (видны по созданию процессов и PowerShell 4104).

**Атрибуция:**
- **Основной источник — Microsoft-Windows-Win32k {8C416C79-D49B-4F01-A467-E56D3AA8234C}.** ReadClipboard (463) содержит CallerPid и OwnerPid с временем создания процессов (защита от повторного использования PID) и ClipboardSequenceNumber. WriteClipboard (459/460) содержит Pid. Это даёт пары «кто положил → кто прочитал». Так ловится и ClickFix: браузер пишет в буфер, через секунды explorer или powershell читает.
- **Не подтверждено.** В одном посте на X утверждается, что на сборке 26200.9974 есть провайдер Microsoft-Windows-Kernel-Clipboard с событиями 705 (запись) и 706 (чтение). Считать гипотезой и проверять `logman query providers`.
- **Прецедент Microsoft.** Новый DefenderSessionHelper.exe пишет в локальное ETW-событие полный текст копирования из браузера. Телеметрия буфера приватностно чувствительна, поэтому наш инструмент **не должен хранить содержимое буфера**, только метаданные.

**Блокировка.** Синхронно запретить чтение конкретному процессу без внедрения DLL (хук на GetClipboardData/OpenClipboard) или драйвера нельзя, а user-mode хуки обходятся прямыми syscall’ами (NtUserGetClipboardData). Политика для v1: поп-ап после первого ReadClipboard от неизвестного фонового процесса без окна → «Запретить» = NtSuspendProcess, блокировка сети через WFP, правило. **Клипперы** выдают частые WriteClipboard от фонового процесса сразу после копирования пользователем, особенно если содержимое похоже на адрес кошелька.

Встроенных уведомлений о чтении буфера (как в iOS/Android) в Windows 11 не найдено.

### 3. Скриншоты и захват экрана

**Способы:** GDI (GetDC(NULL), CreateDC("DISPLAY"), BitBlt, PrintWindow, .NET CopyFromScreen); DXGI Desktop Duplication; Windows.Graphics.Capture (WGC); Magnification API; PrintScreen/Win+Shift+S и Game Bar; Recall; виртуальные дисплеи (indirect display drivers); RDP.

**Атрибуция — честно:** подтверждённого ETW-события «процесс X снял экран» не найдено ни в Win32k, ни в DxgKrnl, ни в DXGI. Косвенные сигналы: загрузка gdi32/d3d11/dxgi/Windows.Graphics.Capture.dll фоновым процессом без окон; создание PNG/JPG/BMP во временных папках; эмуляция VK_SNAPSHOT через SendInput. Точная атрибуция требует внедрения DLL с хуками на BitBlt, PrintWindow, IDXGIOutputDuplication, CreateCaptureItemForMonitor, но это обходится прямыми syscall’ами и делает инструмент похожим на малварь. Хуки win32k в ядре невозможны из-за PatchGuard.

**Блокировка:**
- **WGC:** встроенный «Screenshots and screen recording» (ConsentStore\graphicsCaptureProgrammatic и graphicsCaptureWithoutBorder; политики LetAppsAccessGraphicsCaptureProgrammatic и …WithoutBorder) — настоящая превентивная блокировка, но только для WGC и по Package Family Name. Для непакетированных программ пер-приложенческого переключателя нет.
- **Insider-сборка 26340.9233 (август 2026)** добавила пер-приложенческие разрешения для десктопных программ только на камеру, микрофон и геолокацию, без захвата экрана (источник вторичный).
- **SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)** защищает только собственные окна вызывающего процесса. Свои окна UI стоит так пометить.
- Для нашего поп-апа реалистичен «детект с задержкой»: подозрение → поп-ап → приостановить или завершить процесс и отрезать сеть.

### 4. Кейлоггеры

**Техники:** опрос GetAsyncKeyState/GetKeyState/GetKeyboardState; SetWindowsHookEx (WH_KEYBOARD_LL = 13, WH_KEYBOARD, WH_GETMESSAGE); Raw Input с RIDEV_INPUTSINK; DirectInput; RegisterHotKey; IME/TSF, UI Automation; фильтр-драйверы kbdclass, HID/USB; form grabbing; аппаратные кейлоггеры (программно не детектятся, кроме смены HID-устройства).

**Источник — Win32k ETW** (по Elastic Security Labs и утилите ETW_Win32kAPIMonitor):

| Событие | ID | Ключевые поля |
|---|---|---|
| RegisterRawInputDevices | 1001 | UsagePage, Usage, Flags, cWindows, cVisWindows, ThreadStartAddress… |
| SetWindowsHookEx | 1002 | FilterType (13 = WH_KEYBOARD_LL), pstrLib, pfnFilterProc, ReturnValue |
| GetAsyncKeyState | 1003 | MsSinceLastKeyEvent, BackgroundCallCount |

В манифесте Win32k есть keyword AuditApiCalls = 0x400. Связь событий 1001–1003 с ним вероятна, но не подтверждена.

**Эвристики:** правила Elastic «GetAsyncKeyState API Call from Suspicious/Unusual Process»; для Raw Input — фоновый недоверенный процесс, зарегистрировавший клавиатуру (UsagePage 1, Usage 6) с INPUTSINK при cVisWindows = 0. **Для RegisterHotKey ETW-событий нет**: Elastic Security Labs пишет «we found no evidence that these APIs trigger any ETW events when executed», поэтому для него остаются только эвристики.

**Ложные срабатывания:** доверенные издатели (Microsoft, PowerToys, AutoHotkey, Punto Switcher, менеджеры паролей, игровые оверлеи) → «Разрешено» по подписи. Повышающие факторы: нет окна, неподписан, путь в %TEMP%/%APPDATA%, свежий файл, сетевые соединения.

**Блокировка:** снять чужой хук извне штатно нельзя (UnhookWindowsHookEx работает только у владельца). Остаются приостановка, завершение, отключение сети. Фильтр-драйверы клавиатуры — сравнивать UpperFilters класса {4D36E96B-E325-11CE-BFC1-08002BE10318} с базовой линией.

### 5. Удалённый доступ — «самый мощный детект»

Детект делится на три уровня: **«возможен» → «настроен/слушает» → «идёт прямо сейчас»**. В UI — отдельная карточка «Удалённый доступ» со светофором.

**RDP и штатные средства:**
- Реестр: `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections`, `...\WinStations\RDP-Tcp\PortNumber` (смена 3389), политика Shadow, служба TermService.
- События: Security 4624 LogonType 10, 4778/4779; TerminalServices-RemoteConnectionManager/Operational 1149; TerminalServices-LocalSessionManager/Operational 21/22/24/25.
- WTSEnumerateSessions и WTSRegisterSessionNotification — текущий статус.
- Прочее: Quick Assist, msra.exe, WinRM 5985/5986 (wsmprovhost.exe), OpenSSH sshd (порт 22), удалённый WMI (WmiPrvSE как родитель), PsExec (PSEXESVC, события 7045/4697), RemoteRegistry, Dev Tunnels (devtunnel.exe, code tunnel).

**Сторонние RMM:** источник сигнатур — **LOLRMM** (lolrmm.io; JSON/CSV API `lolrmm.io/api/rmm_tools.json`, Sigma-правила в magicsword-io/LOLRMM) с именами процессов, доменами и портами для AnyDesk, Atera, ScreenConnect, Splashtop, TeamViewer, Quick Assist, SimpleHelp, Tailscale, RemotePC и десятков других. Сверять имя, путь, издателя и DNS-запросы процесса.

**«Идёт прямо сейчас»:** активная RDP-сессия (WTS); у RMM-процесса установленное соединение с ненулевым трафиком; ввод через SendInput при неактивном физическом вводе (эвристика, требует проверки); новый виртуальный дисплей.

**Подготовка к доступу:** новые слушающие порты (GetExtendedTcpTable/GetExtendedUdpTable с PID; ETW Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}); новые службы (7045, 4697); изменения правил брандмауэра; новые учётки и группы (4720, 4732); UPnP-проброс на роутере; исходящие reverse shell (cmd/powershell с сетью); туннели ngrok, cloudflared, tailscale, zerotier.

### 6. Сеть: сканирование портов, локальные протоколы, отложенная эксфильтрация

**Источники без драйвера:** аудит WFP: `auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:enable /failure:enable` даёт 5152/5153, «Filtering Platform Connection» — 5154–5159. В Windows 11 у 5152/5157 добавлены поля Filter Origin и Interface Index. Microsoft прямо отмечает, что отбросы stealth-фильтров обычно служат защите от сканирования портов. Объём событий Microsoft оценивает как High/Very High, поэтому лучше подписываться программно через FwpmNetEventSubscribe и агрегировать в памяти.

**Алгоритм:** скользящее окно по источнику — N уникальных портов за T секунд (стартово ≥15 портов за 60 с, требует калибровки) или M уникальных адресов ЛС (sweep); TRW (threshold random walk) по доле неудачных соединений; белый список роутера, принтеров, NAS. Различать SYN/FIN/Xmas/NULL без захвата пакетов нельзя, для v1 достаточно «кто-то перебирает порты».

**Захват пакетов и лицензии:** по условиям на npcap.com бесплатный Npcap «may be used (but not externally redistributed) on up to 5 systems»; исключение — неограниченное число систем, если он используется только с Nmap, Wireshark и/или Microsoft Defender for Identity. Внешнее распространение запрещено, поэтому для open source дистрибутива Npcap не подходит. WinDivert — LGPLv3 или GPLv2, поставлять можно, но это WFP-драйвер со своей подписью. Без драйвера — pktmon / Microsoft-Windows-NDIS-PacketCapture, но без контекста процесса.

**Локальные протоколы обнаружения:**

| Протокол | Порт | Кто обычно на ПК | Риск |
|---|---|---|---|
| mDNS | UDP 5353 | Dnscache, Chrome/Edge (Cast), Spotify | утечка имени и сервисов, отравление |
| LLMNR | UDP 5355 | Dnscache | отравление (Responder), кража NTLM-хэшей |
| NetBIOS-NS | UDP 137 | NetBT | то же |
| SSDP/UPnP | UDP 1900 | SSDPSRV, браузеры | атаки на UPnP, проброс портов |
| WS-Discovery | UDP 3702 | FDResPub, fdPHost | раскрытие устройства |
| Google Cast | TCP 8008/8009, `_googlecast._tcp` | Chrome/Edge | обнаружение и управление трансляцией |

Детект: частые входящие mDNS/SSDP/LLMNR-запросы от одного источника; ответы на LLMNR/NBNS от неожиданных хостов (признак Responder). В UI — кнопка «отключить LLMNR и NetBIOS» с объяснением.

**ARP/шлюз/DNS:** GetIpNetTable2 и NotifyIpInterfaceChange (смена MAC шлюза, один MAC у нескольких IP), смена DNS и прокси, hosts, новые корневые сертификаты — аналог алертов GlassWire.

**Отложенная эксфильтрация — модель корреляции:**
- «досье» процесса: первый запуск, первое сетевое соединение (Kernel-Network/TCPIP, аудит 5156), флаги чувствительных действий (ReadClipboard, хуки, Raw Input, подозрение на захват экрана, доступ к профилям браузеров);
- `Risk = База(подпись, путь, возраст файла) + Σ(чувствительные действия × вес) + Бонус(«долго молчал → впервые вышел в сеть после сбора данных») + Бонус(RMM/туннель/неизвестный домен)`;
- первый выход в сеть накопившего данные процесса нужно **синхронно** держать WFP-фильтром и спрашивать пользователя. Это единственное место, где «удержать до ответа» полностью реалистично.

### 7. Прячущиеся и короткоживущие процессы

**Прячущиеся от диспетчера задач.** Майнер Norman (Varonis) прекращает майнинг при появлении Taskmgr и повторно внедряется после его закрытия. Троян, описанный BleepingComputer, опрашивает список процессов и прибивает майнер при запуске Taskmgr.exe, ProcessHacker.exe, procexp.exe, procmon.exe, anvir.exe или игр.

**Детект:** по Kernel-Process фиксировать запуск «инструментов наблюдения» и в окне 0–10 с проверять завершение или приостановку процессов и резкое падение CPU/GPU у процесса X. Служба может сама запускать «приманку» (процесс с именем taskmgr.exe без окна) и смотреть на реакцию — сильный, но требующий аккуратной проверки сигнал. Плюс отслеживать перезапуск после закрытия диспетчера (watchdog).

**Короткоживущие процессы:** Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}, события ProcessStart/ProcessStop (1/2) ловят сколь угодно короткие процессы с PID, PPID, образом и сессией. Командную строку дополнять из 4688 или PEB. WMI Win32_ProcessStartTrace не подходит (опрос, потери). Sysmon (1/3/7/8/10/11/13/22) — эталон схемы событий.

**Признаки «без ведома пользователя»:** нет видимого окна; родитель — svchost (Schedule), WmiPrvSE, wscript/cscript/mshta, Office; путь в %TEMP%/%APPDATA%/%ProgramData%; LOLBins с подозрительными аргументами (`powershell -enc`, `-w hidden`, mshta, rundll32, regsvr32 /i:http, certutil -urlcache, bitsadmin).

**Руткиты:** cross-view — сравнивать ETW-историю (нет ProcessStop), NtQuerySystemInformation, перебор PID через OpenProcess и владельцев окон. Расхождение — красный флаг. DKOM в ядре из user mode надёжно не увидеть.

### 8. WMI (трактовка «VMI»)

«VMI» почти наверняка означает WMI. Другая трактовка — Virtual Machine Introspection (анализ гостевой ОС гипервизором) — для домашнего инструмента неприменима.

- **Microsoft-Windows-WMI-Activity/Operational** ({1418EF04-B0B4-4623-BF7E-D74AB47BBDAA}), включён по умолчанию: 5861 — создана постоянная подписка (binding фильтра и консьюмера, с WQL-запросом), главный индикатор закрепления; 5859 — ESS-активность; 5857 — загрузка провайдера (например scrcons.exe для ActiveScriptEventConsumer); 5858 — ошибки.
- Sysmon 19/20/21 видят только root\subscription, а 5861 ловит и namespace root. Собственный опрос `__EventFilter`, `__EventConsumer` (CommandLineEventConsumer, ActiveScriptEventConsumer), `__FilterToConsumerBinding` — по обоим namespace.
- Постоянные подписки выполняются от SYSTEM, поэтому любой новый binding заслуживает поп-апа. Удалённое выполнение видно по дочерним процессам WmiPrvSE.exe и запускам mofcomp.exe.

### 9. Что ещё добавить (приоритизация)

| Детект | Телеметрия | Сложность | Ценность |
|---|---|---|---|
| Камера/микрофон: кто и когда | `CapabilityAccessManager\ConsentStore\webcam\…\LastUsedTimeStart/Stop` + RegNotifyChangeKeyValue | низкая | очень высокая |
| Точки автозапуска (Run, задачи, службы, IFEO, Winlogon, COM, WMI) | реестр + 4698/7045 + опрос | средняя | очень высокая |
| Инфостилеры: Login Data, Cookies, Local State, кошельки, Telegram tdata | ETW Kernel-File с фильтром по путям; без минифильтра нет блокировки | средняя | очень высокая |
| Клиппер | Win32k WriteClipboard | низкая | высокая |
| Defender (отключение, исключения), очистка журналов | Defender/Operational 5001/5007; Security 1102, System 104 | низкая | высокая |
| hosts/DNS/прокси/корневые сертификаты | реестр и файл | низкая | высокая |
| PowerShell -enc, AMSI | 4104, командная строка | низкая | высокая |
| BYOVD | 7045 для kernel-служб, ImageLoad + сверка с loldrivers.io | средняя | высокая |
| Шифровальщик | массовые переименования (Kernel-File), vssadmin delete shadows, canary-файлы | средняя | высокая |
| BadUSB | PnP-события, новый HID-клавиатурный интерфейс → поп-ап | низкая | средняя |
| DNS по процессам | Microsoft-Windows-DNS-Client {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}, событие 3008 | низкая | высокая |
| LSASS, инъекции | ETW-TI недоступен; Sysmon 8/10 как опция | высокая | средняя |
| AI-агенты и автоматизация браузера | слушающий порт `--remote-debugging-port` (9222), командная строка | низкая | растущая |

### 10. Архитектура и стек

**Варианты:**
- **(а) Только user mode (рекомендовано для MVP).** Служба SYSTEM: ETW (Win32k, Kernel-Process, Kernel-Network, DNS-Client, WMI-Activity, Kernel-File), журналы (EvtSubscribe), WFP (FwpmNetEventSubscribe и фильтры блокировки по App ID), опрос API.
- **(б) + внедрение DLL.** Атрибуция скриншотов и синхронный запрет, но ложные срабатывания антивирусов, конфликты с античитами, обход syscall’ами. Только опциональный «экспертный модуль».
- **(в) Собственный драйвер** (PsSetCreateProcessNotifyRoutineEx, ObRegisterCallbacks, минифильтр, WFP callout, CmRegisterCallbackEx). Настоящая превентивная блокировка, но с апрельского обновления 2026 года нужна подпись WHCP через Hardware Dev Center с EV-сертификатом; attestation Microsoft позиционирует как сценарий тестирования; обязательна совместимость с HVCI. Плюс стратегический риск: Microsoft выводит защитные продукты из ядра.
- **(г) Готовые компоненты.** Sysmon как опциональный источник с согласия пользователя; WinDivert (LGPL). Npcap исключён лицензией.

**ETW-TI** (Microsoft-Windows-Threat-Intelligence, {F4E1897C-BB5D-5668-F1D8-040F4D8DD344}) доступен только процессам PPL-AntiMalware. Нужно подать заявку в Microsoft, подписать юридические документы, сделать ELAM-драйвер и получить специальную подпись — для независимого open source проекта практически недоступно. Опубликованные обходы (Sealighter-TI, трюк с флагом SecurityTrace) — исследовательские эксплойты, в продукт их брать нельзя.

**Подпись кода:** **Azure Artifact Signing** (бывший Trusted Signing, GA в январе 2026). По данным DevClass (14 января 2026), тариф Basic стоит ровно $9,99/мес (5000 подписей, 1 профиль), Premium — $99,99/мес (100 000 подписей). На момент GA сервис доступен «only for organizations or individuals in the USA and Canada, or for organizations in the EU or UK», других стран в этом списке нет. Мгновенного доверия SmartScreen не даёт, EV тоже больше не обходит SmartScreen. **Для open source — SignPath Foundation** (бесплатно; упомянут в документации Microsoft), резерв — OV-сертификат (например Certum open source).

**Тамперозащита:**
- служба с DACL, запрещающим PROCESS_TERMINATE не-SYSTEM; recovery-действия SCM; сторожевой поток;
- правила в `%ProgramData%` с записью только для SYSTEM и Administrators;
- named pipe с ACL на SID пользователя, проверка PID клиента (GetNamedPipeClientProcessId) и подписи UI;
- **решения в поп-апе подписываются nonce от службы**, чтобы малварь не нажала «Разрешить» через SendInput; кнопки активируются через 0,5–1 с;
- окно UI с WDA_EXCLUDEFROMCAPTURE; оповещение, если кто-то остановил ETW-сессию службы.

**Стек:**
- **Служба: Rust (ferrisetw, windows-rs) или C++ (krabsetw).** Для C# — Microsoft.Diagnostics.Tracing.TraceEvent. Rust даёт безопасность памяти для привилегированного кода.
- **UI: WinUI 3 (Windows App SDK) на C#** — родной Fluent, Mica, проще всего «как Windows 11». Свои поп-апы — topmost-окна без кражи фокуса; системные toast — запасной канал (их глушит «Не беспокоить»). Альтернатива — Tauri. Electron слишком тяжёл для «вечного» трея.
- **Хранилище:** SQLite (WAL), ротация 30–90 дней; правила в JSON/TOML с версией.
- **Нагрузка:** фильтровать ETW по keywords и event ID (EVENT_FILTER_EVENT_ID), не включать FileIO целиком.

**Модель правил:** субъект (путь + SHA-256 + издатель; служба; MSIX PFN) × возможность (net, clip.read, clip.write, screen, kbd.hook, kbd.poll, kbd.raw, remote, cam, mic, autorun) × решение (ask, allow, allow_always, deny) × срок (once, до перезагрузки, 24 ч, навсегда). Обновление с тем же издателем наследует правила. Предустановленные доверенные: explorer, dwm, csrss, ctfmon, TextInputHost, ScreenClippingHost/SnippingTool, rdpclip (только при активной RDP-сессии), svchost-службы по имени, подписанные «Microsoft Windows».

### 11. Обнаружение против блокировки

| Категория | Обнаружить | Синхронно заблокировать с поп-апом | Постфактум |
|---|---|---|---|
| Буфер (чтение/запись) | да, Win32k 459/460/463 (проверить на 25H2) | только DLL-хук или драйвер, обходится | приостановить, убить, отрезать сеть |
| Скриншоты GDI/DXGI | частично, косвенно | нет (хуки обходимы) | то же |
| Скриншоты WGC | косвенно | да, через ConsentStore/политику, только пакетированные | — |
| Клавиатура | да, 1001/1002/1003; RegisterHotKey нет | нет без драйвера | приостановить, убить, сеть |
| Удалённый доступ | да, очень хорошо | частично: WFP, остановка служб | WTSDisconnectSession, остановить службу |
| Сеть | да | **да, WFP** | — |
| WMI-закрепление | да, 5861 | нет | удалить подписку |
| Автозапуск | да | нет без драйвера | откат изменения |

Компромисс для v1: превентивно блокировать только сеть (WFP, Ask to connect с удержанием) и WGC-захват у пакетированных приложений. Остальное — «обнаружить → поп-ап → приостановить, убить, отрезать сеть, создать правило».

### 12. Аналоги и лицензии

| Продукт | Открытый | Что покрывает | Чего нет |
|---|---|---|---|
| GlassWire | нет | сеть, алерты, RDP, ARP, камера/мик (платно) | буфер, клавиатура, экран |
| SpyShelter | нет | анти-кейлоггер, экран, буфер, вебкамера, звук, HIPS, правила по приложениям, шифрование нажатий | открытость; модули экрана, kernel-кейлоггеров, звука и вебкамеры только в платной версии |
| Sysmon | нет (бесплатен) | процессы, сеть, WMI, DNS | UI, буфер, клавиатура |
| System Informer | да | процессы, хэндлы, сеть | постоянный мониторинг с алертами |
| simplewall / Fort Firewall / TinyWall / Portmaster | да | фаервол WFP | приватность |
| Fibratus, Velociraptor, Wazuh, osquery | да | EDR/телеметрия | потребительский UX |
| Objective-See (LuLu, OverSight, ReiKey, BlockBlock, KnockKnock) | да, LuLu под GPL-3.0 | эталон UX, но macOS | Windows |

**Лицензия проекта: GPL-3.0** (как LuLu и System Informer) защищает от закрытых форков. Если важна интеграция в коммерческие продукты — Apache-2.0. С WinDivert (LGPLv3) совместимы оба варианта.

### 13. UX и дизайн

**Поп-ап:** иконка и имя; издатель с бейджем подписи; путь; родитель; человеческое описание («**Программа X прочитала ваш буфер обмена** — 3-й раз за час, окно не открыто»); шкала риска с причинами; кнопки **Разрешить / Разрешить всегда / Запретить** и «подробнее»; таймаут 60 с → действие по умолчанию из режима (в «Строгом» — запрет); поверх всех окон без кражи фокуса.

**Против усталости от уведомлений:** 7-дневный обучающий режим; группировка повторов; доверие подписям Microsoft; игровой и тихий режим со сводкой «Пока вас не было», как у GlassWire.

**Главное окно:** «Статус» (светофор по категориям), «Лента событий», «Правила» (матрица «программа × возможность»), «Удалённый доступ», «Сеть и устройства ЛС», «Автозапуск». Локализация RU/EN с первого дня, объяснения в стиле Objective-See: коротко и со ссылкой «что делать».

### 14. Дорожная карта

| Этап | Содержание | Оценка (1–2 разработчика) |
|---|---|---|
| MVP (0.x) | служба Rust + WinUI 3 трей; Kernel-Process; Win32k: клавиатура 1001–1003 и буфер 459/460/463; RDP/WTS + LOLRMM; WMI 5861; слушающие порты; поп-апы + правила + SQLite; приостановка/убийство | 3–4 месяца |
| v1 | WFP: Ask to connect с удержанием, блокировка сети процессу; детект сканирования, ARP/DNS/прокси/hosts, LLMNR/mDNS; корреляция «собрал → вышел в сеть»; автозапуск; камера/мик; Defender/журналы; «прячется от Taskmgr»; подпись через SignPath | +4–6 месяцев |
| v2 | опциональный модуль хуков для скриншотов; Sysmon-интеграция; детект инфостилеров по Kernel-File; драйвер только при ресурсах на WHCP; переход на Windows endpoint security platform, если она откроется не только партнёрам MVI | +6–12 месяцев |

**Тестирование:** собственные безвредные имитаторы («опрашивает GetAsyncKeyState», «ставит WH_KEYBOARD_LL», «читает буфер каждые 5 с», «BitBlt экрана», «прячется при Taskmgr»); Atomic Red Team (T1056.001, T1115, T1113, T1546.003, T1021.001, T1219); nmap из соседней ВМ; Responder в изолированной сети; всё в Hyper-V с откатом.

**Доверие:** воспроизводимые сборки, подписанные релизы с SBOM, публичная модель угроз, отсутствие телеметрии у самого инструмента (кроме опциональных обновлений баз LOLRMM/LOLDrivers).

## Сводные таблицы

**(1) Угроза → телеметрия → требования → приоритет**

| Угроза | Техники | Источник | Драйвер/PPL | Детект/блок | Сложность | Приоритет |
|---|---|---|---|---|---|---|
| Кейлоггер | хуки, опрос, Raw Input | Win32k 1001–1003 | нет | Д / постфактум | низкая | P0 |
| Сбор буфера, клиппер | Read/WriteClipboard | Win32k 463/459/460 | нет | Д / постфактум | низкая | P0 |
| Скриншоты | GDI, DXGI, WGC | косвенно; ConsentStore | хуки для точности | частично / WGC-блок | высокая | P1 |
| Удалённый доступ | RDP, RMM, туннели | журналы TS/Security, WTS, LOLRMM, порты | нет | Д / частично блок | средняя | P0 |
| Скан портов | SYN/UDP/sweep | WFP 5152/5157, FwpmNetEventSubscribe | нет | Д | средняя | P1 |
| mDNS/LLMNR/SSDP | обнаружение, отравление | WFP + сокеты | нет | Д / блок портов | низкая | P1 |
| Скрытие от Taskmgr | опрос процессов | Kernel-Process + счётчики | нет | Д | средняя | P1 |
| Короткие процессы | LOLBins | Kernel-Process + 4688 | нет | Д | низкая | P0 |
| WMI-закрепление | подписки | WMI-Activity 5861 | нет | Д / удаление | низкая | P0 |
| Отложенная эксфильтрация | сбор → сеть | корреляция + WFP | нет | Д / **блок** | средняя | P0 |
| Инъекции, LSASS | CreateRemoteThread, чтение памяти | ETW-TI (недоступен), Sysmon 8/10 | PPL/драйвер | ограниченно | высокая | P2 |

**(2) Архитектуры:** (а) user mode + ETW — минимальный риск, быстрый старт, блокировка только сети, рекомендовано. (б) + DLL-инъекция — лучше атрибуция экрана, но ложные срабатывания AV, хрупкость, обходимость. (в) + драйвер — превентивная блокировка, но WHCP/EV, риск BSOD, противоречит курсу Microsoft. (г) + Sysmon/WinDivert — дешёвая дополнительная телеметрия, зависимость от сторонних установок.

**(3) Аналоги:** см. таблицу в разделе 12. Уникальная ниша: открытый код + приватность (буфер, клавиатура, экран) + удалённый доступ + UX GlassWire.

**(4) Дорожная карта:** см. таблицу в разделе 14.

## Рекомендации

1. Начинать с прототипа «ETW-зонд» за 1–2 недели. На чистых 24H2 и 25H2 проверить наличие и keywords событий Win32k 1001–1003 и 459/460/463, а также существование Microsoft-Windows-Kernel-Clipboard. От результата зависит половина продукта.
2. Сразу делать WFP-уровень сети: это единственная настоящая синхронная блокировка, и она закрывает главный сценарий пользователя — накопил и отправил.
3. Не обещать пользователю «блокировку скриншотов и кейлоггеров». В UI писать честно: «обнаружено → остановлено».
4. Драйвер и инъекции не делать до v2. Подпись через SignPath Foundation.

## Ограничения и оговорки

- ID событий Win32k для буфера (459/460/463) и связь событий 1001–1003 с keyword 0x400 взяты из сторонних дампов манифестов и материалов Elastic, а не из официальной документации. Microsoft может менять недокументированные события между сборками.
- Провайдер Microsoft-Windows-Kernel-Clipboard (705/706) подтверждён только одним постом в соцсети.
- Данные об Insider-сборке 26340.9233 получены из вторичного источника.
- Пороговые значения детекта сканирования и эвристики «без ведома пользователя» — стартовые предположения, их нужно калибровать.
- Сроки и состав Windows endpoint security platform для сторонних (не MVI) разработчиков не объявлены.
- Утверждения форумов о поведении GlassWire противоречивы. Приведены как сигнал для собственного дизайна, а не как факт о текущей версии.
