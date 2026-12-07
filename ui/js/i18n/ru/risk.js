// RADAR-13 · Russian dictionary: reasons of the attention estimate, other
// explanations and the analytics vocabularies. Codes come from
// crates/r13-analytics/src (risk.rs WEIGHTS and ALTERNATIVES, dossier.rs,
// grouping.rs, scan.rs); ui/tests/reasons.test.mjs reads those files and
// fails when a code has no text here. A code this build does not know is
// shown as it is, in monospace.

export default {
  "level.info": "обычное",
  "level.attention": "стоит посмотреть",
  "level.suspicious": "подозрение",

  // ---- who the program is
  "risk.unsigned": "файл не подписан: подпись проверена, её нет",
  "risk.signature_untrusted": "подпись есть, но Windows ей не доверяет",
  "risk.signature_trusted": "файл подписан, подпись проверена",
  "risk.signer_microsoft_windows": "подписан как компонент Windows",
  "risk.signature_unknown": "подпись не проверена — это не то же самое, что «не подписан», и не считается хорошим знаком",
  "risk.temp_path": "запущена из временной папки",
  "risk.user_profile_path": "лежит в профиле пользователя, где файл можно заменить без прав администратора",
  "risk.program_data_path": "лежит в ProgramData",
  "risk.other_path": "лежит вне стандартных папок программ",
  "risk.unknown_path": "расположение файла не определено",
  "risk.program_files_path": "установлена в Program Files",
  "risk.system_path": "лежит в папке Windows",
  "risk.file_age_under_1_day": "файл появился меньше суток назад",
  "risk.file_age_under_7_days": "файл появился меньше недели назад",
  "risk.no_visible_window": "у процесса не было видимых окон",
  "risk.session_zero": "работает в служебном сеансе 0, где окон на рабочем столе нет ни у кого",

  // ---- what it did
  "risk.kbd_hook_low_level": "установила низкоуровневый хук клавиатуры (WH_KEYBOARD_LL): он получает все нажатия в сеансе",
  "risk.kbd_hook_low_level_failed": "запросила низкоуровневый хук клавиатуры — Windows отказала",
  "risk.kbd_hook_journal_record": "установила хук записи ввода (WH_JOURNALRECORD)",
  "risk.kbd_hook_journal_record_failed": "запросила хук записи ввода — Windows отказала (Windows 11 такие хуки не поддерживает)",
  "risk.kbd_hook_keyboard": "установила хук клавиатуры (WH_KEYBOARD)",
  "risk.kbd_hook_keyboard_failed": "запросила хук клавиатуры — Windows отказала",
  "risk.kbd_hook_getmessage": "установила хук очереди сообщений (WH_GETMESSAGE): он видит и нажатия клавиш",
  "risk.kbd_hook_getmessage_failed": "запросила хук очереди сообщений — Windows отказала",
  "risk.kbd_hook_message_filter": "установила хук фильтра сообщений из модуля вне Windows: через него проходят сообщения клавиатуры в программах, куда он загружен",
  "risk.kbd_hook_message_filter_failed": "запросила хук фильтра сообщений из модуля вне Windows — Windows отказала",
  "risk.windows_hook_other": "установила хук, который клавиши не видит; только сведение",
  "risk.raw_input_sink_hidden": "подписалась на клавиатуру в фоне, не имея видимого окна",
  "risk.raw_input_sink_hidden_failed": "запросила клавиатуру в фоне без видимого окна — Windows отказала",
  "risk.raw_input_sink_visible": "подписалась на клавиатуру в фоне",
  "risk.raw_input_sink_visible_failed": "запросила клавиатуру в фоне — Windows отказала",
  "risk.raw_input_foreground": "подписалась на клавиатуру только для своего активного окна",
  "risk.raw_input_foreground_failed": "запросила клавиатуру для своего окна — Windows отказала",
  "risk.raw_input_remove": "отменила подписку Raw Input",
  "risk.raw_input_other_device": "подписка Raw Input не на клавиатуру",
  "risk.key_state_polling": "опрашивала состояние клавиш, пока её окно не было активным",
  "risk.key_state_polling_heavy": "опрос был частым: не меньше 1000 вызовов в одном отчёте",
  "risk.clipboard_read": "запросила данные буфера обмена",
  "risk.clipboard_read_repeated": "читала буфер обмена не меньше трёх раз за последний час",
  "risk.clipboard_read_many_calls": "запросила одно и то же содержимое буфера не меньше 100 раз",
  "risk.clipboard_read_own_data": "прочитала данные, которые положила сама",
  "risk.clipboard_write": "положила данные в буфер обмена",
  "risk.clipboard_write_suspected_rewrite": "буфер изменился после её чтения, и другой записи замечено не было — гипотеза",
  "risk.clipboard_write_render": "дописала обещанные раньше данные по чужому запросу — часть прежнего копирования",
  "risk.clipboard_write_denied": "запись в буфер отклонила Windows; только сведение",
  "risk.net_existing_connection_cut": "ограничение оборвало уже открытое соединение — это не новая попытка",

  // ---- findings about inbound traffic (model v4; the code has a dot)
  "risk.net.scan_lan": "адрес из локальной сети получил отказ на нескольких портах этого компьютера — похоже на перебор портов",
  "risk.net.scan_internet": "перебор портов с адреса из интернета — чаще всего это фоновое сканирование; оценку не повышает",

  // ---- patterns (combinations over time)
  "risk.first_network_after_collection": "сетевая попытка после чтения буфера или клавиатуры",
  "risk.clipboard_to_shell": "командная оболочка прочитала буфер вскоре после того, как в него записал браузер",
  "risk.clipper_suspect": "изменение буфера сразу после чтения",
  "risk.repeated_background_read": "читала буфер обмена не меньше пяти раз за десять минут",
  "risk.mitigation_cap": "по одним косвенным признакам оценка не поднимается выше порога подозрения",

  // ---- other explanations (ALTERNATIVES)
  "alt.hotkey_utility": "утилита горячих клавиш",
  "alt.accessibility_tool": "средство специальных возможностей",
  "alt.game_overlay": "игровой оверлей",
  "alt.keyboard_layout_switcher": "переключатель раскладки",
  "alt.game": "игра",
  "alt.media_keys_handler": "обработчик мультимедийных клавиш",
  "alt.clipboard_manager": "менеджер буфера обмена",
  "alt.password_manager": "менеджер паролей",
  "alt.remote_desktop_client": "программа удалённого доступа синхронизирует буфер",
  "alt.office_app": "офисная программа",
  "alt.any_copy_action": "обычное копирование",
  "alt.update_check": "проверка обновлений",
  "alt.cloud_sync": "синхронизация с облаком",
  "alt.unrelated_network_activity": "сетевая активность, не связанная с чтением",
  "alt.user_pasted_own_command": "вы сами вставили команду в окно оболочки",
  "alt.clipboard_cleared_by_another_program": "буфер очистила другая программа",
  "alt.device_discovery": "принтер, приставка или другой компьютер ищет службы в локальной сети",
  "alt.network_monitoring_tool": "программа учёта или мониторинга сети, например у её администратора",
  "alt.owner_security_scan": "проверка портов, которую намеренно запустил владелец или администратор сети",
  "alt.internet_background_scanning": "фоновое сканирование интернета: исследователи, поисковики и ботнеты перебирают все публичные адреса, не обязательно этот компьютер",

  // ---- pattern names (dossier.rs Pattern)
  "pattern.first_network_after_collection": "сбор, затем первый выход в сеть",
  "pattern.clipboard_to_shell": "из браузера в командную оболочку",
  "pattern.clipper_suspect": "возможная подмена буфера",
  "pattern.repeated_background_read": "повторные чтения буфера",
  "basis.read_then_rewrite": "буфер изменился сразу после её чтения",
  "basis.follow_up_write": "записала буфер сразу после другой программы, и не в первый раз",

  // ---- why a record was not added to an application history (dossier.rs SkipReason)
  "skip.no_subject": "запись не о программе",
  "skip.weak_process_key": "у процесса нет времени запуска — запись не приписывается",
  "skip.unknown_process": "этот экземпляр процесса неизвестен",
  "skip.no_identity": "программу определить не удалось",
  "skip.identity_too_large": "сведения о программе слишком велики",
  "skip.book_full": "отслеживается предельное число программ",

  // ---- how an incident is presented (grouping.rs Placement)
  "placement.show_new": "новое окно вопроса",
  "placement.update_existing": "обновлено открытое окно",
  "placement.digest": "в сводку",

  // ---- inbound scan detection (scan.rs, source wfp_inbound)
  "scan.port_sweep": "перебор портов за короткое время",
  "scan.scanner": "медленный перебор портов",
};
