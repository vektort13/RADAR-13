// RADAR-13 · словарь: раздел 03 «История».
// Файл принадлежит автору раздела; ключи начинаются с "history.".

export default {
  "history.title": "История",
  "history.details": "Состояние журнала",
  "history.status.verified": "Цепочка проверена",
  "history.status.unknown": "Проверка журнала неизвестна",
  "history.gaps.pending": "Промежутки наблюдения пока не подтверждены.",
  "history.f.more": "Ещё фильтры",
  "history.loaded.short": { one: "{n} запись", few: "{n} записи", many: "{n} записей", other: "{n} записи" },
  "history.loaded.cached": "Нет связи · сохранённые записи",
  "history.loaded.show_service": "Служебные: {n} · показать",

  // ---- the citron field: what happened in the last 24 hours
  "history.what.label": "Что произошло за последние 24 часа",
  "history.what.kicker": "Что произошло за сутки",
  "history.what.since": "с {time}",
  "history.what.say": {"one":"событие требует внимания","few":"события требуют внимания","many":"событий требуют внимания"},
  "history.what.none": "Требующих внимания событий нет",
  "history.what.note": "За последние 24 часа",
  "history.what.note.partial": "Загружена часть журнала",
  "history.what.other": {
    one: "Не посчитана {n} запись «внимание» — о действии без отдельной возможности; она в списке ниже.",
    few: "Не посчитаны {n} записи «внимание» — о действиях без отдельной возможности; они в списке ниже.",
    many: "Не посчитаны {n} записей «внимание» — о действиях без отдельной возможности; они в списке ниже.",
  },
  // the 24 hours began before the journal's first record (model v5): that time is not a gap
  "history.what.jstart": "Журнал с {time}.",
  // the same two facts in a low window, where the explanations step aside
  "history.what.short.partial": "Записей может быть больше.",
  "history.what.short.jstart": "Журнал — с {time}.",
  "history.what.longest": "самый долгий — {time}",
  "history.what.unknown.say": "Что происходит сейчас, неизвестно",
  "history.what.unknown.last": "В загруженных записях с {time} требуют внимания: {n}.",
  "history.what.loading.say": "Записи журнала запрашиваются",
  "history.what.loading.note": "Записи будут посчитаны, когда придут.",

  // ---- the paper column: gaps in observation of the same 24 hours
  "history.gaps.kicker": "Перерывы за 24 часа",
  "history.gaps.say": { one: "{n} перерыв в наблюдении", few: "{n} перерыва в наблюдении", many: "{n} перерывов в наблюдении" },
  "history.gaps.say.partial": { one: "не меньше {n} перерыва в наблюдении", few: "не меньше {n} перерывов в наблюдении", many: "не меньше {n} перерывов в наблюдении" },
  "history.gaps.none": "Перерывов в наблюдении не было",
  "history.gaps.none.partial": "В загруженных записях перерывов нет",
  "history.gaps.none.since": "В записях с {time} перерывов нет",
  "history.gaps.none.jstart": "С начала журнала ({time}) перерывов в наблюдении не было",
  "history.gaps.unknown": "Для перерывов до {time} сбросьте фильтры.",
  "history.partial.lead": "Наблюдение неполное:",
  "history.partial.narrowed.lead": "Наблюдение сужено настройкой:",
  "history.partial.item": "{source} — {duration}",
  "history.partial.open": "{source} — {duration}, продолжается",
  "history.partial.more": { one: "и ещё {n} источник", few: "и ещё {n} источника", many: "и ещё {n} источников" },

  // ---- the paper column: how to read the list
  "history.read.title": "Наблюдение за сутки",
  "history.read.link": "Состояние защиты",
  "history.read.gap.tag": "Штриховка",
  "history.read.gap": "Интервалы без наблюдения",
  "history.read.seq.tag": "№ записи",
  "history.read.seq": "Записи связаны цепочкой хешей.",
  "history.read.svc.tag": "Служебные записи",
  "history.read.svc": "Самопроверки и сводки — по переключателю.",

  // ---- the field of the journal
  "history.journal.label": "Журнал RADAR-13",
  "history.journal.kicker": "Журнал",
  "history.journal.say": {"one":"запись · цепочка проверена","few":"записи · цепочка проверена","many":"записей · цепочка проверена"},
  "history.journal.note": "Целостность проверена службой.",
  "history.journal.state": "Источник «Журнал» сейчас: {state}.",
  "history.journal.head": "отпечаток последней записи",
  "history.journal.proves": "Цепочка хешей проверена.",
  "history.journal.unknown.say": "Состояние журнала сейчас неизвестно",
  "history.journal.none.say": "Служба не сообщает о журнале",
  "history.journal.none.note": "В подтверждении от службы нет источника «Журнал»: проверена ли цепочка записей, неизвестно.",
  "history.journal.aged": "Служба не подтверждала состояние {age}, с {time}.",
  "history.journal.aged.none": "Подтверждения от службы не было.",
  "history.journal.last": "Последнее известное состояние журнала — «{state}».",
  "history.journal.since": "с {time}",
  "history.journal.broken.word": "Целостность не подтверждена",
  "history.journal.broken.say": "Цепочка записей не сошлась",
  "history.journal.broken.note": "Ошибка проверки цепочки. Причина:",
  "history.journal.broken.count": "Номер последней записи — {n}.",

  // ---- the loud band over the list
  "history.banner.title": "Целостность журнала не подтверждена с {time}",
  "history.banner.text": "Ошибка проверки цепочки. Причина:",

  // ---- list and filters
  "history.list.tag": "Записи",
  "history.list.title": "Все записи",
  "history.list.sub": "от новых к старым",
  "history.f.cap": "Возможность",
  "history.f.cap.all": "Все возможности",
  "history.f.cap.off": " — не наблюдается",
  "history.f.app": "Программа",
  "history.f.app.all": "Все программы",
  "history.f.level": "Уровень",
  "history.f.level.all": "Все",
  "history.f.level.attention": "Внимание",
  "history.f.level.suspicious": "Подозрения",
  "history.f.reset": "Сбросить отбор",
  "history.svc.label": "Служебные записи",
  "history.svc.note": "самопроверки, контрольные точки, итоги отказов",

  // ---- what is not being observed right now
  "history.now.label": "Сейчас не наблюдается",
  "history.now.gap": "«{source}»: {state} с {time}.",
  "history.now.unknown": "Нет подтверждения от службы {age}, с {time}.",
  "history.now.unknown.noage": "Нет подтверждения от службы.",

  // ---- how much is shown
  "history.loaded": { one: "Показана {n} запись, старейшая — от {time}.", few: "Показано {n} записи, старейшая — от {time}.", many: "Показано {n} записей, старейшая — от {time}." },
  "history.loaded.more": "Есть записи старее.",
  "history.loaded.start": "Старее записей в журнале нет.",
  "history.loaded.unknown": "Есть ли записи старее, неизвестно.",
  "history.loaded.store": "Нет связи со службой: это записи, полученные раньше, старее загрузить нельзя.",
  "history.loaded.hidden": { one: "Скрыта {n} служебная запись.", few: "Скрыто {n} служебные записи.", many: "Скрыто {n} служебных записей." },
  "history.loaded.trimmed": "Самые новые записи убраны со страницы, чтобы она не разрасталась.",
  "history.newest": "К новым записям",
  "history.newer": { one: "{n} новая запись — показать", few: "{n} новые записи — показать", many: "{n} новых записей — показать" },

  // ---- days and rows
  "history.day.today": "Сегодня · {date}",
  "history.day.yesterday": "Вчера · {date}",
  "history.row.seq": "№ {seq}",

  // ---- gaps
  "history.gap.stopped": "Служба была остановлена",
  "history.gap.stopped.note": "Службу остановили намеренно, и она записала об этом. В это время ничего не наблюдалось и не записывалось.",
  "history.gap.unclean": "Служба остановилась аварийно",
  "history.gap.unclean.note": "От последней записи до нового запуска ничего не наблюдалось. Что происходило в это время, неизвестно.",
  "history.gap.source": "Источник «{source}» не наблюдал",
  "history.gap.startup.note": "Служба только что запустилась, и источник ещё подключался.",
  "history.gap.lost": { one: "Потеряно {n} событие.", few: "Потеряно {n} события.", many: "Потеряно {n} событий." },
  "history.gap.lost.unknown": "Сколько событий потеряно, неизвестно.",
  "history.why": "Причина:",
  "history.gap.record": "запись № {seq}",
  "history.gaps.unknown": "Пробелы в наблюдении раньше {time} этой странице неизвестны: отбор оставляет только наблюдения. Сбросьте отбор, чтобы увидеть их.",

  // ---- states of the list
  "history.loading": "Запрашиваем записи журнала…",
  "history.failed.title": "Записи не получены",
  "history.failed.text": "Служба не ответила на запрос. Попробуйте открыть раздел ещё раз.",
  "history.offline.title": "Нет связи со службой",
  "history.offline.text": "Журнал хранит служба. Пока связи нет, записей не получить.",
  "history.empty.title": "Журнал пуст",
  "history.empty.text": "Служба ещё ничего не записала.",
  "history.empty.filtered.title": "Под отбор ничего не подходит",
  "history.empty.filtered.text": "В журнале нет наблюдений с такими условиями. Измените или сбросьте отбор.",

  // ---- foot
  "history.foot.older": { one: "Загрузить ещё {n} запись", few: "Загрузить ещё {n} записи", many: "Загрузить ещё {n} записей" },
  "history.foot.loading": "Запрашиваем записи старее…",
  "history.foot.failed": "Записи старее не получены.",
  "history.foot.retry": "Попробовать снова",
  "history.foot.start": "Старее записей в журнале нет: это самая старая из хранящихся.",
  "history.foot.store": "Записи старее можно получить, только когда служба на связи.",
};
