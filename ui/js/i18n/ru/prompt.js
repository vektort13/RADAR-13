// RADAR-13 · Russian dictionary: prompt cards.
//
// Buttons are built ONLY from the service's offers (prompt.offers) and are
// named by (timing, capability, decision, term). Honesty rule: after the
// action has happened there is no "запретить" — only "ограничить дальше"
// and "больше не спрашивать".

export default {
  "prompt.region": "Вопросы RADAR-13",
  "prompt.band.before": "Соединение заблокировано",
  "prompt.band.before_unconfirmed": "До действия · удержание не подтверждено",
  "prompt.band.after": "Событие записано",
  "prompt.band.suspicion": "Подозрение",
  "prompt.band.protection_problem": "Проблема защиты",
  "prompt.band.unknown": "Вопрос службы",

  "prompt.title.generic": "{app}: нужно ваше решение",
  "prompt.title.noapp": "Нужно ваше решение",
  "prompt.title.generic.info": "{app}: сообщение службы",
  "prompt.title.noapp.info": "Сообщение службы",

  "prompt.say.before.net": "Разрешить программе сеть?",
  "prompt.say.before": "Разрешить действие?",
  "prompt.say.before_unconfirmed": "Статус блокировки не подтверждён.",
  "prompt.say.after.clip": "Обращение к буферу записано. Выберите правило.",
  "prompt.say.after.kbd": "Обращение к клавиатуре записано. Выберите правило.",
  "prompt.say.after": "Событие записано. Выберите правило.",
  // the same facts when the service offered nothing to choose (every choice withheld)
  "prompt.say.before.net.info": "Соединение заблокировано.",
  "prompt.say.before.info": "Действие остановлено.",
  "prompt.say.after.clip.info": "Обращение к буферу записано.",
  "prompt.say.after.kbd.info": "Обращение к клавиатуре записано.",
  "prompt.say.after.info": "Событие записано.",
  "prompt.say.suspicion": "Выберите правило для программы.",
  "prompt.say.protection_problem": "Проверьте состояние датчиков.",
  "prompt.say.unknown": "Служба прислала вопрос вида, неизвестного этой версии интерфейса.",

  "prompt.why": "Почему спрашиваем",
  "prompt.alt": "Или это",
  "prompt.record": "Запись № {seq}",
  "prompt.open_record": "Открыть запись № {seq}",

  // ---- network notes next to the buttons (decision 0010)
  "prompt.net.cut": "Открытые соединения будут закрыты.",
  "prompt.net.reconnect": "Программе потребуется подключиться заново.",

  // ---- buttons
  "offer.term.until": "до {time}",
  "offer.term.until_reboot": "до перезагрузки",
  "offer.allow.before": "Разрешить",
  "offer.allow.before.forever": "Разрешать всегда",
  "offer.allow.before_cap": "Разрешить {cap}",
  "offer.allow.before.forever_cap": "Всегда разрешать {cap}",
  "offer.trust": "Не спрашивать",
  "offer.trust.forever": "Больше не спрашивать",
  "offer.trust_cap": "Не спрашивать про {cap}",
  "offer.trust.forever_cap": "Больше не спрашивать про {cap}",
  "offer.keep_block": "Запретить",
  "offer.keep_block.forever": "Запрещать всегда",
  "offer.restrict": "Впредь ограничить {cap}",
  "offer.restrict_net": "Закрыть программе сеть",
  "offer.ask": "Спрашивать каждый раз",
  "offer.warn_always": "Всегда предупреждать: {cap}",
  "offer.none": "Доступных действий нет.",
  "offer.none_withheld": "Доступных действий нет. Причины ниже.",

  // ---- what the service cannot do right now (Prompt.withheld)
  "prompt.withheld.title": "Недоступные сейчас решения",
  "prompt.withheld.why": "недоступно: {reason}",

  // ---- what the decision is recorded for (SubjectMatch)
  "prompt.scope.lead": "Для файла",
  "prompt.scope.hash": "только для этого содержимого файла — после обновления RADAR-13 спросит снова",
  "prompt.scope.signer": "только при подписи",
  "prompt.scope.service": "только для службы",
  // whose processes the rule will reach (model v5, Prompt.scope), said under the buttons: it holds for every offer
  "prompt.account.user": "Любой ответ создаст правило только для вашей учётной записи: программ других пользователей компьютера оно не касается.",
  "prompt.account.machine": "Любой ответ создаст правило для всех пользователей компьютера: вы отвечаете как администратор.",

  // ---- answer time
  "prompt.timer.label": "Время на ответ",
  "prompt.timeout.deny_before": "Без ответа запрет останется в силе.",
  "prompt.timeout.deny": "Без ответа будет применено ограничение.",
  "prompt.timeout.ask": "Без ответа правило не изменится.",

  // ---- answer states
  "prompt.sending": "Отправляем решение службе…",
  "prompt.accepted.rule": "Принято. Создано правило № {n}.",
  // model v5, DecisionResult.scope: the service says whose processes the new rule applies to
  "prompt.accepted.rule.scope": "Принято. Создано правило № {n} — {scope}.",
  "prompt.accepted": "Принято.",
  "prompt.expired": "Время на ответ вышло.",
  "prompt.closed": "Вопрос закрыт.",
  "prompt.offline": "Нет связи со службой: ответить сейчас нельзя. Срок вопроса продолжает идти.",
  "prompt.dismiss": "Убрать",

  // ---- why the service closed a prompt (ServerMessage prompt_closed)
  "prompt.closed.answered": "На этот вопрос уже ответили — здесь или в другом окне RADAR-13.",
  "prompt.closed.expired": "Время на ответ вышло.",
  "prompt.closed.withdrawn": "Служба сняла вопрос: его теперь решает правило, или служба останавливается.",
  "prompt.closed.evicted": "Открытых вопросов стало слишком много, и служба закрыла самый старый.",
  "prompt.closed.rejected": "Служба получила ответ с изменённым содержанием и закрыла вопрос.",
  "prompt.closed.unknown": "Служба закрыла вопрос (причина {code}).",

  // ---- the stack
  "prompt.more": { one: "ещё {n} вопрос", few: "ещё {n} вопроса", many: "ещё {n} вопросов" },
  "prompt.next": "Отложить: показать следующий вопрос",
  "prompt.bring": "Показать этот вопрос",
  "prompt.collapse": "Свернуть вопросы",
  "prompt.collapsed": { one: "{n} вопрос ждёт ответа", few: "{n} вопроса ждут ответа", many: "{n} вопросов ждут ответа" },
  "prompt.announce": "Новый вопрос RADAR-13. {band}. {title}",
  "prompt.announce.many": "Новых вопросов RADAR-13: {n}. Первый: {band}. {title}",
  "prompt.popup.title": "Вопрос RADAR-13",
  "prompt.popup.idle.title": "Вопросов нет",
  "prompt.popup.idle.text": "Это окно показывает вопросы службы RADAR-13. Сейчас служба ни о чём не спрашивает.",

  // ---- refusals of the service (IpcErrorCode) and link failures
  "ipc.bad_frame": "Служба не разобрала запрос интерфейса. Решение не применено.",
  "ipc.unsupported_protocol": "Служба и интерфейс разных версий протокола. Решение не применено.",
  "ipc.unauthorized": "У этой учётной записи нет права на такое решение. Решение не применено; вопрос остаётся открытым.",
  "ipc.replay": "Этот вопрос уже закрыт: на него ответили раньше или служба перезапускалась. Решение не применено.",
  "ipc.expired": "Время на ответ вышло раньше, чем служба получила решение. Решение не применено.",
  "ipc.stale_policy": "Пока вы решали, правила изменились. Решение не отправлено: посмотрите на вопрос ещё раз и ответьте заново.",
  "ipc.unknown_reference": "Служба не нашла запись, к которой относится решение. Решение не применено.",
  "ipc.mismatch": "Ответ не совпал с вопросом службы. Решение не применено, вопрос закрыт.",
  "ipc.not_offered": "Такого решения служба не предлагала. Решение не применено, вопрос закрыт.",
  "ipc.elevation_required": "Это решение ослабляет защиту, поэтому его должен подтвердить администратор. Решение не применено; вопрос остаётся открытым. Откройте RADAR-13 с правами администратора и ответьте ещё раз.",
  // model v5: an answer from an account without administrator rights (Prompt.scope "user") can be refused for
  // three reasons; the service sends only the code, so the card names all three
  "ipc.elevation_required.user": "Этот ответ может принять только администратор. Так бывает, если программа работает от имени другой учётной записи, если этот вопрос уже решает правило для всех пользователей компьютера или если решение ослабляет защиту в строгом режиме. Решение не применено; вопрос остаётся открытым. Откройте RADAR-13 с правами администратора и ответьте ещё раз.",
  "ipc.policy_refused": "Правила RADAR-13 не допускают такое решение. Например, в строгом режиме нельзя навсегда доверять программе из папки, куда может писать любая программа. Решение не применено; вопрос остаётся открытым — выберите другой вариант.",
  "ipc.store_full": "Хранилище правил заполнено: новое правило некуда записать. Решение не применено; вопрос остаётся открытым. Отмените ненужные правила в разделе «Приложения и правила».",
  "ipc.rate_limited": "Слишком много запросов подряд. Решение не применено: подождите несколько секунд и ответьте ещё раз.",
  "ipc.internal": "В службе произошла ошибка. Решение не применено; можно ответить ещё раз.",
  "ipc.unavailable": "Ответ службы не пришёл: связь со службой не установлена, прервалась или окно сейчас перегружено. Применено ли решение, неизвестно. Вопрос остаётся открытым — можно ответить ещё раз: если решение уже применено, служба закроет вопрос сама.",
  "ipc.invalid_request": "Служба отклонила запрос интерфейса как неверный. Решение не применено.",
  "ipc.no_reply": "Служба не ответила за {s} с. Применено ли решение, неизвестно: проверьте правила или ответьте ещё раз.",
  "ipc.not_connected": "Нет связи со службой. Решение не отправлено.",
  "ipc.bad_request": "Интерфейс не смог составить запрос. Решение не отправлено.",
  "ipc.unknown": "Служба отказала с кодом {code}. Решение не применено.",
};
