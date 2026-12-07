// The vocabulary of the documentation: page statuses and callout kinds.
// One place defines the word, the mark and the line of each, so the build, the check and the legend cannot drift apart.
//
// State grammar (docs/src/properties/design-system.md): a state is a mark shape + a line style + a word.
// Colour only repeats them.

/**
 * Page statuses, in the order of the legend: from the weakest claim to the strongest, then «decided».
 * `claim` is what a page with this status is allowed to say; it is shown to readers and to authors.
 */
export const STATUSES = {
  planned: {
    word: 'Запланировано',
    icon: 'm-dotted',
    line: 'dotted',
    state: 's-unknown',
    claim: 'Описан замысел. Кода нет или он не подключён к программе. О возможности говорится в будущем времени.',
  },
  research: {
    word: 'Исследование',
    icon: 'm-diamond',
    line: 'dashed',
    state: 's-attention',
    claim: 'Вопрос открыт: неизвестно, возможно ли это вообще. Страница называет гипотезы и то, что нужно проверить. Обещаний нет.',
  },
  // Cobalt like «implemented», told apart by the half-filled mark and the word. The dashed line belongs to
  // suspicion in the state grammar and is not borrowed here.
  partial: {
    word: 'Частично',
    icon: 'm-half',
    line: 'solid',
    state: 's-live',
    claim: 'Часть описанного есть в коде, часть нет. Страница обязана назвать, что именно не сделано.',
  },
  implemented: {
    word: 'Реализовано',
    icon: 'm-ringdot',
    line: 'solid',
    state: 's-live',
    claim: 'Код есть и проходит свои тесты. На настоящей Windows лаборатория это ещё не подтвердила.',
  },
  verified: {
    word: 'Проверено',
    icon: 'm-disc',
    line: 'solid',
    state: 's-fact',
    claim: 'Свойство воспроизведено лабораторией на названной сборке Windows. Для других сборок это не доказательство.',
  },
  decided: {
    word: 'Решение принято',
    icon: 'm-square',
    line: 'solid',
    state: 's-ink',
    claim: 'Страница фиксирует решение, его причины и цену. Она не утверждает, что решение уже воплощено в коде.',
  },
};

export const STATUS_NAMES = Object.keys(STATUSES);

/** Callouts: `::: kind` … `:::`. */
export const CALLOUTS = {
  limit: {
    word: 'Граница',
    icon: 'm-hatch',
    state: 's-problem',
    hint: 'Чего программа не видит или не может',
  },
  verified: {
    word: 'Проверено',
    icon: 'm-disc',
    state: 's-fact',
    hint: 'Воспроизведено лабораторией на названной сборке',
  },
  hypothesis: {
    word: 'Гипотеза',
    icon: 'm-diamond',
    state: 's-attention',
    hint: 'Правдоподобно, но не проверено',
  },
  planned: {
    word: 'Запланировано',
    icon: 'm-dotted',
    state: 's-unknown',
    hint: 'Ещё не сделано',
  },
  note: {
    word: 'Заметка',
    icon: 'i-note',
    state: 's-ink',
    hint: 'Пояснение без особого статуса',
  },
};

export const CALLOUT_NAMES = Object.keys(CALLOUTS);

/** A Windows build number as the lab writes it: 26200.9974. */
export const BUILD_PATTERN = /\b\d{5}\.\d{1,5}\b/;

/** Languages the highlighter knows. Key: what authors write after the fence; value: [highlight.js language, label]. */
export const CODE_LANGUAGES = {
  rust: ['rust', 'Rust'],
  rs: ['rust', 'Rust'],
  json: ['json', 'JSON'],
  powershell: ['powershell', 'PowerShell'],
  ps1: ['powershell', 'PowerShell'],
  pwsh: ['powershell', 'PowerShell'],
  javascript: ['javascript', 'JavaScript'],
  js: ['javascript', 'JavaScript'],
  mjs: ['javascript', 'JavaScript'],
  toml: ['ini', 'TOML'],
  ini: ['ini', 'INI'],
  xml: ['xml', 'XML'],
  html: ['xml', 'HTML'],
  svg: ['xml', 'SVG'],
  css: ['css', 'CSS'],
  markdown: ['markdown', 'Markdown'],
  md: ['markdown', 'Markdown'],
  yaml: ['yaml', 'YAML'],
  c: ['c', 'C'],
  cpp: ['cpp', 'C++'],
  plaintext: ['plaintext', 'Текст'],
  text: ['plaintext', 'Текст'],
  txt: ['plaintext', 'Текст'],
  console: ['plaintext', 'Консоль'],
};

/** Fenced blocks that are not code. */
export const SPECIAL_BLOCKS = ['flow', 'layers', 'statuses', 'answers'];
