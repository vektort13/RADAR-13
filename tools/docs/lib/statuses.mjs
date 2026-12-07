// Markdown components and syntax-highlighting languages used by the documentation.
// Optional legacy front matter remains readable without publishing it in the site.
export const STATUS_NAMES = ['planned', 'research', 'partial', 'implemented', 'verified', 'decided'];

/** Callouts: `::: kind` … `:::`. */
export const CALLOUTS = {
  note: {
    word: 'Заметка',
    icon: 'i-note',
    state: 's-ink',
  },
};

export const CALLOUT_NAMES = Object.keys(CALLOUTS);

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
export const SPECIAL_BLOCKS = ['flow', 'layers', 'answers'];
