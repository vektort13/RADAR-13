// The SVG sprite of the documentation site. It is inlined into every page:
// a page opened from disk cannot reference symbols in another file.
//
// Drawing rules follow ui/styles/base.css `.ico`: a 20×20 box, one 1.75 stroke, round caps, no fill
// unless a shape asks for `fill="currentColor"`.
//
// Marks (`m-*`) are the shapes of the state grammar. A shape never changes its meaning:
//   m-disc     solid circle        fact / verified
//   m-ringbar  ring with a bar     prevented
//   m-diamond  dashed diamond      suspicion / hypothesis / research
//   m-hatch    hatched square      protection problem / limit
//   m-dotted   dotted ring         unknown / planned
//   m-ringdot  ring with a dot     a source works / implemented
//   m-half     half-filled ring    partial
//   m-square   solid square        decided

const SYMBOLS = {
  'm-disc': '<circle cx="10" cy="10" r="6.4" fill="currentColor" stroke="none"/>',
  'm-ringbar': '<circle cx="10" cy="10" r="7"/><path d="M6.2 10h7.6" stroke-width="2.3"/>',
  'm-diamond': '<path d="M10 2.4 17.6 10 10 17.6 2.4 10Z" stroke-dasharray="2.7 2.2"/><circle cx="10" cy="10" r="1.3" fill="currentColor" stroke="none"/>',
  'm-hatch': '<rect x="3" y="3" width="14" height="14"/><path d="M3.6 9.4 9.4 3.6M3.6 16.4 16.4 3.6M10.6 16.4l5.8-5.8" stroke-width="1.5"/>',
  'm-dotted': '<circle cx="10" cy="10" r="7" stroke-dasharray="0.01 3.66" stroke-width="2.2"/>',
  'm-ringdot': '<circle cx="10" cy="10" r="7"/><circle cx="10" cy="10" r="2.7" fill="currentColor" stroke="none"/>',
  'm-half': '<circle cx="10" cy="10" r="7"/><path d="M10 3a7 7 0 0 0 0 14Z" fill="currentColor" stroke="none"/>',
  'm-square': '<rect x="4.2" y="4.2" width="11.6" height="11.6" fill="currentColor" stroke="none"/>',

  'i-note': '<path d="M5 3.5h7l3 3v10H5Z"/><path d="M12 3.5v3h3M7.6 10.2h4.8M7.6 13.2h4.8"/>',
  'i-source': '<path d="M5 3.5h10v13H5Z"/><path d="M7.6 7h4.8M7.6 10h4.8M7.6 13h2.6"/>',
  'i-search': '<circle cx="9" cy="9" r="5.5"/><path d="m13.2 13.2 3.8 3.8"/>',
  'i-arrow-r': '<path d="M3.5 10H16M11.5 5.5 16 10l-4.5 4.5"/>',
  'i-arrow-l': '<path d="M16.5 10H4M8.5 5.5 4 10l4.5 4.5"/>',
  'i-arrow-d': '<path d="M10 3.5V16M5.5 11.5 10 16l4.5-4.5"/>',
  'i-ext': '<path d="M7.5 5.5h7v7M14.5 5.5l-9 9"/>',
  'i-copy': '<rect x="7" y="7" width="10" height="10" rx="1.6"/><path d="M13 7V4.6c0-.9-.7-1.6-1.6-1.6H4.6C3.7 3 3 3.7 3 4.6v6.8c0 .9.7 1.6 1.6 1.6H7"/>',
  'i-menu': '<path d="M3.5 5.5h13M3.5 10h13M3.5 14.5h13"/>',
  'i-close': '<path d="M5.5 5.5l9 9M14.5 5.5l-9 9"/>',
  'i-calendar': '<rect x="3.5" y="4.5" width="13" height="12" rx="1.4"/><path d="M3.5 8.5h13M7 3v3M13 3v3"/>',
  'i-windows': '<path d="M3.5 5.2 9 4.4v5.1H3.5ZM11 4.1l5.5-.8v6.2H11ZM3.5 11.5H9v5.1l-5.5-.8ZM11 11.5h5.5v6.2l-5.5-.8Z"/>',
  'i-list': '<path d="M7.5 5.5h9M7.5 10h9M7.5 14.5h9M3.6 5.5h.01M3.6 10h.01M3.6 14.5h.01" />',
  'i-chevron': '<path d="M5.5 8 10 12.5 14.5 8"/>',
};

/** `<svg class="ico"><use href="#name"/></svg>` — decorative unless a label is given. */
export function icon(name, extraClass = '', label = '') {
  if (!Object.hasOwn(SYMBOLS, name)) throw new Error(`Unknown icon: ${name}`);
  const cls = extraClass ? `ico ${extraClass}` : 'ico';
  const a11y = label ? `role="img" aria-label="${label}"` : 'aria-hidden="true" focusable="false"';
  return `<svg class="${cls}" ${a11y}><use href="#${name}"/></svg>`;
}

/** The hidden sprite placed at the top of `<body>`. */
export function sprite() {
  const symbols = Object.entries(SYMBOLS)
    .map(([id, body]) => `<symbol id="${id}" viewBox="0 0 20 20">${body}</symbol>`)
    .join('');
  return `<svg class="sprite" width="0" height="0" aria-hidden="true" focusable="false"><defs>${symbols}</defs></svg>`;
}

export const ICON_NAMES = Object.keys(SYMBOLS);
