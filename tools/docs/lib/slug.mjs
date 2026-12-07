// Stable, transliterated ids for headings and a text normaliser shared by the search index.

const TRANSLIT = {
  а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z', и: 'i', й: 'y',
  к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f',
  х: 'h', ц: 'ts', ч: 'ch', ш: 'sh', щ: 'sch', ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya',
  і: 'i', ї: 'yi', є: 'ye', ґ: 'g',
};

/**
 * Turn heading text into an id: lower case, Cyrillic transliterated, everything else
 * that is not a Latin letter or a digit collapsed into a single hyphen.
 * The result depends on the text only, so an id survives rebuilds and reordering.
 */
export function slugify(text) {
  let out = '';
  // NFC first: «й» and «ё» must stay single letters, otherwise they would lose their own transliteration.
  for (const ch of String(text).normalize('NFC').toLowerCase()) {
    if (Object.hasOwn(TRANSLIT, ch)) {
      out += TRANSLIT[ch];
    } else if (/[a-z0-9]/.test(ch)) {
      out += ch;
    } else {
      // Latin letters with diacritics keep their base letter: «é» becomes «e». The decomposition comes
      // before lower case, because it may produce capitals: «№» decomposes into «No» and becomes «no».
      const base = ch.normalize('NFKD').toLowerCase().replace(/[^a-z0-9]/g, '');
      out += base || '-';
    }
  }
  out = out.replace(/-+/g, '-').replace(/^-|-$/g, '');
  return out || 'razdel';
}

/** Allocates unique ids inside one page: the second «Примеры» becomes primery-2. */
export class IdRegistry {
  /** @param {Iterable<string>} reserved ids taken by the page shell: a heading with the same text gets «-2» */
  constructor(reserved = []) {
    this.used = new Map();
    this.duplicates = [];
    for (const id of reserved) this.used.set(id, 1);
  }

  /** Reserve an id derived from text. */
  fromText(text) {
    return this.unique(slugify(text));
  }

  /** Reserve an id as close to the wanted one as possible. */
  unique(wanted) {
    const count = this.used.get(wanted) ?? 0;
    this.used.set(wanted, count + 1);
    if (count === 0) return wanted;
    let n = count + 1;
    let candidate = `${wanted}-${n}`;
    while (this.used.has(candidate)) candidate = `${wanted}-${++n}`;
    this.used.set(candidate, 1);
    return candidate;
  }

  /** Reserve an id the author wrote by hand; a repeat is recorded as a duplicate, not renamed. */
  explicit(id) {
    const count = this.used.get(id) ?? 0;
    this.used.set(id, count + 1);
    if (count > 0) this.duplicates.push(id);
    return id;
  }

  has(id) {
    return this.used.has(id);
  }
}

/** Lower case with «ё» folded to «е»: the form in which the search compares words. Keeps the length of the string. */
export function foldText(text) {
  return String(text).toLowerCase().replace(/ё/g, 'е');
}
