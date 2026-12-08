// RADAR-13 · who the program is: name, path, signature.
//
//   appIdentity(app, { t, pathMax: 44 })   the identity block of a card or a drawer
//   signerMark(app, t)                     the signature mark: a seal with the publisher,
//                                          a dashed «не подписана», a dashed «подпись не доверена»
//                                          or a dotted «подпись не проверена»
//
// The signature has four states (AppIdentity.signature). "unknown" means the
// check was not made or failed; it is worded «подпись не проверена» and never
// «не подписана» (sentences.js `signatureWording`).
//
// Every string here comes from outside (file names, certificate subjects), so
// all of it goes through `extText`: monospace, hostile code points shown as
// codes, look-alike letters marked, long paths cut in the middle.

import { appCategory, CATEGORY_ICON } from "../app-groups.js";
import { categoryBadge, executionUser, fingerprint, trustBadge } from "./app-groups.js";
import { extText, h } from "../dom.js";
import { fileNameOf, hasForeignLetters, safeText } from "../format.js";
import { signatureWording } from "../sentences.js";
import { icon } from "./marks.js";
import { hint } from "./tooltip.js";
import { identityHint } from "./identity-tip.js";

// The identity tile shows a neutral program glyph, not letters taken from the
// file name: a monogram of a look-alike name ("pаypal" with a Cyrillic а)
// would repeat the disguise in large type.

/** The longest signer subject shown uncut when it mixes alphabets: a look-alike part is never elided. */
const MIXED_SUBJECT_MAX = 96;

/**
 * The signature mark of an application. A subject that mixes alphabets
 * (look-alike letters) gets the warning «смешанные алфавиты» BEFORE the seal
 * and is never cut, so the foreign letters stay visible.
 * @param {import("../model.js").AppIdentity|null} app
 * @param {Function} t translator
 * @param {{ max?: number }} [options]
 */
export function signerMark(app, t, options = {}) {
  const wording = signatureWording(app);
  const mixed = wording.subject !== null && hasForeignLetters(wording.subject);
  const subject = (max) => extText(wording.subject ?? "?", { max: mixed ? MIXED_SUBJECT_MAX : max, t });
  const mixedChip = mixed
    ? hint(h("span", { class: "sig sig--mixed", tabindex: "0" }, icon("unsigned", { size: 14 }), t("signer.mixed")), t("signer.mixed.title"))
    : null;
  switch (wording.state) {
    case "trusted":
      return h("span", { class: ["sig-group", mixed ? "is-mixed" : null] }, mixedChip,
        hint(h("span", { class: ["sig", mixed ? "sig--wrap" : null], tabindex: "0" }, icon("seal", { size: 14 }),
          subject(options.max ?? 30)), t(wording.titleKey)));
    case "untrusted":
      return h("span", { class: ["sig-group", mixed ? "is-mixed" : null] }, mixedChip,
        hint(h("span", { class: ["sig", "sig--untrusted", mixed ? "sig--wrap" : null], tabindex: "0" },
          icon("unsigned", { size: 14 }),
          subject(options.max ?? 26),
          h("span", { class: "sig__warn" }, " · ", t(wording.key))), t(wording.titleKey)));
    case "unsigned":
      return hint(h("span", { class: "sig sig--none", tabindex: "0" }, icon("unsigned", { size: 14 }), t(wording.key)), t(wording.titleKey));
    default:
      return hint(h("span", { class: "sig sig--unknown", tabindex: "0" }, icon("sigunknown", { size: 14 }), t(wording.key)), t(wording.titleKey));
  }
}

/**
 * The identity block: a tile, the file name, the signature mark and the path cut in the middle.
 * @param {import("../model.js").AppIdentity|null} app
 * @param {{ t: Function, pathMax?: number, nameMax?: number }} options
 */
export function appIdentity(app, options) {
  const t = options.t;
  if (!app) return null;
  const name = fileNameOf(app.path ?? "");
  return h("div", { class: ["ident", `cat--${appCategory(app)}`] },
    h("span", { class: "ident__tile", "aria-hidden": "true" }, icon(CATEGORY_ICON[appCategory(app)], { size: 20 })),
    h("div", { class: "ident__text" },
      h("div", { class: "ident__name" }, identityHint(extText(name || "?", { max: options.nameMax ?? 40, t }), app, { t })),
      h("div", { class: "ident__line" },
        signerMark(app, t),
        extText(app.path ?? "", { path: options.pathMax ?? 40, class: "ident__path", t })),
      h("div", { class: "ident__meta" }, categoryBadge(appCategory(app), t), trustBadge(app, t)),
      h("div", { class: "ident__meta" }, fingerprint(app, t), executionUser(app, t))));
}
