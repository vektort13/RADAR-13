// Local SVG flags also render in Windows fonts without flag emoji support.
import { h, s } from "../dom.js";
import { LOCALES } from "../i18n/index.js";
import { segmented } from "./segmented.js";

function flag(locale) {
  const attrs = { class: "language-flag", width: 24, height: locale === "ru" ? 16 : 12,
    viewBox: locale === "ru" ? "0 0 30 20" : "0 0 60 30", "aria-hidden": "true", focusable: "false",
    dataset: { localeFlag: locale } };
  return locale === "ru"
    ? s("svg", attrs,
      s("path", { fill: "#fff", d: "M0 0h30v20H0Z" }),
      s("path", { fill: "#0039a6", d: "M0 6.667h30v6.666H0Z" }),
      s("path", { fill: "#d52b1e", d: "M0 13.333h30V20H0Z" }))
    : s("svg", attrs,
      s("path", { fill: "#012169", d: "M0 0h60v30H0Z" }),
      s("path", { stroke: "#fff", "stroke-width": 6, d: "m0 0 60 30M60 0 0 30" }),
      s("path", { fill: "#c8102e", d: "M0 0h4l56 28v2h-4L0 2ZM60 0v2L4 30H0v-2L56 0Z" }),
      s("path", { fill: "#fff", d: "M25 0h10v30H25ZM0 10h60v10H0Z" }),
      s("path", { fill: "#c8102e", d: "M27 0h6v30h-6ZM0 12h60v6H0Z" }));
}

/** The same two languages in the masthead and settings, with native names. */
export function languageSwitch({ t, onChange, compact = false, focusKey = "language" }) {
  const control = segmented({ label: t("lang.label"), value: t.locale, focusKey, onChange,
    options: LOCALES.map((locale) => ({ value: locale, title: t(`lang.${locale}.full`),
      label: h("span", { class: "language-switch__name", lang: locale }, t(`lang.${locale}${compact ? "" : ".full"}`)) })) });
  control.classList.add("language-switch");
  if (compact) control.classList.add("language-switch--compact");
  for (const button of control.children) button.prepend(flag(button.dataset.value));
  return control;
}
