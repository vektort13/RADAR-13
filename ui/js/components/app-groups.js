import { h, extText } from "../dom.js";
import { APP_CATEGORIES, CATEGORY_ICON, appCategory, signatureTrust } from "../app-groups.js";
import { icon } from "./marks.js";
import { hint } from "./tooltip.js";
import { toast } from "./toast.js";

export function categoryBadge(category, t, count = null) {
  return h("span", { class: ["category-badge", `cat--${category}`] }, icon(CATEGORY_ICON[category] ?? "process", { size: 14 }),
    t(`group.${category}`), count === null ? null : h("b", { class: "category-count" }, String(count)));
}

export function categoryFilter({ value = "all", counts = null, t, onChange, id = "category" }) {
  return h("div", { class: "category-filter", role: "group", "aria-label": t("group.filter") },
    ["all", ...APP_CATEGORIES].map((category) => h("button", {
      type: "button", class: ["category-choice", `cat--${category}`, value === category ? "is-selected" : null],
      "aria-pressed": String(value === category), dataset: { focusKey: `${id}:${category}`, category },
      on: { click: () => onChange(category) },
    }, icon(CATEGORY_ICON[category] ?? "scope", { size: 16 }), t(`group.${category}`),
    counts ? h("b", { class: "category-count" }, String(counts[category] ?? 0)) : null)));
}

export function trustBadge(app, t) {
  const trust = signatureTrust(app);
  return hint(h("span", { class: ["trust-badge", `trust--${trust}`], tabindex: "0" },
    icon(trust === "verified" ? "seal" : trust === "rejected" ? "unsigned" : "sigunknown", { size: 14 }),
    t(`trust.${trust}`)), t("trust.label"));
}

export function fingerprint(app, t) {
  const hash = typeof app?.md5 === "string" && /^[0-9a-f]{32}$/i.test(app.md5) ? app.md5.toLowerCase() : null;
  if (!hash) return null;
  return h("span", { class: "fingerprint" }, h("span", { class: "fingerprint__label" }, "MD5"),
    h("code", null, hash),
    h("button", { type: "button", class: "fingerprint__copy", "aria-label": t("identity.md5.copy"),
      on: { click: async () => {
        try {
          try { await navigator.clipboard.writeText(hash); }
          catch {
            // A user-initiated copy also works when the host denies the async clipboard permission.
            const focus = document.activeElement;
            const area = h("textarea", { class: "sr", readonly: true, tabindex: "-1", "aria-label": t("identity.md5.copy") });
            area.value = hash;
            document.body.append(area);
            try { area.select(); if (!document.execCommand("copy")) throw new Error("copy refused"); }
            finally { area.remove(); focus?.focus({ preventScroll: true }); }
          }
          toast(t("identity.md5.copied"));
        }
        catch { toast(t("identity.copy.failed"), { state: "unknown" }); }
      } } }, icon("copy", { size: 12 })));
}

export function executionUser(app, t, users = []) {
  if (appCategory(app) === "driver") return h("span", { class: "execution-user" }, icon("system", { size: 13 }), t("identity.kernel"));
  const names = users.length > 0 ? [...new Set(users)].join(", ") : app?.run_as;
  return hint(h("span", { class: "execution-user", tabindex: "0" }, icon("user", { size: 13 }),
    names ? extText(names, { max: 36, t }) : t("identity.run_as.unknown")),
    users.length > 0 ? t("identity.run_as") : t("identity.run_as.last"));
}
