import { extText, h, parts } from "../dom.js";
import { ellipsizeMiddle, fileNameOf, safeText } from "../format.js";
import { appDisplayName } from "../sentences.js";
import { contentHint } from "./tooltip.js";

/** Only observed identity fields are shown; an absent or invalid MD5 is omitted. */
export function identityTipData(app, users = app?.running_users ?? []) {
  const knownUsers = Array.isArray(users) ? users.filter((user) => typeof user === "string" && user !== "") : [];
  if (knownUsers.length === 0 && typeof app?.run_as === "string" && app.run_as !== "") knownUsers.push(app.run_as);
  return {
    path: typeof app?.path === "string" ? safeText(app.path) : "",
    users: [...new Set(knownUsers.map((user) => safeText(user)))],
    md5: typeof app?.md5 === "string" && /^[0-9a-f]{32}$/i.test(app.md5) ? app.md5.toLowerCase() : null,
  };
}

export function identityTipContent(data, t) {
  return h("dl", { class: "identity-tip" },
    h("dt", null, t("drawer.path")), h("dd", { class: "identity-tip__path" }, extText(data.path, { t, title: false })),
    h("dt", null, t("identity.run_as")), h("dd", null, data.users.length > 0
      ? data.users.map((user, index) => [index > 0 ? ", " : null, extText(user, { t, title: false })]) : t("identity.run_as.unknown")),
    data.md5 ? [h("dt", null, "MD5"), h("dd", { class: "identity-tip__hash" }, data.md5)] : null);
}

/** Adds the same path/account/fingerprint hint to a name, without changing its click action. */
export function identityHint(element, app, { t, users, focusTarget = element, focusable = true } = {}) {
  const data = identityTipData(app, users);
  if (!data.path) return element;
  element.classList.add("identity-name");
  element.dataset.identityPath = data.path;
  // Suppress the delayed native title: this tooltip already shows the full identity.
  element.removeAttribute("title");
  for (const child of element.querySelectorAll("[title]")) child.removeAttribute("title");
  if (focusable && focusTarget === element && !element.matches("button, a[href], input, select, textarea, [tabindex]")) element.setAttribute("tabindex", "0");
  const description = [
    `${t("drawer.path")}: ${data.path}`,
    `${t("identity.run_as")}: ${data.users.join(", ") || t("identity.run_as.unknown")}`,
    data.md5 ? `MD5: ${data.md5}` : null,
  ].filter(Boolean).join(". ");
  return contentHint(element, () => identityTipContent(data, t), { description, focusTarget, variant: "identity" });
}

/** Identity of the primary program named by an observation or policy record. */
export function recordIdentity(record) {
  const body = record?.body;
  if (body?.app && typeof body.app === "object") return body.app;
  const path = body?.change?.rule?.subject?.app
    ?? (body?.type === "net_block_changed" && typeof body.app === "string" ? body.app : null);
  return typeof path === "string" && path !== "" ? { path } : null;
}

/** Localised event text with a hint attached only to its primary program name. */
export function identityParts(list, { record, app = recordIdentity(record), t, focusTarget = null } = {}) {
  if (!app?.path) return parts(list, { t });
  const name = safeText(fileNameOf(app.path), { max: 512 });
  const matches = new Set([name, appDisplayName(app), safeText(app.path), ellipsizeMiddle(safeText(app.path, { max: 512 }), 44)]);
  let attached = false;
  const fragment = document.createDocumentFragment();
  for (const part of list) {
    if (!attached && typeof part?.ext === "string" && matches.has(safeText(part.ext))) {
      const span = extText(part.ext, { t, title: false });
      fragment.append(identityHint(span, app, { t, focusTarget: focusTarget ?? span }));
      attached = true;
    } else fragment.append(parts([part], { t }));
  }
  return fragment;
}
