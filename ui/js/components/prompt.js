// RADAR-13 · service questions, one compact card at a time.
//
// The band names the event state and time remaining. The front shows the app,
// capability, a critical service status, exact offered decisions and their terms,
// timeout behavior and account scope. Secondary facts replace the front with
// short detail pages, so neither the popup nor its card needs a scrollbar.
// Waiting questions stay behind a queue counter; selecting it rotates the queue.
//
// Decisions come only from prompt.offers. Every request retains its original
// offer index, capability, decision, term, seq, nonce and the current policy version.
// A fresh front (including a replacement nonce) starts a click guard. New cards
// never take focus; replacing the focused question moves focus to its heading.
// Expiry uses the monotonic deadline. Service refusals keep their full explanation
// in Details, and an unconfirmed answer never becomes an accepted result.
//
// const stack = createPromptStack(container, { store, client, onOpenRecord, popup });
// stack.update(state, status, nowUtcMs, t);

import * as clock from "../clock.js";
import { announce, extText, h, renderIfChanged, setVar } from "../dom.js";
import { fileNameOf, fmtCountdown, fmtEndpoint, fmtMoment, safeText } from "../format.js";
import { ext, partsToText } from "../i18n/index.js";
import { canRestrict, enforcementOf } from "../model.js";
import {
  appDisplayName, describeRecord, ipcErrorText, isInfoPrompt, offerLabel, offerNotes, primaryOfferIndex, promptBand, promptClosedText,
  reasonWords, riskAlternatives, riskReasons, signatureWording, timeoutPhrase, unknownCodeParts,
} from "../sentences.js";
import { canDecide, currentPolicyVersion, processNameResolver, recordBySeq } from "../store.js";
import { REQUEST_TIMEOUT_MS } from "../transport/timeout.js";
import { appCategory, CATEGORY_ICON } from "../app-groups.js";
import { icon, mark } from "./marks.js";
import { cancelMotion, enterMotion, leaveMotion } from "../motion.js";
import { identityHint } from "./identity-tip.js";

/** Milliseconds left to answer: on the monotonic clock when the store measured the deadline. */
export function remainingMs(entry, nowUtcMs, monoNow = clock.mono()) {
  if (Number.isFinite(entry.deadlineMono)) return entry.deadlineMono - monoNow;
  return entry.prompt.expires_utc_ms - nowUtcMs;
}

/** Enforcement of a capability by the last heartbeat, or null while none is known. */
function enforcementReader(state) {
  return (capability) => (state.heartbeat ? enforcementOf(state.heartbeat, capability) : null);
}

/**
 * Whose processes any answer will reach (Prompt.scope, model v5): "user" — the rule binds only the
 * account of the person answering; "machine" — every user of the computer. Absent on a service
 * older than v5: the card then says nothing rather than guess.
 */
export function accountLine(prompt, t) {
  if (prompt.scope !== "user" && prompt.scope !== "machine") return null;
  return h("p", { class: "pcard__account" }, icon("user", { size: 14 }), h("span", null, t(`prompt.account.${prompt.scope}`)));
}

/**
 * The text of a refusal kept on an open card. `elevation_required` on a prompt of scope "user" has
 * three possible causes (a process of another account; a machine rule that already decides; a
 * weakening in strict mode) and the service sends only the code, so the text names all three.
 */
export function noticeText(entry, t) {
  if (entry.notice === "elevation_required" && entry.prompt.scope === "user") return t("ipc.elevation_required.user");
  return ipcErrorText(entry.notice, t);
}

/** The words of an accepted answer: the new rule's number and, from model v5, whose processes it binds. */
export function acceptedText(entry, t) {
  if (entry.rule === null) return t("prompt.accepted");
  const n = String(entry.rule);
  return entry.ruleScope === "user" || entry.ruleScope === "machine"
    ? t("prompt.accepted.rule.scope", { n, scope: t(`scope.${entry.ruleScope}`) })
    : t("prompt.accepted.rule", { n });
}

const GUARD_MS = 600;          // a card that has just come to the front ignores clicks for this long
const REMOVE_ACCEPTED_MS = 2600;
const REMOVE_CLOSED_MS = 12_000;
const STACK_MIN_PX = 280;     // in a low window the stack keeps at least this much height, even over the band
const CHOICES_PER_PAGE = 4;

/** Preserve service indices while placing whole choices into one horizontal row. */
export function partitionPromptChoices(widths, availableWidth, gap = 7, limit = CHOICES_PER_PAGE) {
  const pages = [];
  let page = [], used = 0;
  for (let index = 0; index < widths.length; index++) {
    const width = widths[index];
    if (page.length > 0 && (page.length >= limit || used + gap + width > availableWidth)) {
      pages.push(page); page = []; used = 0;
    }
    used += (page.length > 0 ? gap : 0) + width;
    page.push(index);
  }
  if (page.length > 0) pages.push(page);
  return pages.length > 0 ? pages : [[]];
}

/** Short visible labels retain the decision, capability and duration of the actual service offer. */
export function compactOfferText(offer, ctx, t) {
  const same = ctx.primary === null || ctx.primary === undefined || offer.capability === ctx.primary;
  const capKey = `cap.short.${offer.capability}`;
  const cap = t.has(capKey) ? t(capKey) : safeText(offer.capability, { max: 24 });
  const enforcement = typeof ctx.enforcement === "function" ? ctx.enforcement(offer.capability) : null;
  let action;
  if (offer.decision === "deny" && enforcement !== null && enforcement !== undefined && !canRestrict(enforcement)) action = "warn";
  else if (offer.decision === "allow") action = ctx.timing === "before" ? "allow" : "trust";
  else if (offer.decision === "deny") action = ctx.timing === "before" && same ? "deny" : offer.capability === "net" ? "cut_net" : "restrict";
  else action = "ask";
  const explicitCap = !same && action !== "cut_net";
  const label = t(`prompt.choice.${action}${explicitCap ? ".cap" : ""}`, { cap });
  let term = "";
  if (offer.term?.type === "forever") term = t("prompt.choice.forever");
  else if (offer.term?.type === "until_reboot") term = t("offer.term.until_reboot");
  else if (offer.term?.type === "until") term = t("offer.term.until", {
    time: fmtMoment(offer.term.utc_ms, ctx.nowUtcMs, { timeZone: ctx.timeZone, seconds: false }),
  });
  return { label, term, action };
}

/** Pages preserve every displayed character; unlike an ellipsis they never conceal the rest of a detail. */
export function promptDetailChunks(text, limit = 150) {
  const points = [...String(text)];
  const size = Math.max(24, Math.floor(Number.isFinite(limit) ? limit : 150));
  const chunks = [];
  for (let offset = 0; offset < points.length;) {
    let end = Math.min(points.length, offset + size);
    if (end < points.length) {
      const space = points.lastIndexOf(" ", end - 1);
      if (space > offset + size / 2) end = space + 1;
      // A visible control-code marker remains one piece (for example [U+202E]).
      const prefix = points.slice(offset, end).join("");
      const open = prefix.lastIndexOf("[U+");
      if (open >= 0 && prefix.indexOf("]", open) < 0 && open > 0) end = offset + [...prefix.slice(0, open)].length;
    }
    chunks.push(points.slice(offset, end).join(""));
    offset = end;
  }
  return chunks.length > 0 ? chunks : [""];
}

/**
 * @param {HTMLElement} container
 * @param {{ store: object, client: object, onOpenRecord?: (seq: number) => void, popup?: boolean }} app
 */
export function createPromptStack(container, app) {
  const { store, client } = app;
  let collapsed = false;
  let frontSeq = null;
  let guardUntil = 0;
  let known = new Set();
  const removals = new Map();
  /** @type {{ seq: number, expires: number, node: Text }[]} */
  let timers = [];
  let collapsedTimer = null;
  let placedTop = null;
  let placeFrame = 0;
  // In a low window the card cannot stand below the top band without lying over its side column
  // (the sources, «what is seen», «how to read»). There it waits folded into its pill, countdown
  // in view, until the band scrolls away or the person opens it. `roomy`: the card fits below the
  // band; `opened`: the person opened the pill or works inside the card, so it is not folded again.
  let roomy = true;
  let opened = false;
  let motionIdentity = "";
  let detailKey = null;
  let detailPage = 0;
  let choicePage = 0;
  let choiceSizing = null;
  const choiceCanvas = document.createElement("canvas").getContext("2d");

  function pagesFor(prompt, context, t) {
    if (!choiceSizing || !choiceCanvas) return partitionPromptChoices(prompt.offers.map(() => 1), Infinity);
    const measure = (text, font, spacing) => {
      choiceCanvas.font = font;
      return choiceCanvas.measureText(text).width + Math.max(0, [...text].length - 1) * spacing;
    };
    const widths = prompt.offers.map((offer) => {
      const text = compactOfferText(offer, context, t);
      return Math.ceil(Math.max(measure(text.label, choiceSizing.labelFont, choiceSizing.labelSpacing),
        measure(text.term, choiceSizing.termFont, choiceSizing.termSpacing)) + choiceSizing.padding + 4);
    });
    return partitionPromptChoices(widths, choiceSizing.width, choiceSizing.gap);
  }

  /** Re-measure only after layout/font changes; a second render settles before paint. */
  function fitChoices() {
    const row = container.querySelector(".pcard__actions");
    const button = row?.querySelector(".pcard__choice");
    const label = button?.querySelector(".pcard__choice-label");
    const term = button?.querySelector(".pcard__choice-term");
    if (!row || !button || !label) return false;
    const rowCss = getComputedStyle(row), buttonCss = getComputedStyle(button);
    const labelCss = getComputedStyle(label), termCss = getComputedStyle(term ?? label);
    const font = (css) => `${css.fontWeight} ${css.fontSize} ${css.fontFamily}`;
    const next = {
      width: row.clientWidth, gap: parseFloat(rowCss.columnGap) || 0,
      padding: [buttonCss.paddingLeft, buttonCss.paddingRight, buttonCss.borderLeftWidth, buttonCss.borderRightWidth].reduce((sum, value) => sum + (parseFloat(value) || 0), 0),
      labelFont: font(labelCss), termFont: font(termCss),
      labelSpacing: parseFloat(labelCss.letterSpacing) || 0, termSpacing: parseFloat(termCss.letterSpacing) || 0,
      fonts: document.fonts?.status ?? "loaded",
    };
    next.key = JSON.stringify(next);
    if (choiceSizing?.key === next.key) return false;
    choiceSizing = next;
    return true;
  }
  document.fonts?.ready.then(() => { choiceSizing = null; refresh(); });

  /** Where the top of the stack goes, and whether the card fits there without covering the band. */
  function measure() {
    const mast = parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--mast-h")) || 56;
    const demo = parseFloat(getComputedStyle(document.body).getPropertyValue("--demo-h")) || 0;
    const band = document.querySelector("#view .ov__top");
    const bandBottom = band ? band.getBoundingClientRect().bottom : null;
    const highest = mast + 16;
    const below = bandBottom !== null ? bandBottom + 16 : highest;
    const lowest = window.innerHeight - demo - 16 - STACK_MIN_PX;
    const top = Math.round(Math.max(highest, Math.min(below, lowest)));
    return { top, roomy: bandBottom === null || top >= Math.floor(bandBottom) };
  }

  /** Keeps the top of the stack below the top band of the view while the band is on screen. */
  function place() {
    placeFrame = 0;
    if (app.popup) return;
    const next = measure();
    if (next.top !== placedTop) {
      placedTop = next.top;
      setVar(container, "--pstack-top", `${next.top}px`);
    }
    if (container.contains(document.activeElement) && container.querySelector(".pcard")) opened = true;
    if (next.roomy !== roomy) {
      roomy = next.roomy;
      refresh();
    }
  }
  if (!app.popup) {
    const later = () => { if (!placeFrame) placeFrame = window.requestAnimationFrame(place); };
    window.addEventListener("scroll", later, { passive: true });
    window.addEventListener("resize", () => { refresh(); later(); });
  } else window.addEventListener("resize", refresh);

  /**
   * Removes an answered or closed card after a while. The removal names the prompt by seq AND
   * nonce: when the service replaces the question meanwhile (same seq, new nonce), the timer of
   * the old one touches nothing.
   */
  function scheduleRemoval(entry) {
    const { seq, nonce } = entry.prompt;
    const key = `${seq}:${nonce}:${entry.phase}`;
    if (removals.has(key)) return;
    const delay = entry.phase === "accepted" ? REMOVE_ACCEPTED_MS : REMOVE_CLOSED_MS;
    removals.set(key, window.setTimeout(() => {
      removals.delete(key);
      store.dispatch({ type: "prompt/remove", seq, nonce });
    }, delay));
  }

  async function decide(seq, nonce, offerIndex) {
    if (performance.now() < guardUntil) return;
    const state = store.getState();
    const entry = state.prompts.find((item) => item.prompt.seq === seq && item.prompt.nonce === nonce);
    if (!entry || entry.phase !== "idle") return;
    const prompt = entry.prompt;
    const offer = prompt.offers[offerIndex];
    if (!offer) return;
    store.dispatch({ type: "prompt/sending", seq, nonce, offer: offerIndex, mono: clock.mono() });
    try {
      // The one request timeout (transport/timeout.js): the "no reply" text names the same seconds.
      const reply = await client.request({
        type: "decide",
        command: {
          seq: prompt.seq, nonce: prompt.nonce, policy_version: currentPolicyVersion(state), subject: prompt.subject,
          capability: offer.capability, decision: offer.decision, term: offer.term,
        },
      }, { timeoutMs: REQUEST_TIMEOUT_MS });
      store.dispatch({ type: "prompt/result", seq, nonce, result: reply, mono: clock.mono() });
    } catch (error) {
      const errorCode = String(error?.code ?? "internal");
      if (errorCode === "no_reply") store.dispatch({ type: "prompt/no_reply", seq, nonce, mono: clock.mono() });
      else if (errorCode === "not_connected" || errorCode === "bad_request") store.dispatch({ type: "prompt/notice", seq, nonce, code: errorCode, mono: clock.mono() });
      else store.dispatch({ type: "prompt/result", seq, nonce, result: { error: { code: errorCode } }, mono: clock.mono() });
    }
  }

  /** Title sentence of a card. The capability is the prompt's own (Prompt.capability), never guessed. */
  function titleOf(entry, state, t, nowUtcMs) {
    const capability = entry.prompt.capability ?? null;
    const record = recordBySeq(state, entry.prompt.seq);
    if (record) {
      const described = describeRecord(record, t, { nowUtcMs, processName: processNameResolver(state.records) });
      return { parts: described.sentence, capability, alternatives: described.alternatives };
    }
    const name = appDisplayName(entry.prompt.app);
    // nothing offered: a message for the record, not "your decision is needed"
    const info = isInfoPrompt(entry.prompt) ? ".info" : "";
    return {
      parts: name ? t.parts(`prompt.title.generic${info}`, { app: ext(name) }) : t.parts(`prompt.title.noapp${info}`),
      capability,
      alternatives: [],
    };
  }

  function timerNode(entry, nowUtcMs) {
    const node = document.createTextNode(fmtCountdown(remainingMs(entry, nowUtcMs)));
    timers.push({ entry, node });
    return node;
  }

  function bandOf(entry, state) {
    return promptBand(entry.prompt.timing, enforcementReader(state)(entry.prompt.capability));
  }

  function buildBand(entry, state, t, nowUtcMs, extra) {
    const band = bandOf(entry, state);
    const running = entry.phase === "idle" || entry.phase === "sending";
    // An hourglass and the time left: no word, so the band's state word keeps one line in both
    // languages. The number is a text node that ticks in place.
    // "До действия · предотвращено": when the card is narrow the two halves stand on two lines
    // (components.css), not broken wherever the words run out.
    const [lead, ...rest] = t(band.key).split(" · ");
    return h("header", { class: "pcard__band" },
      mark(band.state, { size: 14 }),
      h("span", { class: "sword" }, rest.length === 0 ? lead
        : [h("span", { class: "pcard__half" }, lead), h("span", { class: "pcard__sep" }, " · "), h("span", { class: "pcard__half" }, rest.join(" · "))]),
      running
        ? h("span", { class: "pcard__timer", role: "timer", "aria-label": t("prompt.timer.label"), title: t("prompt.timer.label") },
          icon("hourglass", { size: 14 }), h("b", null, timerNode(entry, nowUtcMs)))
        : null,
      extra ?? null);
  }

  function detailPages(entry, state, t, nowUtcMs) {
    const prompt = entry.prompt;
    const title = titleOf(entry, state, t, nowUtcMs);
    const enforcement = enforcementReader(state);
    const pages = [];
    const width = container.getBoundingClientRect().width || (app.popup ? window.innerWidth : 330);
    const limit = width >= 500 ? 220 : 150;
    const add = (heading, text, external = false) => {
      for (const chunk of promptDetailChunks(text, limit)) pages.push({ heading, text: chunk, external });
    };
    if (entry.notice) add(t("prompt.details.result"), noticeText(entry, t));
    if (entry.phase === "accepted") add(t("prompt.details.result"), acceptedText(entry, t));
    if (entry.phase === "closed" || entry.phase === "expired") add(t("prompt.details.result"),
      entry.phase === "expired" ? `${t("prompt.expired")} ${timeoutPhrase(prompt, t)}`
        : entry.closed ? promptClosedText(entry.closed, prompt, t)
          : entry.error ? ipcErrorText(entry.error, t) : t("prompt.closed"));
    add(t("prompt.details.event"), partsToText(title.parts));
    if (prompt.app?.path) add(t("prompt.details.path"), safeText(prompt.app.path), true);
    const signature = signatureWording(prompt.app);
    add(t("prompt.details.identity"), [t(signature.key), signature.subject ? safeText(signature.subject) : null,
      prompt.app?.run_as ? `${t("identity.run_as")}: ${safeText(prompt.app.run_as)}` : null,
      prompt.app?.md5 ? `MD5: ${safeText(prompt.app.md5)}` : null].filter(Boolean).join("; "), true);
    const reasons = riskReasons(prompt.risk, t).map((reason) => reason.label ?? partsToText(unknownCodeParts("reason", reason.code, t)));
    if (reasons.length > 0) add(t("prompt.why"), reasons.join("; "));
    const alternatives = riskAlternatives(prompt.risk, t, title.alternatives)
      .map((alternative) => alternative.label ?? partsToText(unknownCodeParts("alt", alternative.code, t)));
    if (alternatives.length > 0) add(t("prompt.alt"), alternatives.join("; "));
    const choices = prompt.offers.map((offer) => offerLabel(offer, { timing: prompt.timing, primary: prompt.capability, nowUtcMs, enforcement }, t));
    const effects = offerNotes(prompt).map((key) => t(key));
    if (choices.length > 0 || effects.length > 0) add(t("prompt.details.choices"), [...choices, ...effects].join(". "));
    const withheld = (Array.isArray(prompt.withheld) ? prompt.withheld : []).map((item) =>
      `${offerLabel({ capability: item.capability, decision: item.decision, term: null },
        { timing: prompt.timing, primary: prompt.capability, nowUtcMs }, t)} — ${reasonWords(item.reason, t)}`);
    if (withheld.length > 0) add(t("prompt.withheld.title"), withheld.join(". "));
    if (!isInfoPrompt(prompt)) {
      const scope = [];
      if (prompt.subject?.app && prompt.subject.app.toLowerCase() !== prompt.app?.path?.toLowerCase()) scope.push(`${t("prompt.scope.lead")}: ${safeText(prompt.subject.app)}`);
      if (prompt.subject?.sha256) scope.push(`${t("prompt.scope.hash")}. SHA-256: ${safeText(prompt.subject.sha256)}`);
      if (prompt.subject?.signer) scope.push(`${t("prompt.scope.signer")}: ${safeText(prompt.subject.signer)}`);
      if (prompt.subject?.service) scope.push(`${t("prompt.scope.service")}: ${safeText(prompt.subject.service)}`);
      if (prompt.scope === "user" || prompt.scope === "machine") scope.push(t(`prompt.account.${prompt.scope}`));
      if (scope.length > 0) add(t("prompt.details.scope"), scope.join("; "), true);
    }
    add(t("prompt.details.record"), `${t("prompt.record", { seq: String(prompt.seq) })}. ${timeoutPhrase(prompt, t)}`);
    return pages;
  }

  function buildDetail(entry, state, t, nowUtcMs) {
    const pages = detailPages(entry, state, t, nowUtcMs);
    detailPage = Math.max(0, Math.min(detailPage, pages.length - 1));
    const page = pages[detailPage];
    return [
      h("div", { class: "pcard__detail", "aria-live": "polite", "aria-atomic": "true" },
        h("h3", { class: "pcard__title pcard__detail-title", tabindex: "-1", dataset: { focusKey: "pc:detail:title" } }, page.heading),
        h("p", { class: "pcard__detail-text" }, page.external ? extText(page.text, { t }) : page.text),
        app.onOpenRecord && recordBySeq(state, entry.prompt.seq) && page.heading === t("prompt.details.event")
          ? h("button", { class: "btn--link", type: "button", dataset: { focusKey: `pc:${entry.prompt.seq}:rec` },
            on: { click: () => app.onOpenRecord(entry.prompt.seq) } }, t("prompt.record", { seq: String(entry.prompt.seq) })) : null),
      h("nav", { class: "pcard__detail-nav", "aria-label": t("prompt.details.pages") },
        h("button", { class: "btn--link", type: "button", dataset: { focusKey: "pc:detail:back" }, on: { click: () => {
          detailKey = null; refresh(); container.querySelector(".pcard__title")?.focus({ preventScroll: true });
        } } }, icon("arrow", { size: 14 }), t("prompt.details.back")),
        h("button", { class: "iconbtn", type: "button", disabled: detailPage === 0 ? true : null,
          "aria-label": t("prompt.details.previous"), dataset: { focusKey: "pc:detail:prev" }, on: { click: () => { detailPage -= 1; refresh(); } } }, "←"),
        h("span", { class: "pcard__page", role: "status", "aria-live": "polite" }, t("prompt.details.page", { n: detailPage + 1, total: pages.length })),
        h("button", { class: "iconbtn", type: "button", disabled: detailPage === pages.length - 1 ? true : null,
          "aria-label": t("prompt.details.next"), dataset: { focusKey: "pc:detail:next" }, on: { click: () => { detailPage += 1; refresh(); } } }, "→")),
    ];
  }

  function briefNotice(entry, t) {
    const key = `prompt.notice.${entry.notice}`;
    return t.has(key) ? t(key) : t("prompt.notice.unknown", { code: safeText(entry.notice, { max: 24 }) });
  }

  function buildFront(entry, state, status, t, nowUtcMs, more) {
    const prompt = entry.prompt;
    const band = bandOf(entry, state);
    const enforcement = enforcementReader(state);
    const connected = canDecide(state);
    const primary = primaryOfferIndex(prompt);
    const titleId = `pc-title-${prompt.seq}`;
    const idle = entry.phase === "idle";
    const active = idle || entry.phase === "sending";
    const fullTitle = titleOf(entry, state, t, nowUtcMs);
    const capKey = `cap.short.${prompt.capability}`;
    const capability = t.has(capKey) ? t(capKey) : safeText(prompt.capability, { max: 32 });
    const briefTitle = prompt.timing === "before" && band.state !== "unknown"
      ? t(isInfoPrompt(prompt) ? "prompt.compact.before.info" : prompt.capability === "net" ? "prompt.compact.before.net" : "prompt.compact.before", { cap: capability })
      : t(`prompt.compact.${["after", "suspicion", "protection_problem"].includes(prompt.timing) ? prompt.timing : "unknown"}`, { cap: capability });
    const event = recordBySeq(state, prompt.seq)?.body?.observation?.kind;
    const endpoint = event?.type === "network_attempt" && event.remote_address
      ? fmtEndpoint(event.remote_address, event.remote_port) : null;
    const networkDeny = prompt.offers.some((offer) => offer.capability === "net" && offer.decision === "deny" && canRestrict(enforcement("net")));
    const collapse = app.popup ? null : h("button", {
      class: "iconbtn pcard__x", type: "button", "aria-label": t("prompt.collapse"), dataset: { focusKey: "pc:collapse" },
      on: { click: () => { collapsed = true; refresh(); } },
    }, icon("chevron", { size: 16 }));
    const key = `${prompt.seq}:${prompt.nonce}`;
    const showingDetail = detailKey === key;
    let body;
    if (showingDetail) body = buildDetail(entry, state, t, nowUtcMs);
    else {
      const signature = signatureWording(prompt.app);
      const identity = prompt.app ? h("div", { class: ["pcard__identity", `cat--${appCategory(prompt.app)}`] },
        h("span", { class: "ident__tile", "aria-hidden": "true" }, icon(CATEGORY_ICON[appCategory(prompt.app)] ?? "process", { size: 20 })),
        h("div", { class: "pcard__identity-text" },
          identityHint(h("strong", { class: "pcard__name" }, extText(fileNameOf(prompt.app.path ?? "") || "?", { max: 32, t })), prompt.app, { t }),
          h("span", { class: `pcard__signature sig--${signature.state}`, title: t(signature.titleKey) },
            icon(signature.state === "trusted" ? "seal" : signature.state === "unknown" ? "sigunknown" : "unsigned", { size: 13 }), t(signature.key)))) : null;
      let critical = null;
      if (entry.phase === "accepted") critical = t("prompt.accepted");
      else if (entry.phase === "expired") critical = `${t("prompt.expired")} ${timeoutPhrase(prompt, t)}`;
      else if (entry.phase === "closed") critical = entry.error
        ? briefNotice({ ...entry, notice: entry.error }, t) : t("prompt.closed");
      else if (entry.notice) critical = briefNotice(entry, t);
      else if (!connected) critical = t("prompt.compact.offline");
      else if (entry.phase === "sending") critical = t("prompt.compact.sending");
      else if (prompt.offers.length === 0) critical = t("offer.none");
      else if (prompt.timing === "before" && band.state === "unknown") critical = t("prompt.say.before_unconfirmed");
      const context = { timing: prompt.timing, primary: prompt.capability, nowUtcMs, enforcement };
      const pages = pagesFor(prompt, context, t);
      const choicePages = pages.length;
      choicePage = Math.min(choicePage, choicePages - 1);
      const choices = pages[choicePage];
      const actions = active && choices.length > 0 ? h("div", { class: "pcard__actions" }, choices.map((index) => {
        const offer = prompt.offers[index];
        const ctx = context;
        const text = compactOfferText(offer, ctx, t);
        return h("button", { class: ["btn", "pcard__choice", index === primary ? "btn--primary" : null], type: "button",
          disabled: !idle || !connected ? true : null, "aria-label": offerLabel(offer, ctx, t),
          "aria-description": offer.capability === "net" && offer.decision === "allow" ? t("prompt.net.reconnect")
            : offer.capability === "net" && offer.decision === "deny" && networkDeny ? t("prompt.net.cut") : null,
          title: [offerLabel(offer, ctx, t), offer.capability === "net" && offer.decision === "allow" ? t("prompt.net.reconnect")
            : offer.capability === "net" && offer.decision === "deny" && networkDeny ? t("prompt.net.cut") : null].filter(Boolean).join(". "),
          "aria-pressed": entry.phase === "sending" && entry.chosen === index ? "true" : null,
          dataset: { focusKey: `pc:${prompt.seq}:${prompt.nonce}:${index}`, offerIndex: index },
          on: { click: () => decide(prompt.seq, prompt.nonce, index) } },
        h("span", { class: "pcard__choice-label" }, text.label),
        text.term ? h("span", { class: "pcard__choice-term" }, text.term) : null);
      })) : null;
      const dismiss = !active && entry.phase !== "accepted" ? h("div", { class: "pcard__actions" },
        h("button", { class: "btn", type: "button", dataset: { focusKey: `pc:${prompt.seq}:dismiss` },
          on: { click: () => store.dispatch({ type: "prompt/remove", seq: prompt.seq, nonce: prompt.nonce }) } }, t("prompt.dismiss"))) : null;
      body = [identity,
        h("h3", { class: "pcard__title", id: titleId, tabindex: "-1", title: partsToText(fullTitle.parts),
          dataset: { focusKey: `pc:${prompt.seq}:title` } }, briefTitle),
        endpoint ? h("p", { class: "pcard__endpoint" }, icon("net", { size: 13 }), extText(endpoint, { max: 50, t })) : null,
        critical ? h("p", { class: ["pcard__critical", entry.phase === "accepted" ? "s-live" : "s-attention"],
          role: entry.notice ? "alert" : "status" }, mark(entry.phase === "accepted" ? "live" : "unknown", { size: 14 }), h("span", null, critical)) : null,
        actions, dismiss,
        active && !critical ? h("p", { class: "pcard__foot" }, icon("clock", { size: 13 }), h("span", null, timeoutPhrase(prompt, t))) : null,
        h("div", { class: "pcard__toolbar" },
          h("button", { class: "btn--link", type: "button", dataset: { focusKey: `pc:${prompt.seq}:details` }, on: { click: () => {
            detailKey = key; detailPage = 0; refresh(); container.querySelector(".pcard__title")?.focus({ preventScroll: true });
          } } }, icon("info", { size: 14 }), t("prompt.details")),
          active && !isInfoPrompt(prompt) && (prompt.scope === "machine" || prompt.scope === "user")
            ? h("span", { class: "pcard__scope-badge", title: t(`prompt.account.${prompt.scope}`), tabindex: "0" },
              icon("user", { size: 13 }), t(`prompt.scope.short.${prompt.scope}`)) : null,
          choicePages > 1 && active ? h("nav", { class: "pcard__choice-nav", "aria-label": t("prompt.details.choices") },
            h("button", { class: "iconbtn", type: "button", disabled: choicePage === 0 ? true : null,
              "aria-label": t("prompt.choices.previous"), dataset: { focusKey: "pc:choices:prev" },
              on: { click: () => { choicePage -= 1; refresh(); } } }, "←"),
            h("span", { class: "pcard__page", role: "status" }, t("prompt.choices.page", { n: choicePage + 1, total: choicePages })),
            h("button", { class: "iconbtn", type: "button", disabled: choicePage === choicePages - 1 ? true : null,
              "aria-label": t("prompt.choices.next"), dataset: { focusKey: "pc:choices:next" },
              on: { click: () => { choicePage += 1; refresh(); } } }, "→")) : null),
      ];
    }
    return h("article", { class: ["pcard", "pcard--compact", showingDetail ? "pcard--details" : null, `s-${band.state}`],
      "aria-labelledby": showingDetail ? null : titleId, "aria-label": showingDetail ? t("prompt.details") : null, dataset: { seq: prompt.seq } },
    buildBand(entry, state, t, nowUtcMs, [more, collapse]), h("div", { class: "pcard__in" }, body));
  }
  let last = null;
  /** @type {{ records: object[], key: string, parts: string[] }|null} what the shown cards take from the records */
  let titleMemo = null;
  function refresh() {
    if (last) update(last.state, last.status, last.nowUtcMs, last.t);
  }

  function update(state, status, nowUtcMs, t) {
    last = { state, status, nowUtcMs, t };
    const entries = state.prompts;

    // expiry (monotonic clock) and clean-up
    const monoNow = clock.mono();
    for (const entry of entries) {
      if ((entry.phase === "idle" || entry.phase === "sending") && remainingMs(entry, nowUtcMs, monoNow) <= 0) {
        store.dispatch({ type: "prompt/expire", seq: entry.prompt.seq, nonce: entry.prompt.nonce, mono: monoNow });
        return;
      }
      if (entry.phase === "accepted" || entry.phase === "closed" || entry.phase === "expired") scheduleRemoval(entry);
    }

    // Announce new questions in ONE message (several announcements in a row would cut each other
    // off in the live region); never move the focus to them. A replaced prompt (same seq, new nonce)
    // is a new question.
    const keyOf = (entry) => `${entry.prompt.seq}:${entry.prompt.nonce}`;
    const fresh = entries.filter((entry) => !known.has(keyOf(entry)) && entry.phase === "idle");
    if (fresh.length > 0) {
      const first = fresh[0];
      const params = { band: t(bandOf(first, state).key), title: partsToText(titleOf(first, state, t, nowUtcMs).parts) };
      announce(fresh.length === 1 ? t("prompt.announce", params) : t("prompt.announce.many", { ...params, n: fresh.length }));
    }
    known = new Set(entries.map(keyOf));
    if (entries.length === 0) {
      collapsed = false;
      opened = false;
    }
    if (!app.popup) roomy = measure().roomy;
    // Small work areas use an in-flow question panel. Its folded queue stays visible
    // above the view, without reserving a side column or covering the answer fields.
    const compact = !app.popup && (window.innerWidth < 1000 || window.innerHeight < 640);
    const folded = collapsed || (!app.popup && (compact || !roomy) && !opened);
    const inline = !app.popup && (compact || folded);

    const front = entries[0] ?? null;
    const frontIdentity = front ? `${front.prompt.seq}:${front.prompt.nonce}` : null;
    const frontChanged = frontIdentity !== frontSeq;
    if (frontChanged) {
      frontSeq = frontIdentity;
      guardUntil = performance.now() + GUARD_MS;
      detailKey = null;
      detailPage = 0;
      choicePage = 0;
    }

    // A queue counter replaces stacked previews, so the current question keeps its height.
    const rest = entries.length - 1;
    const enforcement = enforcementReader(state);
    // What the shown cards take from the loaded records: whether the prompt's own record is loaded (the
    // link to it) and the title and alternatives described from it. Not the number of loaded records: a
    // busy journal would rebuild the card at every record, and a control that is replaced under an
    // assistive technology's hand (UI Automation Invoke) is gone before it is pressed.
    // Worked out again only when the records, the cards shown or the language changed, not at every tick.
    const shown = (folded ? [] : [front]).filter(Boolean);
    const titleKey = [t.locale, ...shown.map((entry) => `${entry.prompt.seq}:${entry.prompt.nonce}:${entry.record ? 1 : 0}`)].join("|");
    if (!titleMemo || titleMemo.records !== state.records || titleMemo.key !== titleKey) {
      titleMemo = {
        records: state.records, key: titleKey,
        parts: shown.map((entry) => {
          const title = titleOf(entry, state, t, nowUtcMs);
          return `${recordBySeq(state, entry.prompt.seq) ? 1 : 0}:${partsToText(title.parts)}:${JSON.stringify(title.alternatives)}`;
        }),
      };
    }
    const fromRecords = titleMemo.parts;
    const signature = [
      t.locale, collapsed, folded, inline, canDecide(state), detailKey, detailPage, choicePage, choiceSizing?.key, window.innerWidth, ...fromRecords,
      ...entries.map((entry) => [entry.prompt.seq, entry.prompt.nonce, entry.phase, entry.notice, entry.error, entry.closed, entry.rule, entry.ruleScope, entry.chosen, entry.record ? 1 : 0,
        ...[entry.prompt.capability, ...entry.prompt.offers.map((offer) => offer.capability)].map((capability) => enforcement(capability))].join(":")),
    ].join("|");

    const hadFocus = container.contains(document.activeElement);
    if (entries.length === 0) {
      if (container.__signature !== signature) {
        container.__signature = signature;
        timers = [];
        collapsedTimer = null;
        document.body.classList.remove("has-prompts", "has-inline-prompts", "has-folded-prompts");
        // The store has already removed the decision. Retain only its inert visual.
        if (hadFocus) document.getElementById("main")?.focus({ preventScroll: true });
        for (const node of [...container.children]) {
          if (node.classList.contains("motion-leaving")) continue;
          node.inert = true;
          node.setAttribute("aria-hidden", "true");
          node.classList.add("motion-leaving");
          leaveMotion(node, "prompt", () => node.remove());
        }
      }
      motionIdentity = "";
      return;
    }
    const nextMotionIdentity = `${front.prompt.seq}:${front.prompt.nonce}:${folded}:${inline}`;
    if (container.__signature !== signature) {
      for (const node of [...container.children]) cancelMotion(node);
    }
    const rebuilt = renderIfChanged(container, signature, () => {
      timers = [];
      collapsedTimer = null;
      document.body.classList.toggle("has-prompts", entries.length > 0 && !folded && !inline);
      document.body.classList.toggle("has-inline-prompts", entries.length > 0 && inline);
      document.body.classList.toggle("has-folded-prompts", entries.length > 0 && folded && inline);
      if (folded) {
        const soonest = entries.reduce((a, b) => (remainingMs(a, nowUtcMs, monoNow) <= remainingMs(b, nowUtcMs, monoNow) ? a : b));
        collapsedTimer = { entry: soonest, node: document.createTextNode(fmtCountdown(remainingMs(soonest, nowUtcMs, monoNow))) };
        return h("section", { class: "pstack", role: "region", "aria-label": t("prompt.region") },
          h("button", {
            class: "pstack__more", type: "button", "aria-expanded": "false", dataset: { focusKey: "pc:expand" },
            on: { click: () => {
              collapsed = false; opened = true; refresh();
              if (inline) { window.scrollTo(0, 0); container.querySelector(".pcard__title")?.focus({ preventScroll: true }); }
            } },
          }, mark(bandOf(entries[0], state).state, { size: 14 }), h("span", null, t("prompt.collapsed", { n: entries.length })),
          h("b", null, collapsedTimer.node)));
      }
      // The questions waiting behind the front card are counted in its band ("+2"), not in a pill
      // above it: a floating pill would cover the sources list in a window of ordinary height.
      const more = rest > 0
        ? h("button", {
          class: "pcard__more", type: "button", title: t("prompt.next"), "aria-label": `${t("prompt.more", { n: rest })}. ${t("prompt.next")}`,
          dataset: { focusKey: "pc:more" },
          on: { click: () => store.dispatch({ type: "prompt/back", seq: front.prompt.seq }) },
        }, h("b", { "aria-hidden": "true" }, `+${rest}`), h("span", { class: "sr" }, t("prompt.more", { n: rest })))
        : null;
      return h("section", { class: "pstack", role: "region", "aria-label": t("prompt.region") },
        buildFront(front, state, status, t, nowUtcMs, more));
    });

    if (rebuilt && hadFocus && (frontChanged || !container.contains(document.activeElement))) {
      const next = container.querySelector(".pcard__title") ?? container.querySelector("button") ?? document.getElementById("main");
      next?.focus({ preventScroll: true });
    }
    // A new front question always starts on its compact decision page.
    if (frontChanged && front && app.popup) window.scrollTo(0, 0);

    place();
    if (fitChoices()) { refresh(); return; }
    if (rebuilt && nextMotionIdentity !== motionIdentity) enterMotion(container.firstElementChild, "prompt");
    motionIdentity = nextMotionIdentity;

    // the countdowns tick in place: the cards are not rebuilt every second
    for (const item of [...timers, ...(collapsedTimer ? [collapsedTimer] : [])]) {
      const text = fmtCountdown(remainingMs(item.entry, nowUtcMs, monoNow));
      if (item.node.data !== text) item.node.data = text;
    }
  }

  return {
    update,
    /** Moves keyboard focus to the front card. Returns false when there is none. */
    focus() {
      if (store.getState().prompts.length === 0) return false;
      const target = container.querySelector(".pcard__title") ?? container.querySelector(".pstack__more");
      if (!target) return false;
      target.focus();
      return true;
    },
    count: () => store.getState().prompts.length,
  };
}
