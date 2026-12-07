// RADAR-13 · prompt cards: the questions of the service.
//
// The stack floats at the bottom right of the main window: the front card is
// open, the next one shows its band and title, the rest are counted ("+N").
// The same component fills the stand-alone prompt window (popup.html).
//
// HONESTY RULES kept here:
//   * buttons are generated ONLY from `prompt.offers`; a choice the service
//     did not offer does not exist, and the labels come from
//     sentences.js `offerLabel` (after the fact there is no "forbid");
//   * the band says when the question is asked relative to the action;
//   * the countdown is visible and the card says what stays in force when
//     nobody answers (`on_timeout` is never "allow");
//   * a refusal is shown in words, per IpcErrorCode; after `stale_policy`,
//     `elevation_required`, `policy_refused`, `store_full` and the other gate
//     refusals the card stays open and asks to look again;
//   * when the service closes a question (ServerMessage prompt_closed) the
//     buttons go away and the card says why, in words;
//   * next to a network restriction the card says that open connections are
//     cut, and next to a network allow that the program must reconnect itself
//     (docs/src/decisions/0010-network-restriction-honesty.md).
//
//   * a choice the service withholds (Prompt.withheld) is shown disabled,
//     with the reason in words; a denial the service cannot enforce for the
//     capability is worded as a warning, never as a block;
//   * the band of a "before" prompt shows a block only when the last
//     heartbeat says the capability is enforced before the fact;
//   * under the buttons a line says what the decision will be recorded for
//     (the SubjectMatch: path, file content, signer, service), and, from model
//     v5, a line says whose processes the rule will bind (Prompt.scope: this
//     account only, or every user of the computer); an accepted answer names
//     the same scope (DecisionResult.scope). `elevation_required` on a prompt
//     of scope "user" names its three possible causes, since only the code
//     arrives.
//
// Time: the countdown and the expiry run on the page's MONOTONIC clock
// (PromptEntry.deadlineMono, measured against the service's clock), so moving
// the computer's clock neither shortens nor extends the time to answer.
// Every action names the prompt by seq AND nonce: an answer to a prompt that
// the service has since replaced (same seq, new nonce) touches nothing.
//
// Place: in the main window the stack floats at the bottom right, in the column
// the blocks keep clear of while a card is open (shell.css). Its top never rises
// over the top band (the sources list and the other right-hand panels) while that
// band is on screen; the body of the front card scrolls and its buttons stay in
// view (sticky), so a long card is never cut without a cue.
//
// Focus: a new card never takes the keyboard focus (a key press must not
// answer a question the person has not read). It is announced through the
// polite live region, several new ones in one message; F6 moves the focus to
// the front card. When the focused card goes away the focus moves to the next
// card or back to the content.
//
//   const stack = createPromptStack(container, { store, client, onOpenRecord, popup: false });
//   stack.update(state, status, nowUtcMs, t);     on every state change and every second

import * as clock from "../clock.js";
import { announce, extText, h, parts, renderIfChanged, setVar } from "../dom.js";
import { fmtCountdown } from "../format.js";
import { ext, partsToText } from "../i18n/index.js";
import { enforcementOf } from "../model.js";
import {
  appDisplayName, describeRecord, ipcErrorText, isInfoPrompt, offerLabel, offerNotes, primaryOfferIndex, promptBand, promptClosedText,
  promptStatement, reasonWords, riskAlternatives, riskReasons, timeoutPhrase, unknownCodeParts,
} from "../sentences.js";
import { canDecide, currentPolicyVersion, processNameResolver, recordBySeq } from "../store.js";
import { REQUEST_TIMEOUT_MS } from "../transport/timeout.js";
import { appIdentity } from "./identity.js";
import { icon, mark } from "./marks.js";
import { cancelMotion, enterMotion, leaveMotion } from "../motion.js";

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

/** What a decision will be recorded for: the subject of the prompt, in words. */
function scopeLine(prompt, t) {
  const subject = prompt.subject;
  if (!subject || typeof subject.app !== "string") return null;
  const narrow = [];
  if (typeof subject.sha256 === "string") narrow.push(t("prompt.scope.hash"));
  if (typeof subject.signer === "string") narrow.push(["signer", subject.signer]);
  if (typeof subject.service === "string") narrow.push(["service", subject.service]);
  // The rule key is the path folded to lower case; the card shows the path as Windows reported it (as in the
  // who-block above) when it is the same path, and the key only when it is not.
  const received = typeof prompt.app?.path === "string" && prompt.app.path.toLowerCase() === subject.app.toLowerCase() ? prompt.app.path : subject.app;
  return h("p", { class: "pcard__scope" }, icon("scope", { size: 14 }),
    h("span", null,
      t("prompt.scope.lead"), " ",
      extText(received, { path: 48, t, class: "pcard__scopepath" }),
      narrow.map((item) => [
        "; ",
        typeof item === "string" ? item : [t(`prompt.scope.${item[0]}`), " ", extText(item[1], { max: 40, t })],
      ]),
      "."));
}

const GUARD_MS = 600;          // a card that has just come to the front ignores clicks for this long
const REMOVE_ACCEPTED_MS = 2600;
const REMOVE_CLOSED_MS = 12_000;
const MAX_REASONS = 3;
const STACK_MIN_PX = 280;     // in a low window the stack keeps at least this much height, even over the band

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
  /**
   * In a short card the buttons held at its foot would cover what the question is about: when the
   * title does not fit above them, they flow with the text instead and the card body scrolls to them.
   */
  function fitActions() {
    const inner = container.querySelector(".pcard:not(.pcard--peek) .pcard__in");
    const actions = inner?.querySelector(":scope > .pcard__actions");
    const title = inner?.querySelector(".pcard__title");
    if (!inner || !actions || !title) return;
    const contentTop = inner.getBoundingClientRect().top - inner.scrollTop;
    const titleBottom = title.getBoundingClientRect().bottom - contentTop;
    actions.classList.toggle("is-flow", titleBottom > inner.clientHeight - actions.offsetHeight);
  }

  if (!app.popup) {
    const later = () => { if (!placeFrame) placeFrame = window.requestAnimationFrame(() => { place(); fitActions(); }); };
    window.addEventListener("scroll", later, { passive: true });
    window.addEventListener("resize", () => { refresh(); later(); });
  }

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

  function buildFront(entry, state, status, t, nowUtcMs, more) {
    const prompt = entry.prompt;
    const band = bandOf(entry, state);
    const enforcement = enforcementReader(state);
    const title = titleOf(entry, state, t, nowUtcMs);
    const connected = canDecide(state);
    const primary = primaryOfferIndex(prompt);
    const withheld = Array.isArray(prompt.withheld) ? prompt.withheld : [];
    const reasons = riskReasons(prompt.risk, t).filter((reason) => reason.weight > 0).slice(0, MAX_REASONS);
    const alternatives = riskAlternatives(prompt.risk, t, title.alternatives);
    const notes = offerNotes(prompt);
    const titleId = `pc-title-${prompt.seq}`;
    const idle = entry.phase === "idle";

    let body;
    if (entry.phase === "accepted") {
      body = h("p", { class: "pcard__notice s-live", role: "status" }, mark("live", { size: 16 }),
        h("span", null, acceptedText(entry, t)));
    } else if (entry.phase === "closed" || entry.phase === "expired") {
      const text = entry.phase === "expired"
        ? `${t("prompt.expired")} ${timeoutPhrase(prompt, t)}`
        : entry.closed
          ? promptClosedText(entry.closed, prompt, t)
          : entry.error ? ipcErrorText(entry.error, t) : t("prompt.closed");
      body = [
        h("p", { class: "pcard__notice s-unknown", role: "status" }, mark("unknown", { size: 16 }), h("span", null, text)),
        h("div", { class: "pcard__actions" },
          h("button", { class: "btn", type: "button", dataset: { focusKey: `pc:${prompt.seq}:dismiss` },
            on: { click: () => store.dispatch({ type: "prompt/remove", seq: prompt.seq, nonce: prompt.nonce }) } }, t("prompt.dismiss"))),
      ];
    } else {
      const disabled = !idle || !connected;
      body = [
        entry.notice
          ? h("p", { class: "pcard__notice s-attention", role: "alert" }, mark("attention", { size: 16 }), h("span", null, noticeText(entry, t)))
          : null,
        !connected ? h("p", { class: "pcard__notice s-unknown", role: "status" }, mark("unknown", { size: 16 }), h("span", null, t("prompt.offline"))) : null,
        prompt.offers.length === 0
          ? h("p", { class: "pcard__notice s-unknown" }, mark("unknown", { size: 16 }), h("span", null, t(withheld.length > 0 ? "offer.none_withheld" : "offer.none")))
          : h("div", { class: "pcard__actions" }, prompt.offers.map((offer, index) =>
            h("button", {
              class: ["btn", index === primary ? "btn--primary" : null], type: "button",
              disabled: disabled ? true : null,
              "aria-pressed": entry.phase === "sending" && entry.chosen === index ? "true" : null,
              dataset: { focusKey: `pc:${prompt.seq}:${index}` },
              on: { click: () => decide(prompt.seq, prompt.nonce, index) },
            }, offerLabel(offer, { timing: prompt.timing, primary: title.capability, nowUtcMs, enforcement }, t)))),
        // What the service cannot do right now: named, disabled, with the reason (Prompt.withheld).
        withheld.length > 0
          ? h("ul", { class: "pcard__withheld", "aria-label": t("prompt.withheld.title") }, withheld.map((item) => h("li", null,
            h("span", { class: "pcard__wlabel" },
              offerLabel({ capability: item.capability, decision: item.decision, term: null },
                { timing: prompt.timing, primary: title.capability, nowUtcMs }, t)),
            h("span", { class: "pcard__wwhy" }, parts(t.parts("prompt.withheld.why", { reason: reasonWords(item.reason, t) }), { t })))))
          : null,
        notes.length > 0
          ? h("ul", { class: "pcard__notes" }, notes.map((key) => h("li", null, icon("net", { size: 14 }), h("span", null, t(key)))))
          : null,
        // what a decision would be recorded for, and whose processes it binds: only when there is a decision to make
        isInfoPrompt(prompt) ? null : scopeLine(prompt, t),
        isInfoPrompt(prompt) ? null : accountLine(prompt, t),
        entry.phase === "sending" ? h("p", { class: "pcard__foot", role: "status" }, mark("unknown", { size: 14 }), h("span", null, t("prompt.sending"))) : null,
        h("p", { class: "pcard__foot" }, icon("clock", { size: 14 }),
          h("span", null, timeoutPhrase(prompt, t), " ",
            app.onOpenRecord && recordBySeq(state, prompt.seq)
              ? h("button", { class: "btn--link", type: "button", dataset: { focusKey: `pc:${prompt.seq}:rec` },
                on: { click: () => app.onOpenRecord(prompt.seq) } }, t("prompt.record", { seq: String(prompt.seq) }))
              : h("span", { class: "tok" }, t("prompt.record", { seq: String(prompt.seq) })))),
      ];
    }

    const collapse = app.popup ? null : h("button", {
      class: "iconbtn pcard__x", type: "button", "aria-label": t("prompt.collapse"), dataset: { focusKey: "pc:collapse" },
      on: { click: () => { collapsed = true; refresh(); } },
    }, icon("chevron", { size: 16 }));

    return h("article", { class: ["pcard", `s-${band.state}`], "aria-labelledby": titleId, dataset: { seq: prompt.seq } },
      buildBand(entry, state, t, nowUtcMs, [more, collapse]),
      h("div", { class: "pcard__in" },
        appIdentity(prompt.app, { t, pathMax: app.popup ? 44 : 34, nameMax: 34 }),
        h("h3", { class: "pcard__title", id: titleId, tabindex: "-1", dataset: { focusKey: `pc:${prompt.seq}:title` } }, parts(title.parts, { t })),
        h("p", { class: "pcard__say" }, parts(promptStatement(prompt, title.capability, t, enforcement(prompt.capability)), { t })),
        reasons.length > 0 || alternatives.length > 0
          ? h("details", { class: "compact-details pcard__details" },
            h("summary", null, icon("info", { size: 14 }), t("prompt.why")),
            reasons.length > 0
              ? h("p", { class: "pcard__alt" },
                reasons.map((reason, index) => [index > 0 ? "; " : "", reason.label ?? parts(unknownCodeParts("reason", reason.code, t), { t })]), ".")
              : null,
            alternatives.length > 0
              ? h("p", { class: "pcard__alt" }, h("b", null, `${t("prompt.alt")}: `),
                alternatives.map((item, index) => [index > 0 ? ", " : "", item.label ?? parts(unknownCodeParts("alt", item.code, t), { t })]), ".")
              : null)
          : null,
        body));
  }

  function buildPeek(entry, state, t, nowUtcMs) {
    const band = bandOf(entry, state);
    const title = partsToText(titleOf(entry, state, t, nowUtcMs).parts);
    return h("article", { class: ["pcard", "pcard--peek", `s-${band.state}`], dataset: { seq: entry.prompt.seq } },
      buildBand(entry, state, t, nowUtcMs, null),
      h("button", {
        class: "pcard__peek", type: "button", "aria-label": `${t("prompt.bring")}: ${title}`, dataset: { focusKey: `pc:${entry.prompt.seq}:peek` },
        on: { click: () => store.dispatch({ type: "prompt/front", seq: entry.prompt.seq }) },
      }, h("span", { title }, title), icon("arrow", { size: 16 })));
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
    const frontChanged = (front?.prompt.seq ?? null) !== frontSeq;
    if (frontChanged) {
      frontSeq = front?.prompt.seq ?? null;
      guardUntil = performance.now() + GUARD_MS;
    }

    // The second card shows its band only when the window is tall enough; otherwise it is counted in "+N".
    const tall = app.popup || window.innerHeight >= 960;
    const peek = !folded && tall && entries.length > 1 ? entries[1] : null;
    const rest = entries.length - 1 - (peek ? 1 : 0);
    const enforcement = enforcementReader(state);
    // What the shown cards take from the loaded records: whether the prompt's own record is loaded (the
    // link to it) and the title and alternatives described from it. Not the number of loaded records: a
    // busy journal would rebuild the card at every record, and a control that is replaced under an
    // assistive technology's hand (UI Automation Invoke) is gone before it is pressed.
    // Worked out again only when the records, the cards shown or the language changed, not at every tick.
    const shown = (folded ? [] : [front, peek]).filter(Boolean);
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
      t.locale, collapsed, folded, inline, canDecide(state), tall, ...fromRecords,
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
          class: "pcard__more", type: "button", title: t("prompt.more", { n: rest }), dataset: { focusKey: "pc:more" },
          on: { click: () => store.dispatch({ type: "prompt/back", seq: front.prompt.seq }) },
        }, h("b", { "aria-hidden": "true" }, `+${rest}`), h("span", { class: "sr" }, t("prompt.more", { n: rest })))
        : null;
      return h("section", { class: "pstack", role: "region", "aria-label": t("prompt.region") },
        buildFront(front, state, status, t, nowUtcMs, more),
        peek ? buildPeek(peek, state, t, nowUtcMs) : null);
    });

    if (rebuilt && hadFocus && !container.contains(document.activeElement)) {
      const next = container.querySelector(".pcard__title") ?? container.querySelector("button") ?? document.getElementById("main");
      next?.focus({ preventScroll: true });
    }
    // A new front card is read from its top (band, program, what it did), never from where the
    // previous one was scrolled to: the window of the stand-alone popup scrolls as a whole.
    if (frontChanged && front && app.popup) window.scrollTo(0, 0);

    place();
    fitActions();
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
