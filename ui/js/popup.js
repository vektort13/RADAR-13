// RADAR-13 · the stand-alone prompt window (popup.html).
//
// The host opens it when the service asks a question while the main window
// is hidden. It shows the same prompt cards as the main window (popup mode:
// no collapse button, wider paths) through the same transport, store and
// honesty rules. When the last open question is answered, expires or is
// closed by the service, the page asks the host to hide the window
// ({ t: "ui", action: "hide_window" }).
//
// A question answered in the main window closes here too: the service
// broadcasts prompt_closed to every page (transport/bridge.js, section 4).

import * as clock from "./clock.js";
import { createReadRequest } from "./read-request.js";
import { h, mount, renderIfChanged } from "./dom.js";
import { LOCALES, onLocaleChange, setLocale, translator } from "./i18n/index.js";
import { canDecide, createStore, recordBySeq, statusOf } from "./store.js";
import { createClient, selectTransport } from "./transport/index.js";
import { installSprite, mark } from "./components/marks.js";
import { createPromptStack } from "./components/prompt.js";
import { renderDemoBar } from "./components/shell.js";
import { applyPreferences } from "./preferences.js";
import { initMotion } from "./motion.js";

const params = new URLSearchParams(location.search);
const langParam = LOCALES.includes(params.get("lang") ?? "") ? params.get("lang") : null;

installSprite();
applyPreferences();
initMotion();
setLocale(langParam ?? "ru");

const store = createStore();
const transport = selectTransport();
store.dispatch({ type: "transport", kind: transport.kind, scene: transport.scene });

let scheduled = false;
function schedule() {
  if (scheduled) return;
  scheduled = true;
  queueMicrotask(render);
}

const client = createClient(transport, {
  onEnvelope: (env) => store.dispatch({ type: "envelope", env, mono: clock.mono(), utc: clock.now() }),
  onDropped: () => store.dispatch({ type: "envelope/dropped" }),
  isConnected: () => canDecide(store.getState()),
});

const el = {
  head: document.getElementById("popup-head"),
  demo: document.getElementById("demo-flag"),
  prompts: document.getElementById("prompts"),
  idle: document.getElementById("idle"),
};

const prompts = createPromptStack(el.prompts, { store, client, popup: true });

// Read retries share the main window's cooldown and connection identity.
const eventsLoad = createReadRequest({ request: (message) => client.request(message), onChange: schedule });
let eventsEpoch = null;
/** Per-question loads exist only while that question is open, at most three attempts per connection. */
const askedRecords = new Map();
const RECORD_ATTEMPTS = 3;
const NO_FILTER = { capability: null, app: null, min_level: null };
function ensureEvents(state) {
  if (!canDecide(state) || state.heartbeat === null || state.heartbeatEpoch !== state.linkEpoch) return;
  const mono = clock.mono();
  if (!statusOf(state, mono).fresh) return;
  const epoch = `${state.heartbeat.boot}:${state.heartbeat.generation}:${state.linkEpoch}`;
  if (eventsEpoch !== epoch) {
    eventsEpoch = epoch;
    askedRecords.clear();
  }
  eventsLoad.update(epoch, { type: "get_events", before_seq: null, limit: 100, filter: NO_FILTER }, mono);
  const openSeqs = new Set(state.prompts.map((entry) => entry.prompt.seq));
  for (const seq of askedRecords.keys()) if (!openSeqs.has(seq) || recordBySeq(state, seq) !== null) askedRecords.delete(seq);
  // The window opens at the first question, after the records it is about were pushed: on a busy
  // journal they are older than the newest 100. Each open question's own record is asked for
  // directly, so the card can say what happened instead of «needs your decision».
  for (const entry of state.prompts) {
    const seq = entry.prompt.seq;
    if (recordBySeq(state, seq) !== null) continue;
    let pending = askedRecords.get(seq);
    if (!pending) {
      pending = { attempts: 0, load: null };
      pending.load = createReadRequest({ request: (message) => {
        pending.attempts += 1;
        return client.request(message);
      }, onChange: schedule });
      askedRecords.set(seq, pending);
    }
    if (pending.attempts >= RECORD_ATTEMPTS) continue;
    pending.load.update(epoch, { type: "get_events", before_seq: seq + 1, limit: 1, filter: NO_FILTER }, mono);
  }
}

/** What the window says when there is no question to show. */
function idleText(status, t) {
  switch (status.mode) {
    case "fresh": return { state: "live", title: t("prompt.popup.idle.title"), text: t("prompt.popup.idle.text") };
    case "no_transport": return { state: "unknown", title: t("panel.no_transport.title"), text: t("panel.no_transport.lead") };
    case "untrusted": return { state: "problem", title: t("panel.untrusted.title"), text: t("panel.untrusted.lead") };
    case "protocol_mismatch": return { state: "unknown", title: t("panel.mismatch.title"), text: t("panel.mismatch.lead") };
    case "no_service":
    case "lost": return { state: "problem", title: t("panel.no_service.title"), text: t("panel.no_service.a2") };
    case "stale": return { state: "unknown", title: t("strip.stale.tag"), text: t("strip.stale.say.noage") };
    default: return { state: "unknown", title: t("panel.connecting.title"), text: t("strip.connecting.say") };
  }
}

let localeKey = null;
let hadPrompts = false;

function render() {
  scheduled = false;
  const state = store.getState();
  if (!langParam && LOCALES.includes(state.host?.locale ?? "")) setLocale(state.host.locale);
  const t = translator();
  const now = clock.now();
  const status = statusOf(state, clock.mono());
  ensureEvents(state);

  if (localeKey !== t.locale) {
    localeKey = t.locale;
    document.documentElement.lang = t.locale;
    document.title = t("prompt.popup.title");
    mount(el.head, h("span", { class: "popup__word" }, "RADAR", h("b", null, "-13")), h("span", { class: "popup__what" }, t("prompt.popup.title")));
  }
  renderDemoBar(el.demo, transport, t);
  prompts.update(state, status, now, t);

  const open = state.prompts.length;
  const idle = open === 0 ? idleText(status, t) : null;
  renderIfChanged(el.idle, idle ? `${t.locale}|${idle.state}|${idle.title}|${idle.text}` : "", () => (idle
    ? h("div", { class: ["popup__idle", `s-${idle.state}`], role: "status" },
      h("b", null, mark(idle.state, { size: 16 }), " ", idle.title),
      h("p", null, idle.text))
    : []));

  // The last question went away: the window is no longer needed — but only when the service is
  // confirmed. Questions also vanish when something that is not the service answered (untrusted:
  // everything it said is dropped) or the link is lost; the window then stays and says so.
  if (hadPrompts && open === 0 && status.mode === "fresh") client.ui("hide_window");
  hadPrompts = open > 0 || (hadPrompts && status.mode !== "fresh");
}

onLocaleChange(schedule);
store.subscribe(schedule);
client.start();
render();
window.setInterval(render, 1000);
