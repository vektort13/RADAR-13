// RADAR-13 · the main window: wiring of transport, store, localisation,
// router, shell, prompt cards and the record drawer.
//
// =====================================================================
// COMPONENT API (stable; a view owner builds only from these pieces)
// =====================================================================
// dom.js        h(tag, attrs, ...children)  s(tag, attrs, ...children)  mount(node, ...children)
//               extText(raw, { path|max, t })   parts(tpParts, { t })   setVar(el, name, value)
//               renderIfChanged(container, signature, build)   announce(text)   focusable(root)
//               No innerHTML anywhere; `style`, `srcdoc` and on* attributes are refused (CSP).
// format.js     safeText, ellipsizePath, ellipsizeMiddle, fmtInt, fmtClock, fmtClockRange,
//               fmtDateTime, fmtMoment, fmtAge, fmtDuration, fmtCountdown, fmtHash, fmtEndpoint
// i18n          createTranslator(locale) -> t(key, params), t.parts(key, params), t.has(key), t.locale
//               ext(raw) marks an external string, code(token) a monospace token.
//               One dictionary per view and language: i18n/{ru,en}/<view>.js; keys "<view>.*".
// store.js      statusOf(state, mono)          THE freshness decision; only mode "fresh" may show "working"
//               sourceRows / coverageSummary   unknown rows whenever the status is not fresh
//               recordBySeq, processNameResolver, currentPolicyVersion, canDecide
// sentences.js  describeRecord(record, t, ctx) -> { state, sentence, meta, family, alternatives, span, ... }
//               signatureWording(app), offerLabel(offer, ctx, t), ipcErrorText(code, t), promptClosedText(...)
// components/
//   marks.js      mark(state, { size, label }), icon(name, { size, label }), CAPABILITY_ICON, installSprite()
//   identity.js   appIdentity(app, { t, pathMax, nameMax }), signerMark(app, t)
//   states.js     statePanel(config), emptyState(title, text), loadingState(text), placeholderView(n, id, t)
//   segmented.js  segmented({ label, options, value, onChange, mono, focusKey })
//   table.js      table({ caption, columns, rows, rowClass, tight, pageSize })
//   tooltip.js    showTip(content, where), hideTip(), hint(element, text)
//   toast.js      toast(message, { state })
//   answers.js    renderAnswers(whatSlot, howSlot, model, t)
//   sources.js    renderSources(slot, { status, nowUtcMs, heartbeat, rows }, t)
//   chart.js      createActivityChart(host, { onPin, onPinHover }) -> { update, light, summary, destroy }
//   feedlist.js   renderFeed(slot, model, t), lightFeedRow(slot, seq), focusFeedRow(slot, seq)
//   prompt.js     createPromptStack(container, { store, client, onOpenRecord, popup }) -> { update, focus, count }
//   drawer.js     createDrawer(container, { store, onToggle }) -> { setFolded, update, isOpen }
//   shell.js      VIEWS, renderSpine, renderNav, renderMeta, renderStrip, renderDemoBar
// views/<id>.js  createView(container, app) -> { update({ state, status, nowUtcMs, t, loads }), destroy() }
//               app: { store, client, openRecord(seq, foldedCount) }
//
// =====================================================================
// SCREENS
// =====================================================================
// What the sheet shows is decided here from `statusOf` and nothing else:
//   no_transport                 "open this window through the RADAR-13 program"
//   untrusted                    LOUD: something that is not the service answered; nothing is shown
//   protocol_mismatch            service and interface of different versions
//   no_service / lost / connecting, no data yet    the matching panel
//   no_service / lost / connecting / stale, with data   the view, under the status strip; every
//                                status surface in the view uses the unknown presentation
//   fresh                        the view
// Sample data appears only with the demo transport (?demo=1 outside the host), always under the
// persistent «ДЕМО · данные вымышлены» bar.

import * as clock from "./clock.js";
import { activityWindow } from "./activity.js";
import { createReadRequest } from "./read-request.js";
import { announce, focusable, h, mount, parts } from "./dom.js";
import { ext, LOCALES, onLocaleChange, setLocale, translator } from "./i18n/index.js";
import { canDecide, coverageSummary, createStore, statusOf, recordBySeq } from "./store.js";
import { linkedRecord } from "./record-link.js";
import { createClient, selectTransport, UI_VERSION } from "./transport/index.js";
import { createDrawer } from "./components/drawer.js";
import { icon, installSprite } from "./components/marks.js";
import { createPromptStack } from "./components/prompt.js";
import { renderDemoBar, renderMeta, renderNav, renderSpine, renderStrip, VIEWS } from "./components/shell.js";
import { statePanel } from "./components/states.js";
import { createView as createOverview } from "./views/overview.js";
import { createView as createApps } from "./views/apps.js";
import { createView as createHistory } from "./views/history.js";
import { createView as createRemote } from "./views/remote.js";
import { createView as createHealth } from "./views/health.js";
import { createView as createSettings } from "./views/settings.js";
import { applyPreferences, preferences } from "./preferences.js";
import { enterView, initMotion } from "./motion.js";

const VIEW_FACTORIES = { overview: createOverview, apps: createApps, history: createHistory, remote: createRemote, health: createHealth, settings: createSettings };
const EVENTS_LIMIT = 500;

const params = new URLSearchParams(location.search);
const langParam = LOCALES.includes(params.get("lang") ?? "") ? params.get("lang") : null;

installSprite();
applyPreferences();
initMotion();
window.addEventListener("r13:preferences", () => { shell.locale = null; schedule(); });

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

// ---------------------------------------------------------------- locale
// ?lang= wins, then the language the host remembered, then Russian.
let localeChosenHere = false;
setLocale(langParam ?? "ru");

function chooseLocale(locale) {
  localeChosenHere = true;
  setLocale(locale);
  client.ui("set_locale", locale);
}

onLocaleChange(() => {
  shell.locale = null;
  schedule();
});

// ---------------------------------------------------------------- elements
const el = {
  main: document.getElementById("main"),
  nav: document.getElementById("nav"),
  meta: document.getElementById("masthead-meta"),
  strip: document.getElementById("strip"),
  view: document.getElementById("view"),
  demo: document.getElementById("demo-flag"),
  prompts: document.getElementById("prompts"),
  drawer: document.getElementById("drawer"),
  skip: document.getElementById("skip"),
};

const shell = { locale: null, tick: () => {}, devMode: null };

// ---------------------------------------------------------------- record drawer and prompt cards
const drawer = createDrawer(el.drawer, { store, client });

function openRecord(seq, count = 1) {
  drawer.setFolded(count);
  store.dispatch({ type: "drawer/open", seq });
}

const prompts = createPromptStack(el.prompts, { store, client, onOpenRecord: (seq) => openRecord(seq, 1), popup: false });

// ---------------------------------------------------------------- router
function routeOf(hash) {
  const match = /^#\/([a-z]+)/.exec(hash);
  if (!match) return null;
  return VIEW_FACTORIES[match[1]] ? match[1] : "overview";
}

let route = routeOf(location.hash) ?? "overview";
let current = { kind: null, key: null, instance: null };
let recordLinkKey = null;

function openLinkedRecord(state) {
  const seq = linkedRecord(location.hash);
  if (seq === null || statusOf(state, clock.mono()).mode !== "fresh") return;
  const key = `${state.linkEpoch}:${location.hash}`;
  if (recordLinkKey === key) return;
  recordLinkKey = key;
  if (recordBySeq(state, seq)) { openRecord(seq); return; }
  client.request({ type: "get_events", before_seq: seq + 1, limit: 1,
    filter: { capability: null, app: null, min_level: null } }).then(() => {
    if (recordLinkKey === key && linkedRecord(location.hash) === seq && store.getState().linkEpoch === state.linkEpoch) openRecord(seq);
  }).catch(() => {
      if (recordLinkKey === key && linkedRecord(location.hash) === seq && store.getState().linkEpoch === state.linkEpoch) openRecord(seq);
  });
}

window.addEventListener("hashchange", () => {
  const next = routeOf(location.hash);
  // In-page anchors (the skip link) are not routes.
  if (next === null) return;
  if (next === route) { openLinkedRecord(store.getState()); return; }
  route = next;
  if (drawer.isOpen()) store.dispatch({ type: "drawer/close" });
  render();
  window.scrollTo(0, 0);
  el.main.focus({ preventScroll: true });
  const t = translator();
  el.main.setAttribute("aria-label", t(`nav.${route}`));
  announce(t("view.announce", { view: t(`nav.${route}`) }));
});

window.addEventListener("r13:open-record", (event) => {
  const raw = String(event.detail?.seq ?? "");
  const hash = `#/history?seq=${encodeURIComponent(raw)}`;
  if (linkedRecord(hash) === null) return;
  recordLinkKey = null;
  if (location.hash === hash) openLinkedRecord(store.getState());
  else location.hash = hash;
});

el.skip?.addEventListener("click", (event) => {
  event.preventDefault();
  el.main.focus();
});

// F6 moves between the content and the prompt cards (the cards never take the focus by themselves).
// While the record drawer is open the content is inert: F6 moves between the drawer and the cards.
document.addEventListener("keydown", (event) => {
  if (event.key !== "F6") return;
  event.preventDefault();
  const inPrompts = el.prompts.contains(document.activeElement);
  if (!inPrompts && prompts.focus()) return;
  if (drawer.isOpen()) {
    drawer.focus();
    return;
  }
  el.main.focus();
});

// With the drawer open, Tab past the last prompt control returns to the drawer (the drawer sends
// Tab from its last control to the cards): the keyboard never leaves for the inert page.
el.prompts.addEventListener("keydown", (event) => {
  if (event.key !== "Tab" || event.shiftKey || !drawer.isOpen()) return;
  const controls = focusable(el.prompts);
  if (controls.length > 0 && document.activeElement === controls[controls.length - 1]) {
    event.preventDefault();
    drawer.focus();
  }
});

// ---------------------------------------------------------------- data requests
// The journal and the chart are asked for once per connection and service
// generation; the chart again at every new minute.
const eventsLoad = createReadRequest({ request: (message) => client.request(message), onChange: schedule });
const activityLoad = createReadRequest({ request: (message) => client.request(message), onChange: schedule });
const loads = { get events() { return eventsLoad.state; }, get activity() { return activityLoad.state; } };

function ensureData(state, now) {
  if (state.link.state !== "connected" || state.heartbeat === null || state.heartbeatEpoch !== state.linkEpoch) return;
  const epoch = `${state.heartbeat.boot}:${state.heartbeat.generation}:${state.linkEpoch}`;
  const mono = clock.mono();
  eventsLoad.update(epoch, { type: "get_events", before_seq: null, limit: EVENTS_LIMIT, filter: { capability: null, app: null, min_level: null } }, mono);
  activityLoad.update(`${epoch}:${Math.floor(now / 60_000)}`, { type: "get_activity", ...activityWindow(now) }, mono);
}

// ---------------------------------------------------------------- screens instead of data
function detailNode(status, t) {
  if (!status.detail) return null;
  return parts(t.parts("panel.detail", { detail: ext(String(status.detail).slice(0, 300)) }), { t });
}

function panelFor(mode, status, t) {
  switch (mode) {
    case "no_transport":
      return statePanel({
        state: "unknown", tag: t("panel.no_transport.tag"), word: t("panel.no_transport.state"),
        title: t("panel.no_transport.title"), lead: t("panel.no_transport.lead"),
        columns: [{ h: t("panel.no_transport.h1"), items: [t("panel.no_transport.b1")] }],
        action: h("a", { class: "more", href: "index.html?demo=1" }, t("panel.no_transport.demo"), icon("arrow", { size: 14 })),
      });
    case "untrusted":
      return statePanel({
        state: "problem", loud: true, tag: t("panel.untrusted.tag"), word: t("panel.untrusted.state"),
        title: t("panel.untrusted.title"), lead: t("panel.untrusted.lead"),
        columns: [
          { h: t("panel.untrusted.h1"), items: [t("panel.untrusted.a1"), t("panel.untrusted.a2")] },
          { h: t("panel.untrusted.h2"), items: [t("panel.untrusted.b1"), t("panel.untrusted.b2")] },
        ],
        detail: detailNode(status, t),
      });
    case "protocol_mismatch":
      return statePanel({
        state: "unknown", tag: t("panel.mismatch.tag"), word: t("panel.mismatch.state"),
        title: t("panel.mismatch.title"), lead: t("panel.mismatch.lead"),
        columns: [
          { h: t("panel.mismatch.h1"), items: [t("panel.mismatch.a1")] },
          { h: t("panel.mismatch.h2"), items: [t("panel.mismatch.b1"), t("panel.mismatch.b2")] },
        ],
        detail: detailNode(status, t),
      });
    case "no_service":
    case "lost":
      return statePanel({
        state: "problem", tag: t("panel.no_service.tag"), word: t("panel.no_service.state"),
        title: t("panel.no_service.title"), lead: t("panel.no_service.lead"),
        columns: [
          { h: t("panel.no_service.h1"), items: [t("panel.no_service.a1"), t("panel.no_service.a2")] },
          { h: t("panel.no_service.h2"), items: [t("panel.no_service.b1"), t("panel.no_service.b2")] },
        ],
        detail: detailNode(status, t),
      });
    default:
      return statePanel({
        state: "unknown", tag: t("panel.connecting.tag"), word: t("panel.connecting.state"),
        title: t("panel.connecting.title"), lead: t("panel.connecting.lead"),
      });
  }
}

/** Which screen the sheet shows: a panel instead of data, or the routed view. */
function screenOf(status, hasData) {
  if (status.mode === "no_transport" || status.mode === "untrusted" || status.mode === "protocol_mismatch") return status.mode;
  if (status.mode === "fresh" || status.mode === "stale") return hasData ? "view" : "connecting";
  return hasData ? "view" : status.mode;
}

function show(screen, ctx) {
  const { t, status } = ctx;
  if (screen !== "view") {
    const key = `panel|${screen}|${t.locale}|${status.detail ?? ""}`;
    if (current.key === key) return;
    current.instance?.destroy();
    current = { kind: "panel", key, instance: null };
    mount(el.view, panelFor(screen, status, t));
    enterView(el.view);
    return;
  }
  const key = `view|${route}`;
  const replaced = current.key !== key;
  if (replaced) {
    current.instance?.destroy();
    mount(el.view);
    current = { kind: "view", key, instance: VIEW_FACTORIES[route](el.view, { store, client, openRecord, chooseLocale }) };
  }
  current.instance.update(ctx);
  // Only screen replacement moves. Live records, graph samples and clocks update immediately.
  if (replaced) enterView(el.view);
}

// ---------------------------------------------------------------- render
function renderShell(state, t) {
  // A host or a service started as a developer process gets a visible mark (Host Bridge v1 hello.dev_mode,
  // welcome.dev_mode): in the spine's version line and, at every window size, in the masthead.
  const devMode = state.host?.devMode === true || state.service?.devMode === true;
  if (shell.locale !== t.locale || shell.devMode !== devMode) {
    shell.locale = t.locale;
    shell.devMode = devMode;
    document.documentElement.lang = t.locale;
    renderSpine(t, UI_VERSION);
    const version = document.getElementById("spine-ver");
    if (version && devMode) version.textContent = t("spine.ver.dev", { v: UI_VERSION });
    el.main.setAttribute("aria-label", t(`nav.${route}`));
    const focusKey = el.meta.contains(document.activeElement) ? document.activeElement.dataset.focusKey : null;
    shell.tick = renderMeta(el.meta, { t, chooseLocale, showClock: preferences().clock, devMode });
    // Keep keyboard focus on the same control after changing the language.
    if (focusKey) {
      [...el.meta.querySelectorAll("[data-focus-key]")].find((control) => control.dataset.focusKey === focusKey)?.focus({ preventScroll: true });
    }
  }
}

let lastHostLocale = null;

function render() {
  scheduled = false;
  const state = store.getState();
  openLinkedRecord(state);

  // The host's remembered language applies until the person picks one here.
  const hostLocale = state.host?.locale ?? null;
  if (hostLocale !== lastHostLocale) {
    lastHostLocale = hostLocale;
    if (!langParam && !localeChosenHere && LOCALES.includes(hostLocale)) setLocale(hostLocale);
  }

  const t = translator();
  const now = clock.now();
  const status = statusOf(state, clock.mono());
  ensureData(state, now);

  renderShell(state, t);
  renderNav(el.nav, route, t, state.heartbeat ? coverageSummary(state, status) : null);
  const settingsLink = el.meta.querySelector('[data-focus-key="settings-open"]');
  settingsLink?.setAttribute("aria-current", route === "settings" ? "page" : "false");
  shell.tick(now);
  renderDemoBar(el.demo, transport, t);
  const title = t("doc.title", { view: t(`nav.${route}`) });
  if (document.title !== title) document.title = title;

  const hasData = state.heartbeat !== null;
  renderStrip(el.strip, status, { hasData, nowUtcMs: now }, t);
  // Each part renders on its own: a fault in a view (an unexpected record, a bug) must not take the
  // prompt cards with it — a question must stay answerable — and must not leave the last good,
  // now outdated, picture on screen as if it were current.
  isolated("view", () => show(route === "settings" ? "view" : screenOf(status, hasData), { state, status, nowUtcMs: now, t, loads }), t);
  isolated("prompts", () => prompts.update(state, status, now, t), t);
  isolated("drawer", () => drawer.update(state, status, now, t), t);
}

const failed = new Set();

/** Runs one part of the render; on an exception the view is replaced by a plain «не удалось показать» panel. */
function isolated(part, run, t) {
  try {
    run();
    failed.delete(part);
  } catch (error) {
    if (!failed.has(part)) console.error(`RADAR-13: rendering ${part} failed`, error);
    failed.add(part);
    if (part === "view") {
      try { current.instance?.destroy(); } catch { /* the view is being replaced anyway */ }
      current = { kind: "panel", key: `panel|render_failed|${t.locale}`, instance: null };
      mount(el.view, statePanel({
        state: "problem", tag: t("panel.render_failed.tag"), word: t("panel.render_failed.state"),
        title: t("panel.render_failed.title"), lead: t("panel.render_failed.lead"),
        detail: parts(t.parts("panel.detail", { detail: ext(String(error?.message ?? error).slice(0, 200)) }), { t }),
      }));
    }
  }
}

store.subscribe(schedule);
client.start();
render();
// One tick per second: the clock, the countdowns, and the page's own watchdog (statusOf on the monotonic clock).
window.setInterval(render, 1000);
