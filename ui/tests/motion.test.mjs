import test from "node:test";
import assert from "node:assert/strict";
import { cancelMotion, enterMotion, enterView, initMotion, leaveMotion, motionAllowed } from "../js/motion.js";

class Events {
  listeners = new Map();
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn); }
  emit(type, extra = {}) {
    for (const fn of this.listeners.get(type) ?? []) fn({ type, ...extra });
  }
}

function element() {
  const classes = new Set();
  const el = {
    runs: [], disabled: false, opacity: "0.4", transform: "matrix(1, 0, 0, 1, 0, 3)",
    classList: {
      contains: (name) => classes.has(name),
      add: (...names) => names.forEach((name) => classes.add(name)),
      remove: (...names) => names.forEach((name) => classes.delete(name)),
      toggle(name, on) { if (on ?? !classes.has(name)) classes.add(name); else classes.delete(name); },
    },
    getAttribute: () => null,
    closest: (selector) => selector.startsWith("button,") ? el : null,
    contains: (other) => other === el,
    animate(frames, options) {
      let resolve;
      let reject;
      const animation = {
        frames, options, cancelled: 0, playState: "running",
        finished: new Promise((yes, no) => { resolve = yes; reject = no; }),
        finish() { animation.playState = "finished"; resolve(); },
        cancel() { animation.cancelled++; animation.playState = "idle"; reject(new Error("cancelled")); },
      };
      el.runs.push(animation);
      return animation;
    },
  };
  return el;
}

function browser() {
  const names = ["document", "matchMedia", "MutationObserver", "getComputedStyle", "addEventListener", "removeEventListener"];
  const saved = Object.fromEntries(names.map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));
  const doc = new Events();
  doc.body = element();
  const media = new Events();
  media.matches = false;
  const events = new Events();
  let observer;
  Object.assign(globalThis, {
    document: doc, matchMedia: () => media,
    getComputedStyle: (el) => ({ opacity: el.opacity, transform: el.transform }),
    addEventListener: events.addEventListener.bind(events), removeEventListener: events.removeEventListener.bind(events),
    MutationObserver: class {
      constructor(fn) { observer = fn; }
      observe() {}
      disconnect() { observer = null; }
    },
  });
  const dispose = initMotion();
  return {
    doc, media, events, changed: () => observer?.(),
    close() {
      events.emit("r13:motion-policy", { detail: { enabled: true } });
      dispose();
      for (const name of names) {
        if (saved[name]) Object.defineProperty(globalThis, name, saved[name]);
        else delete globalThis[name];
      }
    },
  };
}

test("navigation fades without moving content; finished runs release their effect", async () => {
  const env = browser();
  try {
    const el = element();
    const result = enterView(el);
    const run = el.runs[0];
    assert.equal(run.options.id, "r13:view:enter");
    assert.equal(run.options.duration, 180);
    assert.deepEqual(run.frames, [{ opacity: 0 }, { opacity: 1 }]);
    run.finish();
    assert.equal(await result, true);
    assert.equal(run.cancelled, 1);
    assert.equal(cancelMotion(el), false);
  } finally { env.close(); }
});

test("reversing an exit cancels obsolete cleanup and starts at the displayed frame", async () => {
  const env = browser();
  try {
    const el = element();
    let removed = false;
    const leaving = leaveMotion(el, "drawer", () => { removed = true; });
    const entering = enterMotion(el, "drawer");
    assert.equal(await leaving, false);
    assert.equal(removed, false);
    assert.deepEqual(el.runs[1].frames[0], { opacity: "0.4", transform: "matrix(1, 0, 0, 1, 0, 3)" });
    el.runs[1].finish();
    assert.equal(await entering, true);
    assert.equal(removed, false);
  } finally { env.close(); }
});

test("turning reduced motion on finishes visual exit cleanup immediately", async () => {
  const env = browser();
  try {
    let removed = 0;
    const el = element();
    const leaving = leaveMotion(el, "toast", () => { removed++; });
    env.doc.body.classList.add("reduce-motion");
    env.changed();
    assert.equal(await leaving, true);
    assert.equal(removed, 1);
    assert.equal(el.runs[0].cancelled, 1);
    await enterMotion(el, "toast");
    assert.equal(el.runs.length, 1);
    assert.equal(motionAllowed(), false);
  } finally { env.close(); }
});

test("Windows motion preference is observed dynamically and never overridden by native enable", async () => {
  const env = browser();
  try {
    const el = element();
    const entering = enterMotion(el, "prompt");
    env.media.matches = true;
    env.media.emit("change");
    assert.equal(await entering, true);
    env.events.emit("r13:motion-policy", { detail: { enabled: true } });
    assert.equal(motionAllowed(), false);
    await enterMotion(el, "prompt");
    assert.equal(el.runs.length, 1);
  } finally { env.close(); }
});

test("tooltip fading preserves its viewport position transform", async () => {
  const env = browser();
  try {
    const el = element();
    const entered = enterMotion(el, "tooltip");
    assert.ok(el.runs[0].frames.every((frame) => !("transform" in frame)));
    el.runs[0].finish();
    await entered;
    const exited = leaveMotion(el, "tooltip");
    assert.ok(el.runs[1].frames.every((frame) => !("transform" in frame)));
    el.runs[1].finish();
    await exited;
  } finally { env.close(); }
});

test("keyboard feedback handles Space and Enter, ignoring repeats, disabled controls and text entry", () => {
  const env = browser();
  try {
    const button = element();
    env.doc.emit("keydown", { key: " ", target: button });
    assert.equal(button.classList.contains("motion-key-pressed"), true);
    env.doc.emit("keyup", { key: " " });
    assert.equal(button.classList.contains("motion-key-pressed"), false);
    env.doc.emit("keydown", { key: "Enter", repeat: true, target: button });
    assert.equal(button.classList.contains("motion-key-pressed"), false);
    button.disabled = true;
    env.doc.emit("keydown", { key: "Enter", target: button });
    assert.equal(button.classList.contains("motion-key-pressed"), false);
    button.disabled = false;
    const input = { closest: () => input };
    env.doc.emit("keydown", { key: "Enter", target: input });
    assert.equal(button.classList.contains("motion-key-pressed"), false);
    env.doc.emit("keydown", { key: "Enter", target: button });
    assert.equal(button.classList.contains("motion-key-pressed"), true);
    env.events.emit("blur");
    assert.equal(button.classList.contains("motion-key-pressed"), false);
  } finally { env.close(); }
});

test("native hide releases its transparent frame even without a subsequent show event", async () => {
  const env = browser();
  try {
    env.events.emit("r13:window-hide", { detail: { durationMs: 120 } });
    const hide = env.doc.body.runs[0];
    assert.equal(hide.options.id, "r13:window:exit");
    assert.equal(hide.options.duration, 120);
    assert.equal(hide.options.fill, "backwards");
    assert.ok(hide.frames.every((frame) => !("transform" in frame)));
    hide.finish();
    await Promise.resolve();
    assert.equal(hide.cancelled, 1);
    env.events.emit("r13:window-show", { detail: { durationMs: 120 } });
    assert.equal(hide.cancelled, 1);
    const show = env.doc.body.runs[1];
    show.finish();
    await Promise.resolve();
    assert.equal(show.cancelled, 1);
  } finally { env.close(); }
});

test("reopening during a native exit cancels the old fade and restores the page", async () => {
  const env = browser();
  try {
    env.events.emit("r13:window-hide", { detail: { durationMs: 120 } });
    const hide = env.doc.body.runs[0];
    env.events.emit("r13:window-show", { detail: { durationMs: 180 } });
    const show = env.doc.body.runs[1];
    assert.equal(hide.cancelled, 1);
    assert.equal(show.frames.at(-1).opacity, 1);
    show.finish();
    await Promise.resolve();
    assert.equal(show.cancelled, 1);
  } finally { env.close(); }
});

test("native motion disable cancels running fades and enables CSS suppression without changing user preference", async () => {
  const env = browser();
  try {
    const button = element();
    env.doc.emit("keydown", { key: " ", target: button });
    env.events.emit("r13:window-hide", { detail: { durationMs: 120 } });
    const hide = env.doc.body.runs[0];
    env.events.emit("r13:motion-policy", { detail: { enabled: false } });
    assert.equal(hide.cancelled, 1);
    assert.equal(button.classList.contains("motion-key-pressed"), false);
    assert.equal(env.doc.body.classList.contains("native-reduce-motion"), true);
    assert.equal(motionAllowed(), false);
    env.doc.body.classList.add("reduce-motion");
    env.events.emit("r13:motion-policy", { detail: { enabled: true } });
    assert.equal(env.doc.body.classList.contains("native-reduce-motion"), false);
    assert.equal(env.doc.body.classList.contains("reduce-motion"), true);
    assert.equal(motionAllowed(), false);
  } finally { env.close(); }
});
