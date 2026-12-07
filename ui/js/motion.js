// Presentation timing only: actions and security decisions never wait for motion.
// WAAPI keeps each frame on opacity/transform; cancelling leaves no inline styles.

const ENTER_EASE = "cubic-bezier(0.16, 1, 0.3, 1)";
const EXIT_EASE = "cubic-bezier(0.4, 0, 1, 1)";
const PRESETS = Object.freeze({
  view: { enter: 180, exit: 100 },
  window: { enter: 200, exit: 120, from: "translateY(8px) scale(.99)", to: "translateY(4px) scale(.995)" },
  drawer: { enter: 220, exit: 140, from: "translateX(28px)", to: "translateX(20px)" },
  dialog: { enter: 200, exit: 120, from: "translateY(8px) scale(.98)", to: "translateY(4px) scale(.99)" },
  prompt: { enter: 200, exit: 120, from: "translateY(8px)", to: "translateY(5px)" },
  toast: { enter: 180, exit: 120, from: "translateY(8px)", to: "translateY(5px)" },
  veil: { enter: 180, exit: 120 },
  // The tooltip's transform positions it in the viewport and must stay untouched.
  tooltip: { enter: 160, exit: 100 },
});
const active = new Map();
let dispose = null;
let nativeMotionEnabled = true;

export function motionAllowed() {
  const body = globalThis.document?.body;
  if (!body || !nativeMotionEnabled || body.classList.contains("reduce-motion")) return false;
  return !globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

/** Idempotent; observes both the Windows preference and the in-app setting. */
export function initMotion() {
  if (dispose) return dispose;
  const doc = globalThis.document;
  if (!doc?.body) return () => {};
  const media = globalThis.matchMedia?.("(prefers-reduced-motion: reduce)");
  let pressed = null;
  let pressedKey = null;
  let windowAnimation = null;
  function release() {
    pressed?.classList.remove("motion-key-pressed");
    pressed = null;
    pressedKey = null;
  }
  function sync() {
    if (motionAllowed()) return;
    release();
    windowAnimation?.cancel();
    windowAnimation = null;
    // Completing exits also releases their retained visual nodes immediately.
    for (const run of [...active.values()]) run.complete(true);
  }
  function keydown(event) {
    if (event.repeat || event.defaultPrevented || !motionAllowed() || ![" ", "Enter"].includes(event.key)) return;
    const target = event.target;
    if (target?.isContentEditable || target?.closest?.("input, textarea, select, [contenteditable='true']")) return;
    const control = target?.closest?.("button, summary, [role='button'], [role='tab'], [role='radio']");
    if (!control || control.disabled || control.getAttribute("aria-disabled") === "true" || control.closest("[inert]")) return;
    release();
    pressed = control;
    pressedKey = event.key;
    control.classList.add("motion-key-pressed");
  }
  function keyup(event) {
    if (event.key === pressedKey) release();
  }
  function focusout(event) {
    if (pressed && !pressed.contains(event.relatedTarget)) release();
  }
  function windowMotion(event) {
    const showing = event.type === "r13:window-show";
    const wasAnimating = windowAnimation && windowAnimation.playState !== "finished";
    const opacity = wasAnimating ? globalThis.getComputedStyle?.(doc.body).opacity : null;
    windowAnimation?.cancel();
    windowAnimation = null;
    if (!motionAllowed() || typeof doc.body.animate !== "function") return;
    const requested = Number(event.detail?.durationMs);
    const duration = Number.isFinite(requested) ? Math.max(0, Math.min(200, requested)) : 120;
    const animation = doc.body.animate([{ opacity: opacity ?? (showing ? 0 : 1) }, { opacity: showing ? 1 : 0 }], {
      id: `r13:window:${showing ? "enter" : "exit"}`, duration,
      easing: showing ? ENTER_EASE : EXIT_EASE, fill: showing ? "both" : "backwards",
    });
    windowAnimation = animation;
    // A completed exit must never leave the whole page transparent. The
    // native host owns visibility; the page must recover even without a show event.
    animation.finished.then(() => {
      if (windowAnimation === animation) {
        animation.cancel();
        windowAnimation = null;
      }
    }, () => {});
  }
  function nativePolicy(event) {
    if (typeof event.detail?.enabled !== "boolean") return;
    nativeMotionEnabled = event.detail.enabled;
    doc.body.classList.toggle("native-reduce-motion", !nativeMotionEnabled);
    sync();
  }
  const observer = globalThis.MutationObserver ? new MutationObserver(sync) : null;
  observer?.observe(doc.body, { attributes: true, attributeFilter: ["class"] });
  media?.addEventListener?.("change", sync);
  globalThis.addEventListener?.("r13:preferences", sync);
  globalThis.addEventListener?.("blur", release);
  globalThis.addEventListener?.("r13:window-show", windowMotion);
  globalThis.addEventListener?.("r13:window-hide", windowMotion);
  globalThis.addEventListener?.("r13:motion-policy", nativePolicy);
  doc.addEventListener("keydown", keydown);
  doc.addEventListener("keyup", keyup);
  doc.addEventListener("focusout", focusout);
  dispose = () => {
    observer?.disconnect();
    media?.removeEventListener?.("change", sync);
    globalThis.removeEventListener?.("r13:preferences", sync);
    globalThis.removeEventListener?.("blur", release);
    globalThis.removeEventListener?.("r13:window-show", windowMotion);
    globalThis.removeEventListener?.("r13:window-hide", windowMotion);
    globalThis.removeEventListener?.("r13:motion-policy", nativePolicy);
    doc.removeEventListener("keydown", keydown);
    doc.removeEventListener("keyup", keyup);
    doc.removeEventListener("focusout", focusout);
    release();
    windowAnimation?.cancel();
    windowAnimation = null;
    for (const run of [...active.values()]) run.complete(false);
    dispose = null;
  };
  return dispose;
}

/** Cancels without running an obsolete exit callback. */
export function cancelMotion(element) {
  const run = active.get(element);
  if (!run) return false;
  run.complete(false);
  return true;
}

function play(element, kind, leaving, onComplete) {
  initMotion();
  const previous = active.get(element);
  // A reversed hover/close continues from its current frame instead of flashing.
  const current = previous && globalThis.getComputedStyle ? getComputedStyle(element) : null;
  const opacity = current?.opacity;
  const transform = current?.transform;
  cancelMotion(element);
  if (!element || !motionAllowed() || typeof element.animate !== "function") {
    onComplete?.();
    return Promise.resolve(true);
  }
  const preset = PRESETS[kind] ?? PRESETS.view;
  const frames = leaving ? [{ opacity: opacity ?? 1 }, { opacity: 0 }] : [{ opacity: opacity ?? 0 }, { opacity: 1 }];
  if (preset.from) {
    frames[0].transform = transform ?? (leaving ? "none" : preset.from);
    frames[1].transform = leaving ? preset.to : "none";
  }
  let animation;
  try {
    animation = element.animate(frames, {
      id: `r13:${kind}:${leaving ? "exit" : "enter"}`,
      duration: leaving ? preset.exit : preset.enter,
      easing: leaving ? EXIT_EASE : ENTER_EASE,
      fill: "both",
    });
  } catch {
    onComplete?.();
    return Promise.resolve(true);
  }
  return new Promise((resolve) => {
    let done = false;
    const run = {
      complete(completed) {
        if (done) return;
        done = true;
        if (active.get(element) === run) active.delete(element);
        animation.cancel();
        resolve(completed);
        if (completed) onComplete?.();
      },
    };
    active.set(element, run);
    animation.finished.then(() => run.complete(true), () => run.complete(false));
  });
}

export function enterMotion(element, kind = "view") {
  return play(element, kind, false);
}

/** The callback is visual cleanup only. Dispatch actions before calling this. */
export function leaveMotion(element, kind = "view", onComplete) {
  return play(element, kind, true, onComplete);
}

export function enterView(element) {
  return enterMotion(element, "view");
}
