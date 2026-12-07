// RADAR-13 · the two clocks of the page.
//
// `now()` is the wall clock (Unix milliseconds, UTC) and is used only to
// present times to a person. `mono()` is a monotonic clock in milliseconds
// and is the only one used to decide whether the status is fresh: the wall
// clock can be set back, the monotonic one cannot.
//
// The demo transport may freeze both (URL parameter freeze=1) so that
// screenshots are deterministic. Nothing in product mode calls `freeze`.

let frozenUtcMs = null;
let frozenMonoMs = null;

/** Wall clock, Unix milliseconds UTC. */
export function now() {
  return frozenUtcMs ?? Date.now();
}

/** Monotonic clock, milliseconds since an arbitrary origin. */
export function mono() {
  return frozenMonoMs ?? performance.now();
}

/**
 * Freezes both clocks. Demo and tests only.
 * @param {number} utcMs value `now()` returns from here on
 * @param {number} [monoMs] value `mono()` returns from here on
 */
export function freeze(utcMs, monoMs = 1_000_000) {
  frozenUtcMs = utcMs;
  frozenMonoMs = monoMs;
}

/** Undoes `freeze`. */
export function unfreeze() {
  frozenUtcMs = null;
  frozenMonoMs = null;
}

/** Whether the clocks are frozen. */
export function isFrozen() {
  return frozenUtcMs !== null;
}
