// RADAR-13 · transport selection and the request/reply client.
//
// Selection (the only place that decides where data comes from):
//   1. window.chrome.webview exists  -> the host bridge (product mode);
//   2. else the URL has ?demo=1      -> the demo transport (sample data under
//                                       a persistent visible label);
//   3. otherwise                     -> no transport: the page says "open this
//                                       through the RADAR-13 program" and
//                                       shows nothing else. Never sample data.
//
// The client validates every incoming envelope, forwards the valid ones to
// the store, and matches replies to requests by request id with a timeout.

import { createBridgeTransport, hostBridgeAvailable } from "./bridge.js";
import { createDemoTransport } from "./demo.js";
import { checkHostEnvelope, checkPageClientMessage, UI_ACTIONS } from "./envelope.js";
import { isMuteKey } from "../security-mutes.js";
import { REQUEST_TIMEOUT_MS } from "./timeout.js";

export const UI_VERSION = "0.2.0";
/** Every request, a decision included, waits this long (transport/timeout.js). */
export const DEFAULT_TIMEOUT_MS = REQUEST_TIMEOUT_MS;
/** Matches the native host's limit; an unavailable service cannot grow the page queue indefinitely. */
export const MAX_PENDING_REQUESTS = 256;

/** Error of a request: the service refused it, or no reply came in time. */
export class RequestError extends Error {
  /**
   * @param {string} code an IpcErrorCode, or "no_reply", "not_connected", "bad_request"
   * @param {string} message diagnostic text, not shown to the user
   */
  constructor(code, message) {
    super(message);
    this.name = "RequestError";
    this.code = code;
  }
}

/**
 * Picks the transport for this page.
 * @param {{ location?: { search: string }, scope?: typeof globalThis }} [env]
 */
export function selectTransport(env = {}) {
  const scope = env.scope ?? globalThis;
  if (hostBridgeAvailable(scope)) return createBridgeTransport({ scope });
  const params = new URLSearchParams((env.location ?? scope.location)?.search ?? "");
  if (params.get("demo") === "1") {
    return createDemoTransport({
      scene: params.get("scene") ?? undefined,
      freeze: params.get("freeze") === "1",
      forcedDecisionError: params.get("decide"),
    });
  }
  return { kind: "none", scene: null, start() {}, post() {}, stop() {} };
}

/**
 * Wraps a transport into the client the interface uses.
 *
 * @param {ReturnType<typeof selectTransport>} transport
 * @param {object} hooks
 * @param {(env: object) => void} hooks.onEnvelope   called with every VALID host envelope
 * @param {(why: string) => void} [hooks.onDropped]  called for every dropped envelope
 * @param {() => boolean} [hooks.isConnected]        whether a request can be sent now
 * @param {{ setTimeout: Function, clearTimeout: Function }} [hooks.timers]
 */
export function createClient(transport, hooks) {
  const timers = hooks.timers ?? globalThis;
  const pending = new Map();
  let nextRequest = 1;
  let dropped = 0;
  let late = 0;
  let active = false;
  let listenerEpoch = 0;

  function failRequest(id, code, message) {
    const waiting = pending.get(id);
    if (!waiting) return;
    pending.delete(id);
    timers.clearTimeout(waiting.timer);
    waiting.reject(new RequestError(code, message));
  }

  function failPending(message) {
    for (const id of [...pending.keys()]) failRequest(id, "unavailable", message);
  }

  function settle(message) {
    const id = message.request;
    if (typeof id !== "number") return;
    const waiting = pending.get(id);
    if (!waiting) return;
    pending.delete(id);
    timers.clearTimeout(waiting.timer);
    if (message.type === "error") waiting.reject(new RequestError(String(message.error.code), message.error.message));
    else if (message.type !== waiting.expect) waiting.reject(new RequestError("bad_frame", `expected ${waiting.expect}, got ${message.type}`));
    else waiting.resolve(message);
  }

  const REPLY_TYPE = {
    get_events: "events", get_apps: "apps", get_rules: "rules", get_sessions: "sessions",
    get_activity: "activity", decide: "decision_result", revoke_rule: "decision_result",
  };
  /** Messages that only ever answer a request of this page (status and welcome answer the host's own). */
  const PAGE_REPLIES = new Set([...Object.values(REPLY_TYPE), "error"]);

  /**
   * A reply to a request this page no longer waits for: it timed out (the requester was already told
   * "no reply"), or it was never sent. Such a reply is dropped, not applied: a rules page that comes
   * after its request failed would otherwise be glued to the list behind the requester's back.
   */
  function isLateReply(message) {
    return PAGE_REPLIES.has(message.type) && typeof message.request === "number" && !pending.has(message.request);
  }

  return {
    kind: transport.kind,
    scene: transport.scene,

    /** Starts listening and tells the host that the page is ready. */
    start() {
      if (active) return;
      active = true;
      const epoch = ++listenerEpoch;
      transport.start((raw) => {
        if (!active || epoch !== listenerEpoch) return;
        const checked = checkHostEnvelope(raw);
        if (!checked.ok) {
          dropped += 1;
          hooks.onDropped?.(checked.why);
          return;
        }
        const env = checked.value;
        if (env.t === "msg" && isLateReply(env.message)) {
          late += 1;
          return;
        }
        if (env.t === "msg" && PAGE_REPLIES.has(env.message.type)) {
          const waiting = pending.get(env.message.request);
          if (waiting && env.message.type !== "error" && env.message.type !== waiting.expect) {
            failRequest(env.message.request, "bad_frame", `expected ${waiting.expect}, got ${env.message.type}`);
            dropped += 1;
            hooks.onDropped?.("reply type does not match the request");
            return;
          }
        }
        // The store first, so that a requester already sees the new state when its promise resolves.
        hooks.onEnvelope(env);
        if (env.t === "msg" && PAGE_REPLIES.has(env.message.type)) settle(env.message);
        if (env.t === "link" && env.state !== "connected") failPending("the service link ended before the reply");
      });
      transport.post({ t: "ready", ui_version: UI_VERSION });
    },

    /**
     * Sends one client message and waits for its reply.
     * @param {object} message a ClientMessage WITHOUT `request`; the id is assigned here
     * @param {{ timeoutMs?: number }} [options]
     * @returns {Promise<object>} the reply ServerMessage; rejects with RequestError
     */
    request(message, options = {}) {
      if (!active || hooks.isConnected && !hooks.isConnected()) {
        return Promise.reject(new RequestError("not_connected", "the service link is not connected"));
      }
      if (pending.size >= MAX_PENDING_REQUESTS) return Promise.reject(new RequestError("unavailable", "too many requests in flight"));
      const request = nextRequest;
      nextRequest += 1;
      const outgoing = { ...message, request };
      const checked = checkPageClientMessage(outgoing);
      if (!checked.ok) return Promise.reject(new RequestError("bad_request", checked.why));
      return new Promise((resolve, reject) => {
        const timer = timers.setTimeout(() => {
          pending.delete(request);
          reject(new RequestError("no_reply", `no reply to ${outgoing.type} #${request}`));
        }, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
        pending.set(request, { resolve, reject, timer, expect: REPLY_TYPE[outgoing.type] });
        try {
          transport.post({ t: "send", message: outgoing });
        } catch {
          // A host handoff may fail after dispatch; do not claim a decision was never applied.
          failRequest(request, "unavailable", "the host could not confirm delivery");
        }
      });
    },

    /** Asks the host for a window-level action. Has no reply. */
    ui(action, value = null) {
      // Sound is owned by the native host, with no URL, file path or audio payload from a page.
      if (action === "set_sound" && (transport.kind !== "bridge" || typeof value !== "boolean")) return;
      if (action === "preview_sound" && (transport.kind !== "bridge" || value !== null)) return;
      if (action === "open_windows_security" && value !== null) return;
      if (action === "mute_security" && (!Number.isSafeInteger(value) || value <= 0)) return;
      if (action === "unmute_security" && !isMuteKey(value)) return;
      if (UI_ACTIONS.includes(action)) transport.post({ t: "ui", action, value });
    },

    /** Number of envelopes dropped by validation since the page started. */
    droppedCount: () => dropped,
    /** Number of replies that came after their request timed out (or that no request of this page asked for). */
    lateCount: () => late,

    stop() {
      active = false;
      listenerEpoch += 1;
      failPending("the page client stopped before the reply");
      transport.stop();
    },
  };
}
