// RADAR-13 · HOST BRIDGE v1 — the contract between the interface page and
// the program that hosts it (crate r13-ui, a small Rust host with a WebView2
// window). This comment is the specification; the code below is the page side.
//
// =====================================================================
// 1. ROLES
// =====================================================================
// The HOST owns everything that needs trust or Windows:
//   * the named-pipe connection to the service (\\.\pipe\radar13-v1, or
//     r13_model::ipc::DEV_PIPE_NAME when the service runs as a developer
//     console process; frames as in r13_model::ipc: u32 little-endian
//     length + UTF-8 JSON);
//   * verification that the other end of the pipe IS the RADAR-13 service
//     (pipe owner / server process identity) before anything is believed;
//   * the `hello` handshake and every `get_status` request, with a fresh
//     random challenge each, and the check of the echoed challenge;
//   * the freshness verdict (r13_journal::freshness::FreshnessGuard):
//     generation, strictly increasing beat, age of the newest heartbeat.
// The PAGE draws. It never opens a pipe, never chooses a challenge and never
// decides that the service is genuine. It validates everything it receives
// (transport/envelope.js) and runs one independent check of its own: a
// watchdog on its monotonic clock (section 6).
//
// =====================================================================
// 2. LOADING THE PAGE
// =====================================================================
// * The host maps the ui/ folder to a virtual HTTPS host
//   (ICoreWebView2_3::SetVirtualHostNameToFolderMapping, access kind DENY for
//   other origins) and navigates to  https://<host>/index.html  for the main
//   window or  https://<host>/popup.html  for the stand-alone prompt window.
//   file:// must not be used: ES modules and fetch() need an http(s) origin.
// * No query string in product mode. `?demo=1` is honoured only when
//   window.chrome.webview is ABSENT, so a hosted page can never show sample
//   data.
// * The page ships a Content-Security-Policy (default-src 'none'; script-src
//   'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
//   connect-src 'self'; base-uri 'none'; form-action 'none'). The host should
//   in addition: cancel every navigation and new-window request that leaves
//   the virtual host; disable script dialogs, downloads, autofill, password
//   saving and the default context menu; keep DevTools off unless it runs in
//   developer mode; expose NO host objects (AddHostObjectToScript is not
//   used); accept web messages only from the top-level document of the
//   virtual host origin; drop any web message larger than 1 MiB.
//
// =====================================================================
// 3. TRANSPORT
// =====================================================================
// JSON objects, one per message:
//   page -> host   window.chrome.webview.postMessage(object)
//   host -> page   PostWebMessageAsJson(json)  ->  the page listens with
//                  window.chrome.webview.addEventListener("message", e => e.data)
// A message that is not a JSON object, or whose "t" is unknown, is ignored
// and counted by the receiver; it is never an error. This is how v1 stays
// extensible: new envelope kinds may be added, existing ones keep their
// fields. Strings are UTF-8 JSON strings; numbers are JSON numbers below 2^53.
//
// =====================================================================
// 4. HOST -> PAGE
// =====================================================================
// { "t": "hello", "host_version": string, "locale": "ru" | "en" | null,
//   "dev_mode": boolean, "capture_excluded": boolean, "sound_enabled": boolean }
//     Sent first, in answer to every "ready". host_version: version of the
//     host program, shown on the spine. locale: the language the user chose
//     earlier (the host persists it, see "set_locale"), or null to let the
//     page keep its default (Russian). dev_mode: the host talks to a service
//     started as a developer console process; the page shows a visible mark.
//     capture_excluded: the window is excluded from screen capture.
//     sound_enabled: persisted native alert preference; absent from older hosts.
//     The same host plays one sound for a new threat even when both pages are open.
//
// { "t": "link", "state": "connecting" | "connected" | "no_service" |
//   "untrusted_service" | "protocol_mismatch" | "lost", "detail": string | null }
//     The state of the pipe connection. Sent after "hello" and on every change.
//       connecting          the host is opening the pipe or waiting for Welcome.
//       connected           the pipe is open, the server identity is verified,
//                           Welcome carried PROTOCOL_VERSION and echoed the
//                           challenge. Only in this state are "msg" envelopes sent.
//       no_service          the pipe does not exist: the service is not running
//                           or not installed. The host keeps retrying and
//                           reports "connecting" when it tries again.
//       untrusted_service   LOUD. Something answered on the pipe that is not the
//                           RADAR-13 service, or an answer failed a check
//                           (wrong or reused challenge, replayed heartbeat,
//                           generation changed without a verified handshake).
//                           The host closes the pipe and relays nothing more
//                           from it. detail: a stable code, e.g.
//                           "pipe.server_identity", "link.challenge_mismatch",
//                           "link.replay" (the codes of
//                           r13_journal::freshness::UntrustedReason::code).
//                           The page discards everything it had received.
//       protocol_mismatch   Welcome carried another protocol version, or the
//                           service answered `unsupported_protocol`.
//                           detail: e.g. "service 2, interface 1".
//       lost                the connection was established and then broke.
//     detail is diagnostic text for the user to copy; the page prints it as an
//     untrusted string, in the monospace face, and never interprets it. The
//     host cuts it to 256 code points; the page keeps at most 256 code points
//     of a longer one and still takes the state (a long detail never hides an
//     "untrusted_service"). A detail that starts with a reason.rs code is
//     worded through the dictionary; the rest is shown as the code.
//
// { "t": "fresh", "fresh": boolean, "reason": "ok" | "no_heartbeat" |
//   "stale_heartbeat" | "generation_changed" | "challenge_failed" |
//   "disconnected", "age_ms": number | null }
//     The host's freshness verdict. fresh = true only with reason "ok".
//     age_ms: age of the newest ACCEPTED heartbeat on the host's monotonic
//     clock at the moment the verdict was produced; null when there is none.
//     Sent on every change AND AT LEAST ONCE PER SECOND while the link is
//     connected (the page's watchdog needs a confirmation at least every
//     3.5 s, section 6). The words follow r13_model::link::LinkFreshness
//     (its rustdoc is normative; stale_after_ms is 5000):
//       ok                  a connection exists, a handshake was verified, no
//                           rule was broken, and the newest accepted message is
//                           at most stale_after_ms old. "Fresh and in order",
//                           never "good".
//       no_heartbeat        connected, but no handshake verified yet — or a
//                           pushed heartbeat came before any verified handshake.
//       stale_heartbeat     verified, but nothing acceptable arrived for more
//                           than stale_after_ms (the next heartbeat makes it ok
//                           again); or a duplicate, out-of-order or replayed
//                           beat arrived (lasts until a new verified handshake
//                           or the end of the connection).
//       generation_changed  a pushed heartbeat named another boot/generation, or
//                           a handshake carried an out-of-range generation. A
//                           restart is believed only from a verified handshake.
//       challenge_failed    a Welcome/Status did not prove it answers this
//                           client (wrong echoed challenge, no outstanding
//                           request, unusable challenge); the host also uses it
//                           when a get_status stays unanswered for more than
//                           3 s (STATUS_REPLY_TIMEOUT_MS).
//       disconnected        no connection: before the first one, after the pipe
//                           closed or failed, between reconnects. The cause, if
//                           any, is a pipe.* or link.* code (link "detail").
//
// { "t": "msg", "message": ServerMessage }
//     One message of the service, exactly as r13-model serialises it
//     (snake_case, "type" tag; ProcessKey.created and Timestamp.mono_ns are
//     decimal STRINGS, every other number is a JSON number). The host relays
//     every message that passed its checks, INCLUDING the ones it consumed
//     itself:
//       welcome   after verification. The page takes the first heartbeat,
//                 the service version and the session from it and ignores
//                 the challenge field.
//       status    after verification of the echoed challenge; the page treats
//                 it as a heartbeat that may introduce a new generation.
//       heartbeat only heartbeats the guard ACCEPTED. A refused one is not
//                 relayed; the link becomes "untrusted_service".
//       event, events, prompt, prompt_closed, apps, rules, sessions,
//       activity, decision_result, error   unchanged.
//     prompt_closed { seq, reason: answered | expired | withdrawn | evicted |
//                 rejected } tells every page that a question is no longer
//                 open; the page removes its buttons and says why. It is
//                 how a prompt answered in one window closes in the other.
//     Pushed messages (heartbeat, event, prompt, prompt_closed) go to every
//     open page; a reply goes ONLY to the page that sent the request. The
//     host may rewrite
//     request ids on the wire as long as each page sees its own id echoed
//     (two pages — main window and prompt window — choose ids independently).
//
// On every "ready" the host replays, in this order: hello, the current link,
// and when connected: the last verified welcome (as "msg"), the newest
// heartbeat or status heartbeat received after it (as "msg" / "heartbeat";
// only when it is of the same boot and generation with a later beat), the
// current fresh verdict, and every prompt that is still open (as "msg" /
// "prompt"), oldest first. A reloaded page or a newly opened prompt window
// therefore reaches the same state as one that was open all along, and
// measures the time left to answer against the service's newest clock
// reading, not against a welcome that may be minutes old.
//
// =====================================================================
// 5. PAGE -> HOST
// =====================================================================
// { "t": "ready", "ui_version": string }
//     The page has installed its listener. Nothing is sent to a page before
//     its "ready".
//
// { "t": "send", "message": ClientMessage }
//     Ask the host to send one message to the service. Allowed types:
//     get_events, get_apps, get_rules, get_sessions, get_activity, decide,
//     revoke_rule. `hello` and `get_status` are host-owned: the host REFUSES
//     them. `request` is chosen by the page: an integer 1 .. 2^31-1,
//     increasing within one page load.
//     A refusal by the host is answered at once with
//       { "t": "msg", "message": { "type": "error", "request": <id or null>,
//         "error": { "code": "bad_frame" | "unavailable", "message": "..." } } }
//     so that the page does not wait for its timeout (crates/r13-ui/src/bridge.rs):
//       bad_frame     the page's fault: a type the host owns or does not
//                     allow, a malformed message, an id out of range.
//       unavailable   no answer can come: the link is not connected; the
//                     host is busy (its queue to the service is full or its
//                     worker ended — "try again"); too many requests are in
//                     flight (256); or the link was lost before the reply. In
//                     the last case the request MAY have been carried out: a
//                     decide is then neither a success nor a failure. After the
//                     next Welcome the service re-sends the prompts that are
//                     still open, and a carried-out decide shows up as a
//                     closed prompt. The page keeps the prompt, says that the
//                     outcome is unknown and lets the user answer again.
//
// { "t": "ui", "action": "open_docs" | "set_locale" | "hide_window" | "open_website" | "set_sound" | "preview_sound" | "open_windows_security" | "mute_security" | "unmute_security", "value": any }
//       open_windows_security value: null; fixed official Windows Security settings URI.
//       mute_security value: verified journal sequence; unmute_security: kind:SHA-256:path key supplied by the host.
//       security_mutes host envelopes confirm saved notification exceptions; service rules are unchanged.
//       open_website value: "anti.bot" | "antidetect.com" | "detect.expert"; fixed HTTPS sites in the system browser
//       open_docs    value: null or a page id of the bundled documentation
//                    matching ^[a-z0-9/_-]{1,128}$ (e.g. "algorithms/prompts").
//                    The host opens the LOCAL documentation; value is never a
//                    URL and is never passed to a shell.
//       set_locale   value: "ru" | "en". The host persists the choice and
//                    reports it in later "hello" envelopes.
//       set_sound    value: boolean. The host applies and persists mute, then
//                    reports sound_enabled to both pages in a new hello.
//       preview_sound value: null. Plays the bundled alert once when enabled.
//       hide_window  value: null. The prompt window asks to be hidden (its
//                    last prompt was answered or expired); the main window
//                    asks to be minimised to the notification area.
//     Unknown actions are ignored.
//
// =====================================================================
// 6. WHAT THE PAGE GUARANTEES
// =====================================================================
// * Every incoming envelope is validated; a malformed one is dropped and
//   counted, never thrown (transport/envelope.js).
// * "msg" envelopes are believed only while the link is "connected".
// * A pushed heartbeat is accepted only after a welcome/status ON THE SAME
//   CONNECTION, only for the same boot and generation, and only with a
//   larger beat (a second, cheap copy of the host's rule). A heartbeat of an
//   earlier connection never makes the status fresh again.
// * Replies are matched to requests by request id; a request without a reply
//   fails after its timeout: 10 s for every request, a decision included
//   (REQUEST_TIMEOUT_MS, transport/timeout.js; the "no reply" text names the
//   same number). The host keeps an unanswered request for 60 s
//   (PENDING_REQUEST_TTL_MS) and drops a late reply's slot then.
// * A prompt with the seq of an open one replaces it in place (the service
//   re-sends prompts after a reconnect; no prompt_closed comes for the
//   replaced one). A reply or a closing that names the replaced prompt's
//   nonce never touches the new one.
// * WATCHDOG: if neither a heartbeat nor a verdict with fresh = true arrived
//   for more than 3.5 s on the page's monotonic clock, the page marks the
//   status stale BY ITSELF, whatever the last verdict said, and every status
//   surface switches to the unknown presentation with the age of the data.
// * In every state other than fresh, no source is shown as working.
// * A decision is sent only for an offer that the prompt contains, with the
//   prompt's own nonce, subject and seq, and the newest policy version the
//   page has seen. The page never retries a decision on its own.
// * ClientMessage, DecisionCommand and EventFilter carry exactly the fields
//   r13-model declares: the service refuses unknown fields, and the page
//   checks its own messages before posting them (envelope.js
//   `checkPageClientMessage`).
// * Refusals that keep a question open (stale_policy, elevation_required,
//   unauthorized, policy_refused, store_full, rate_limited, internal,
//   unavailable) are shown in words next to the still-active buttons;
//   unavailable says that the outcome is unknown; policy_refused says
//   which rule of the policy refused the decision, store_full says that the
//   rule store has no room. Mismatch, not_offered and expired close it.
//
// =====================================================================
// 7. NOT IN v1
// =====================================================================
// No elevation path (a decision refused with `elevation_required` is reported
// to the user as not accepted), no file access, no "start the service"
// action, no service-configuration channel. Native language and sound preferences
// affect presentation only.

/** Whether the page runs inside the RADAR-13 host. */
export function hostBridgeAvailable(scope = globalThis) {
  const webview = scope.chrome?.webview;
  return !!webview && typeof webview.postMessage === "function" && typeof webview.addEventListener === "function";
}

/**
 * The page side of the bridge.
 * @param {{ scope?: typeof globalThis }} [options]
 * @returns {{ kind: "bridge", scene: null, start(deliver: (raw: unknown) => void): void, post(envelope: object): void, stop(): void }}
 */
export function createBridgeTransport(options = {}) {
  const webview = (options.scope ?? globalThis).chrome.webview;
  let listener = null;
  return {
    kind: "bridge",
    scene: null,
    start(deliver) {
      listener = (event) => deliver(event?.data);
      webview.addEventListener("message", listener);
    },
    post(envelope) {
      webview.postMessage(envelope);
    },
    stop() {
      if (listener) webview.removeEventListener("message", listener);
      listener = null;
    },
  };
}
