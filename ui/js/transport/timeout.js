// RADAR-13 · how long the page waits for the reply to a request.
//
// One constant for every request, a decision included, and one text: the
// "no reply" notice says this many seconds (ipc.no_reply, {s}). The host
// keeps an unanswered request for PENDING_REQUEST_TTL_MS = 60 s
// (crates/r13-ui/src/link/session.rs, "the page gave up after 10 s") and
// does not time a request out by itself before that; a reply that comes
// after the page gave up is dropped by the page.
//
// No dependencies: sentences.js (pure, tested under Node) reads it too.

export const REQUEST_TIMEOUT_MS = 10_000;
