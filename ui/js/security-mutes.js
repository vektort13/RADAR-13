// Host-confirmed presentation exceptions. This module never creates service rules.
import { SECURITY_KINDS } from "./security.js";

export function isMuteKey(value) {
  if (typeof value !== "string" || value.length > 4352) return false;
  const match = value.match(/^([a-z_]+):([a-f0-9]{64}):([\s\S]{1,4096})$/i);
  return match !== null && Object.hasOwn(SECURITY_KINDS, match[1]);
}

export function muteIdentity(record) {
  const body = record?.body, event = body?.observation?.kind?.event;
  if (body?.observation?.kind?.type !== "security" || !event?.process || !Number.isSafeInteger(event.process.pid) || event.process.pid <= 0
    || typeof event.process.created !== "string" || event.process.created === "0" || !body.app?.path
    || !/^[a-f0-9]{64}$/i.test(body.app?.sha256 ?? "")) return null;
  return { kind: event.kind, sha256: body.app.sha256.toLowerCase(), path: body.app.path };
}

export const muteKey = (item) => item.key ?? `${item.kind}:${item.sha256.toLowerCase()}:${item.path.toLowerCase()}`;
export const sameMuteFile = (a, b) => a.kind === b.kind && a.sha256.toLowerCase() === b.sha256.toLowerCase() && a.path.toLowerCase() === b.path.toLowerCase();
export const activeMutes = (state, nowUtcMs) => (state.securityMutes ?? []).filter((item) => item.expires_utc_ms > nowUtcMs);

/** Confirm an exact observed state change, never merely an action being sent. */
export function createMuteRequests({ client, onResult, nowMono = () => performance.now() }) {
  let pending = null;
  const start = (action, item, value, state) => {
    if (pending || state.securityMutes === null || state.securityMutes === undefined) return false;
    pending = { action, item, revision: state.securityMutesRevision, started: nowMono() };
    try { client.ui(action === "add" ? "mute_security" : "unmute_security", value); }
    catch { pending = null; onResult("not_available"); return false; }
    return true;
  };
  return {
    get pending() { return pending; },
    add(record, state, status) {
      const item = muteIdentity(record);
      return item !== null && status.fresh === true && Number.isSafeInteger(record.seq) && record.seq > 0
        ? start("add", item, record.seq, state) : false;
    },
    remove(item, state) { return start("remove", item, muteKey(item), state); },
    update(state, nowUtcMs) {
      if (!pending) return;
      let result = null;
      if (state.securityMutesRevision > pending.revision) {
        if (state.securityMutesError) result = state.securityMutesError;
        else {
          const items = activeMutes(state, nowUtcMs);
          const applied = pending.action === "add" ? items.some((item) => sameMuteFile(item, pending.item))
            : !items.some((item) => sameMuteFile(item, pending.item));
          if (applied) result = pending.action === "add" ? "saved" : "removed";
        }
      }
      if (!result && nowMono() - pending.started >= 5000) result = "unconfirmed";
      if (result) { pending = null; onResult(result); }
    },
  };
}
