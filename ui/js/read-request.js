// Read-only data loads: one request per key, bounded retries after a temporary failure.
// Completion of an older key/attempt cannot change the current load's status.
export const READ_RETRY_MS = 15_000;

export function createReadRequest({ request, onChange = () => {}, retryMs = READ_RETRY_MS }) {
  let key = null;
  let phase = "idle";
  let attemptedAt = -Infinity;
  let attempt = 0;
  return {
    get state() { return phase; },
    update(nextKey, message, nowMono) {
      if (key !== nextKey) {
        key = nextKey;
        phase = "idle";
        attempt += 1;
      }
      if (phase !== "idle" && !(phase === "failed" && nowMono - attemptedAt >= retryMs)) return;
      if (!message.type.startsWith("get_")) throw new TypeError("only read requests may retry");
      const current = ++attempt;
      attemptedAt = nowMono;
      phase = "loading";
      let reply;
      try { reply = request(message); } catch (error) { reply = Promise.reject(error); }
      Promise.resolve(reply).then(() => {
        if (attempt === current) phase = "done";
      }, () => {
        if (attempt === current) phase = "failed";
      }).then(() => { if (attempt === current) onChange(); });
    },
  };
}
