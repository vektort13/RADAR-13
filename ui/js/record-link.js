// Numeric record links used by the native notification area.
export function linkedRecord(hash) {
  if (!hash.startsWith("#/history?")) return null;
  const params = new URLSearchParams(hash.slice(hash.indexOf("?") + 1));
  const values = params.getAll("seq");
  if (values.length !== 1 || !/^[1-9][0-9]{0,15}$/.test(values[0])) return null;
  const seq = Number(values[0]);
  return Number.isSafeInteger(seq) && seq < Number.MAX_SAFE_INTEGER ? seq : null;
}
