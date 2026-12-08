import test from "node:test";
import assert from "node:assert/strict";
import { linkedRecord } from "../js/record-link.js";

test("native record links accept exactly one bounded positive sequence", () => {
  assert.equal(linkedRecord("#/history?seq=123"), 123);
  assert.equal(linkedRecord("#/history?security=all&seq=123"), 123);
  for (const hash of ["#/apps?seq=1", "#/history?seq=0", "#/history?seq=-1", "#/history?seq=1&seq=2",
    "#/history?seq=1e3", "#/history?seq=9007199254740991", "#/history?seq=9007199254740993",
    "#/history?seq=javascript:alert(1)", "#/history?seq=01"]) assert.equal(linkedRecord(hash), null, hash);
});
