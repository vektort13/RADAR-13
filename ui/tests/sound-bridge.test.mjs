import test from "node:test";
import assert from "node:assert/strict";
import { checkHostEnvelope } from "../js/transport/envelope.js";
import { createClient } from "../js/transport/index.js";
import { initialState, reduce } from "../js/store.js";

const hello = { t: "hello", host_version: "0.1.0", locale: "ru", dev_mode: false, capture_excluded: true };

test("sound hello accepts a boolean or an older host and rejects coerced values", () => {
  for (const envelope of [hello, { ...hello, sound_enabled: true }, { ...hello, sound_enabled: false }]) {
    assert.equal(checkHostEnvelope(envelope).ok, true);
  }
  for (const value of [null, 0, 1, "false", [], {}]) {
    assert.equal(checkHostEnvelope({ ...hello, sound_enabled: value }).ok, false);
  }
});

test("host sound preference updates without touching appearance, service or decisions", () => {
  let state = initialState();
  const service = state.data;
  const apply = (env) => { state = reduce(state, { type: "envelope", env, mono: 0, utc: 0 }); };
  apply({ ...hello, sound_enabled: true });
  assert.equal(state.host.soundEnabled, true);
  apply({ ...hello, sound_enabled: false });
  assert.equal(state.host.soundEnabled, false);
  assert.equal(state.data, service);
  assert.deepEqual(state.prompts, []);
  apply(hello);
  assert.equal(state.host.soundEnabled, null, "an older host never pretends to support mute");
});

test("sound actions send exact native values and refuse arbitrary audio inputs", () => {
  for (const kind of ["bridge", "demo", "none"]) {
    const posted = [];
    const client = createClient({ kind, post: (env) => posted.push(env) }, { onEnvelope() {} });
    client.ui("set_sound", true);
    client.ui("set_sound", false);
    client.ui("preview_sound");
    for (const value of [null, 0, "false", {}, "C:\\malware.wav"]) client.ui("set_sound", value);
    for (const value of [true, "https://example.com/audio.wav", {}]) client.ui("preview_sound", value);
    assert.deepEqual(posted, kind === "bridge" ? [
      { t: "ui", action: "set_sound", value: true },
      { t: "ui", action: "set_sound", value: false },
      { t: "ui", action: "preview_sound", value: null },
    ] : []);
  }
});
