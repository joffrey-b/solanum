import test from "node:test";
import assert from "node:assert/strict";
import { scancodeOf, chord, CTRL, ALT, DELETE, WINDOWS, TAB, LEFT, RIGHT } from "./rdpKeys.mjs";

test("physical keys map to set-1 scancodes, extended ones with 0xE0", () => {
  assert.equal(scancodeOf("KeyA"), 0x1e);
  assert.equal(scancodeOf("KeyQ"), 0x10, "the key, not the letter: AZERTY's A is KeyQ");
  assert.equal(scancodeOf("Semicolon"), 0x27);
  assert.equal(scancodeOf("Enter"), 0x1c);
  assert.equal(scancodeOf("NumpadEnter"), 0xe01c);
  assert.equal(scancodeOf("ArrowLeft"), 0xe04b);
  assert.equal(scancodeOf("MetaLeft"), WINDOWS);
  assert.equal(scancodeOf("Delete"), DELETE);
  assert.equal(scancodeOf("IntlBackslash"), 0x56, "the key beside left Shift on ISO keyboards");
  for (const unknown of ["", "Fn", "MediaPlayPause", "toString", "constructor", "__proto__"]) {
    assert.equal(scancodeOf(unknown), undefined, unknown);
  }
});

test("every scancode is one Rust accepts", () => {
  const codes = ["Escape", "Digit0", "KeyZ", "F12", "Numpad0", "IntlRo", "IntlYen", "NumpadEqual", "PrintScreen", "ContextMenu", "PageDown", "Insert"]
    .map(scancodeOf);
  for (const c of codes) {
    const low = c & 0xff;
    assert.ok((c >> 8 === 0 || c >> 8 === 0xe0) && low >= 1 && low <= 0x7f, c.toString(16));
  }
});

test("a chord presses in order and releases in reverse", () => {
  assert.deepEqual(chord(CTRL, ALT, DELETE), [
    { t: "key", code: CTRL, down: true },
    { t: "key", code: ALT, down: true },
    { t: "key", code: DELETE, down: true },
    { t: "key", code: DELETE, down: false },
    { t: "key", code: ALT, down: false },
    { t: "key", code: CTRL, down: false },
  ]);
});

test("the buttons' keys are the physical keys they name", () => {
  assert.equal(WINDOWS, scancodeOf("MetaLeft"));
  assert.equal(TAB, scancodeOf("Tab"));
  assert.equal(LEFT, scancodeOf("ArrowLeft"));
  assert.equal(RIGHT, scancodeOf("ArrowRight"));
  assert.deepEqual(chord(CTRL, WINDOWS, RIGHT).map((k) => [k.code, k.down]), [
    [CTRL, true], [WINDOWS, true], [RIGHT, true], [RIGHT, false], [WINDOWS, false], [CTRL, false],
  ]);
});
