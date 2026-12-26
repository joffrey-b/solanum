import test from "node:test";
import assert from "node:assert/strict";
import { Modifiers } from "./rdpModifiers.mjs";
import { ALT, CTRL, SHIFT, WINDOWS } from "./rdpKeys.mjs";

const down = (code) => ({ t: "key", code, down: true });
const up = (code) => ({ t: "key", code, down: false });

test("armed: for the next key only, pressed around it", () => {
  const m = new Modifiers();
  assert.deepEqual(m.tap("ctrl"), [], "nothing is sent before it is used");
  assert.equal(m.state.ctrl, "armed");
  assert.equal(m.shortcut, true);
  assert.deepEqual(m.press(), [down(CTRL)]);
  assert.deepEqual(m.used(), [up(CTRL)]);
  assert.equal(m.any, false);
  assert.deepEqual([...m.press(), ...m.used()], []);
});

test("locked: stays pressed from its first use until it is let go", () => {
  const m = new Modifiers();
  m.tap("alt");
  m.tap("alt");
  assert.equal(m.state.alt, "locked");
  assert.deepEqual([...m.press(), ...m.used()], [down(ALT)]);
  assert.deepEqual([...m.press(), ...m.used()], [], "Tab, Tab, with Alt held");
  assert.deepEqual(m.tap("alt"), [up(ALT)]);
  assert.equal(m.any, false);
});

test("tapped and let go again without being used: the server hears nothing", () => {
  const m = new Modifiers();
  assert.deepEqual([...m.tap("win"), ...m.tap("win"), ...m.tap("win")], []);
  assert.equal(m.state.win, "off");
});

test("several at once are let go in reverse, and Shift alone is not a shortcut", () => {
  const m = new Modifiers();
  m.tap("shift");
  assert.equal(m.any, true);
  assert.equal(m.shortcut, false);
  m.tap("ctrl");
  m.tap("win");
  m.tap("win");
  assert.deepEqual(m.press(), [down(CTRL), down(SHIFT), down(WINDOWS)]);
  assert.deepEqual(m.used(), [up(SHIFT), up(CTRL)]);
  assert.deepEqual(m.reset(), [up(WINDOWS)]);
  assert.equal(m.any, false);
});

test("a wheel is turned with what is locked, never with what waits for a key", () => {
  const m = new Modifiers();
  m.tap("shift");
  m.tap("ctrl");
  m.tap("ctrl");
  assert.deepEqual(m.press(true), [down(CTRL)]);
  assert.equal(m.state.shift, "armed");
});

test("a combination leaves a modifier the bar holds where it is", () => {
  const C = 0x2e;
  const V = 0x2f;
  const m = new Modifiers();
  m.tap("ctrl");
  m.tap("ctrl");
  assert.deepEqual(m.around(CTRL, C), [down(CTRL), down(C), up(C)], "Ctrl locked, then Copy");
  assert.deepEqual(m.around(V), [down(V), up(V)], "and Ctrl is still down for V");
  assert.deepEqual(m.tap("ctrl"), [up(CTRL)]);
  // Armed, it is let go once; not touched, the combination is its own.
  m.tap("ctrl");
  assert.deepEqual(m.around(CTRL, C), [down(CTRL), down(C), up(C), up(CTRL)]);
  assert.deepEqual(m.around(CTRL, C), [down(CTRL), down(C), up(C), up(CTRL)]);
  // Another one than the combination's own.
  m.tap("shift");
  m.tap("shift");
  assert.deepEqual(m.around(CTRL, SHIFT, C), [down(SHIFT), down(CTRL), down(C), up(C), up(CTRL)]);
  assert.deepEqual(m.reset(), [up(SHIFT)]);
});

test("the server released everything: a locked key is pressed again when used", () => {
  const m = new Modifiers();
  m.tap("ctrl");
  m.tap("ctrl");
  m.press();
  m.forget();
  assert.equal(m.state.ctrl, "locked");
  assert.deepEqual(m.press(), [down(CTRL)]);
  m.forget();
  assert.deepEqual(m.reset(), [], "nothing left to release");
});
