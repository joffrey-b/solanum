import test from "node:test";
import assert from "node:assert/strict";
import { FILLER, typed, worn, batches, packets, keysFor, layoutOf } from "./rdpText.mjs";
import { KEYBOARD_LAYOUTS } from "./rdpSettings.mjs";
import { scancodeOf, SHIFT } from "./rdpKeys.mjs";

test("what the field gained is typed, what it lost is Backspace", () => {
  assert.deepEqual(typed(FILLER, FILLER + "a"), { backspaces: 0, text: "a" });
  assert.deepEqual(typed(FILLER, FILLER.slice(0, -1)), { backspaces: 1, text: "" });
  assert.deepEqual(typed(FILLER + "teh", FILLER + "the "), { backspaces: 2, text: "he " }, "a keyboard that rewrites a word");
  assert.deepEqual(typed(FILLER + "abc", FILLER), { backspaces: 3, text: "" });
  assert.deepEqual(typed(FILLER, FILLER), { backspaces: 0, text: "" });
  assert.deepEqual(typed(FILLER, "x"), { backspaces: FILLER.length - 1, text: "" });
});

test("the field starts over before it is empty, or long", () => {
  assert.equal(worn(FILLER), false);
  assert.equal(worn(FILLER + "a word"), false);
  assert.equal(worn(FILLER.slice(0, 31)), true);
  assert.equal(worn(FILLER + "a".repeat(140)), true);
  assert.ok(FILLER.split(/\W/).every((word) => word.length <= 5), "deleting a word at a time deletes little");
  assert.ok(!/\s$/.test(FILLER));
});

test("a character outside the BMP is one character, never half of one", () => {
  assert.deepEqual(typed("x😀", "x"), { backspaces: 1, text: "" });
  // 😀 and 😁 share their first UTF-16 unit.
  assert.deepEqual(typed("x😀", "x😁"), { backspaces: 1, text: "😁" });
  assert.deepEqual(typed("x", "xé€"), { backspaces: 0, text: "é€" });
});

test("long text goes in batches Rust takes, whole characters each", () => {
  assert.deepEqual(batches(""), []);
  const text = "😀é".repeat(1500);
  const parts = batches(text);
  assert.equal(parts.join(""), text);
  for (const p of parts) assert.ok(new TextEncoder().encode(p).length <= 4096 && !/^[\udc00-\udfff]|[\ud800-\udbff]$/.test(p));
});

test("events go in the groups Rust takes, in order, one text in each", () => {
  const key = { t: "key" };
  const text = { t: "text" };
  assert.deepEqual(packets([]), []);
  assert.deepEqual(packets([key, text, key, text, text]), [[key, text, key], [text], [text]]);
  assert.deepEqual(packets(Array(5).fill(key), 2).map((p) => p.length), [2, 2, 1]);
});

test("a shortcut's letter is the key it has on the server's layout", () => {
  const code = (name) => [scancodeOf(name)];
  assert.deepEqual(keysFor("z", 0x0409), code("KeyZ"));
  assert.deepEqual(keysFor("a", 0x040c), code("KeyQ"), "AZERTY");
  assert.deepEqual(keysFor("m", 0x040c), code("Semicolon"));
  assert.deepEqual(keysFor("z", 0x0407), code("KeyY"), "QWERTZ");
  assert.deepEqual(keysFor("c", 0x00010409), code("KeyI"), "Dvorak");
  assert.deepEqual(keysFor("с", 0x0419), code("KeyC"), "the Cyrillic letter on C's key");
  assert.deepEqual(keysFor("c", 0x0419), code("KeyC"));
  assert.deepEqual(keysFor("C", 0x0409), [SHIFT, scancodeOf("KeyC")]);
  assert.deepEqual(keysFor("1", 0x040c), code("Digit1"));
  assert.deepEqual(keysFor("1", 0x040c, false), [SHIFT, scancodeOf("Digit1")], "typed, not a shortcut");
  assert.deepEqual(keysFor("0", 0x0813, false), [SHIFT, scancodeOf("Digit0")]);
  assert.deepEqual(keysFor("1", 0x0407, false), code("Digit1"));
  assert.deepEqual(keysFor("a", 0x040c, false), code("KeyQ"));
  assert.deepEqual(keysFor("0", 0x0409), code("Digit0"));
  assert.deepEqual(keysFor("+", 0x0407), code("NumpadAdd"));
  assert.deepEqual(keysFor("/", 0x0407), code("NumpadDivide"));
  for (const none of ["é", "😀", "", "ab", "12", "constructor", "ß"]) assert.equal(keysFor(none, 0x0407), null, none);
});

test("every letter has a key of its own on every layout", () => {
  for (const { id, label } of KEYBOARD_LAYOUTS) {
    const keys = [..."abcdefghijklmnopqrstuvwxyz"].map((c) => keysFor(c, id));
    assert.ok(keys.every((k) => k && k.length === 1), label);
    assert.equal(new Set(keys.map((k) => k[0])).size, 26, label);
  }
});

test("the phone's language gives a layout the server can be told", () => {
  const ids = new Set(KEYBOARD_LAYOUTS.map((k) => k.id));
  const cases = {
    "fr-FR": 0x040c, fr: 0x040c, "fr-BE": 0x0813, "nl-BE": 0x0813, "fr-CH": 0x100c, "fr-CA": 0x0409, "de-AT": 0x0407, "de-CH": 0x0807,
    "en-US": 0x0409, "en-GB": 0x0809, "en-AU": 0x0409, "es-ES": 0x040a, es: 0x040a, "es-MX": 0x080a, "es-419": 0x080a,
    "pt-BR": 0x0416, "pt-PT": 0x0816, "nb-NO": 0x0414, "ja-JP": 0x0411, "ru_RU": 0x0419, "zh-CN": 0x0409, "": 0x0409, "fil-PH": 0x0409,
  };
  for (const [language, id] of Object.entries(cases)) {
    assert.equal(layoutOf(language), id, language);
    assert.ok(ids.has(id), language);
  }
  assert.equal(layoutOf(undefined), 0x0409);
});
