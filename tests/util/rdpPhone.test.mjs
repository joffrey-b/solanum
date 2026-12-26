import test from "node:test";
import assert from "node:assert/strict";
import { phoneDesktop, textSizeOf, TEXT_SIZES } from "./rdpPhone.mjs";

// What Rust makes of it (rdp::display): units x scale, rounded down, an even width.
const pixels = ({ width, height, scale }) => [Math.floor((width * scale) / 100) & ~1, Math.floor((height * scale) / 100)];

test("a usual phone gets its own pixels, about 720 units high, whichever way it is held", () => {
  const d = phoneDesktop(1080, 2400);
  assert.deepEqual(d, { width: 1600, height: 720, scale: 150 });
  assert.deepEqual(pixels(d), [2400, 1080]);
  assert.deepEqual(phoneDesktop(2400, 1080), d);
});

test("the text size changes the units, not the pixels", () => {
  const units = TEXT_SIZES.map(({ value }) => phoneDesktop(2400, 1080, value));
  assert.deepEqual(units.map((d) => d.scale), [125, 150, 200]);
  for (const d of units) {
    const [w, h] = pixels(d);
    assert.ok(2400 - w <= 4 && 1080 - h <= 4, `${w} x ${h}`);
  }
});

test("never more pixels than the screen has, and only a few fewer", () => {
  for (const [long, short] of [[2400, 1080], [2340, 1080], [3120, 1440], [3088, 1440], [1600, 720], [1280, 720], [2560, 1600], [2208, 1768], [960, 540], [3840, 2400]]) {
    for (const { value } of TEXT_SIZES) {
      const d = phoneDesktop(long, short, value);
      const [w, h] = pixels(d);
      assert.ok(w <= long && h <= short, `${long} x ${short} ${value}: ${w} x ${h}`);
      assert.ok(long - w <= 6 && short - h <= 4, `${long} x ${short} ${value}: ${w} x ${h}`);
      assert.ok(d.scale >= 100 && d.scale <= 300 && d.scale % 25 === 0, `${d.scale}`);
    }
  }
});

test("a small screen is never scaled below 100 %, a huge one not above 300 %", () => {
  assert.equal(phoneDesktop(800, 480).scale, 100);
  assert.equal(phoneDesktop(7680, 4320).scale, 300);
});

test("a screen that says nothing still gives a size", () => {
  assert.deepEqual(phoneDesktop(0, 0), { width: 1, height: 1, scale: 100 });
});

test("a saved text size that is not one of them is the usual one", () => {
  assert.equal(textSizeOf("larger"), "larger");
  for (const bad of [null, undefined, "", "huge"]) assert.equal(textSizeOf(bad), "normal");
});
