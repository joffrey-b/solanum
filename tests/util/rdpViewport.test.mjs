import test from "node:test";
import assert from "node:assert/strict";
import { WHOLE, MAX_ZOOM, fitted, clamped, zoomedAt, pannedBy, overflows, following, toBox, toDesktopPoint, inside } from "./rdpViewport.mjs";

const desktop = { w: 2400, h: 1080 };
const landscape = { w: 914.29, h: 411.43 };
const portrait = { w: 411.43, h: 914.29 };
const near = (a, b, by = 0.01) => assert.ok(Math.abs(a - b) <= by, `${a} is not ${b}`);

test("the whole desktop fits, one for one with the screen's pixels where it can", () => {
  const base = fitted(desktop, landscape, 2.625);
  near(base.w, 2400 / 2.625, 1e-6);
  near(base.h, 1080 / 2.625, 1e-6);
  // A desktop a few pixels smaller than the screen is not stretched over it.
  near(fitted({ w: 2394, h: 1077 }, landscape, 2.625).w, 2394 / 2.625, 1e-6);
  const held = fitted(desktop, portrait, 2.625);
  near(held.w, 411.43);
  near(held.h, 185.14);
  assert.equal(fitted({ w: 800, h: 600 }, { w: 1200, h: 1200 }, 1).w, 1200, "a small one is enlarged");
  assert.deepEqual(fitted(desktop, { w: 0, h: 100 }, 1), { w: 0, h: 0 });
});

test("the view has no gap at an edge, and is centred where it is smaller", () => {
  const base = fitted(desktop, portrait, 2.625);
  const v = clamped(WHOLE, base, portrait);
  near(v.x, 0);
  near(v.y, (914.29 - 185.14) / 2);
  const z = clamped({ zoom: 2, x: 500, y: 0 }, base, portrait);
  near(z.x, 0);
  near(clamped({ zoom: 2, x: -5000, y: 0 }, base, portrait).x, 411.43 - 2 * 411.43);
  assert.equal(clamped({ zoom: 99, x: 0, y: 0 }, base, portrait).zoom, MAX_ZOOM);
  assert.equal(clamped({ zoom: 0.2, x: 0, y: 0 }, base, portrait).zoom, 1);
});

test("a pinch keeps what is under the fingers there", () => {
  const base = fitted(desktop, landscape, 2.625);
  const at = { x: 600, y: 200 };
  const before = toDesktopPoint(WHOLE, at, desktop, base);
  const v = zoomedAt(WHOLE, 2.5, at, base, landscape);
  const after = toDesktopPoint(v, at, desktop, base);
  near(before.x, after.x, 0.5);
  near(before.y, after.y, 0.5);
  assert.equal(zoomedAt(v, 0.01, at, base, landscape).zoom, 1);
  assert.ok(overflows(v, base, landscape) && !overflows(WHOLE, base, landscape));
});

test("places go to the desktop and back", () => {
  const base = fitted(desktop, landscape, 2.625);
  const v = pannedBy(zoomedAt(WHOLE, 3, { x: 0, y: 0 }, base, landscape), -200, -100, base, landscape);
  for (const p of [{ x: 0, y: 0 }, { x: 1200, y: 540 }, { x: 2399, y: 1079 }]) {
    const back = toDesktopPoint(v, toBox(v, p, desktop, base), desktop, base);
    near(back.x, p.x);
    near(back.y, p.y);
  }
  assert.deepEqual(toDesktopPoint(WHOLE, { x: -50, y: 9999 }, desktop, base), { x: 0, y: 1079 }, "outside: the nearest pixel");
  assert.deepEqual(inside({ x: 5000, y: -3 }, desktop), { x: 2399, y: 0 });
});

test("the view follows the pointer, no further than needed", () => {
  const base = fitted(desktop, landscape, 2.625);
  const v = zoomedAt(WHOLE, 3, { x: 0, y: 0 }, base, landscape);
  assert.deepEqual(following(v, { x: 300, y: 150 }, desktop, base, landscape), v, "in view: it stays");
  const f = following(v, { x: 2000, y: 900 }, desktop, base, landscape);
  const p = toBox(f, { x: 2000, y: 900 }, desktop, base);
  near(p.x, landscape.w - 48);
  near(p.y, landscape.h - 48);
  // The keyboard leaves a low box: the pointer is still inside it.
  const low = { w: 914, h: 150 };
  const k = following(v, { x: 1200, y: 1079 }, desktop, base, low);
  const q = toBox(k, { x: 1200, y: 1079 }, desktop, base);
  assert.ok(q.y >= 0 && q.y <= 150, `${q.y}`);
});
