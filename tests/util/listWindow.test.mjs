import test from "node:test";
import assert from "node:assert/strict";
import { listWindow, UNMEASURED_ROWS } from "./listWindow.mjs";

const base = { count: 200000, rowHeight: 24.5, offset: 30, scrollTop: 0, viewport: 490, overscan: 10 };

test("only the rows on screen and a margin are rendered, the spacers keep the full height", () => {
  const w = listWindow(base);
  assert.equal(w.start, 0);
  assert.equal(w.end, Math.ceil((490 - 30) / 24.5) + 10);
  assert.equal(w.top, 0);
  assert.equal(w.top + (w.end - w.start) * 24.5 + w.bottom, 200000 * 24.5, "the scroll height is the whole list's");
});

test("scrolled into the list: the window follows, fractional heights stay exact", () => {
  const scrollTop = 30 + 100000 * 24.5;
  const w = listWindow({ ...base, scrollTop });
  assert.equal(w.start, 100000 - 10);
  assert.ok(w.end >= 100000 + Math.ceil(490 / 24.5));
  assert.equal(w.top, w.start * 24.5);
  assert.equal(w.top + (w.end - w.start) * 24.5 + w.bottom, 200000 * 24.5);
});

test("the header's offset: rows start below it", () => {
  // Scrolled less than the header: still the first row.
  assert.equal(listWindow({ ...base, scrollTop: 20 }).start, 0);
  // One row past the header and the overscan's reach.
  const w = listWindow({ ...base, scrollTop: 30 + 24.5 * 15, overscan: 0 });
  assert.equal(w.start, 15);
});

test("the end of the list, and scrolled past it after the list shrank", () => {
  const atEnd = listWindow({ ...base, scrollTop: 30 + 200000 * 24.5 - 490 });
  assert.equal(atEnd.end, 200000);
  assert.equal(atEnd.bottom, 0);
  const past = listWindow({ ...base, count: 50, scrollTop: 30 + 100000 * 24.5 });
  assert.equal(past.end, 50);
  assert.ok(past.start < 50 && past.start >= 0, "the last screenful, not nothing");
});

test("an empty list, and a pane that cannot be measured (hidden)", () => {
  assert.deepEqual(listWindow({ ...base, count: 0 }), { start: 0, end: 0, top: 0, bottom: 0 });
  const hidden = listWindow({ ...base, viewport: 0 });
  assert.equal(hidden.start, 0);
  assert.equal(hidden.end, UNMEASURED_ROWS);
  const unmeasured = listWindow({ ...base, rowHeight: 0 });
  assert.equal(unmeasured.end, UNMEASURED_ROWS);
  assert.equal(unmeasured.bottom, 0);
  assert.equal(listWindow({ ...base, scrollTop: NaN }).end, UNMEASURED_ROWS);
});

test("a short list is rendered whole", () => {
  const w = listWindow({ ...base, count: 12 });
  assert.deepEqual({ start: w.start, end: w.end, top: w.top, bottom: w.bottom }, { start: 0, end: 12, top: 0, bottom: 0 });
});
