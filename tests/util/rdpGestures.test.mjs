import test from "node:test";
import assert from "node:assert/strict";
import { Gestures, Notches, accelerated, HOLD, SLOP, PINCH_SLOP, DOUBLE_MS, DOUBLE_SLOP } from "./rdpGestures.mjs";

const DOWN = (b) => ({ a: "button", button: b, down: true });
const UP = (b) => ({ a: "button", button: b, down: false });
const TO = (x, y) => ({ a: "moveTo", x, y });
const kinds = (actions) => actions.map((x) => x.a);

test("a tap: a click at the pointer, or where it lands", () => {
  const pad = new Gestures("touchpad");
  assert.deepEqual(pad.down(1, 50, 60, 0), []);
  assert.deepEqual(pad.move(1, 50 + SLOP - 1, 60, 50), [], "a finger trembles");
  assert.deepEqual(pad.up(1, 100), [DOWN(0), UP(0)]);
  const touch = new Gestures("touch");
  touch.down(1, 50, 60, 0);
  assert.deepEqual(touch.up(1, 100), [TO(50, 60), DOWN(0), UP(0)]);
});

test("two quick taps close to each other land on the same place: a double click", () => {
  const g = new Gestures("touch");
  const tap = (x, y, at) => (g.down(1, x, y, at), g.up(1, at + 50));
  assert.deepEqual(tap(100, 100, 0)[0], TO(100, 100));
  assert.deepEqual(tap(100 + DOUBLE_SLOP - 5, 100, 200)[0], TO(100, 100));
  assert.deepEqual(tap(110, 100, 400)[0], TO(110, 100), "a third one starts over");
  assert.deepEqual(tap(110 + DOUBLE_SLOP + 5, 100, 600)[0], TO(110 + DOUBLE_SLOP + 5, 100), "too far");
  assert.deepEqual(tap(145, 100, 700 + DOUBLE_MS + 100)[0], TO(145, 100), "too late");
});

test("held still, then lifted: a right click, whether or not the clock came by", () => {
  for (const ticks of [true, false]) {
    const g = new Gestures("touchpad");
    g.down(1, 10, 10, 1000);
    assert.equal(g.wake, 1000 + HOLD);
    if (ticks) {
      g.tick(1000 + HOLD - 1);
      assert.equal(g.holding, false);
      g.tick(1000 + HOLD);
      assert.equal(g.holding, true);
      assert.equal(g.wake, null);
    }
    assert.deepEqual(g.up(1, 1000 + HOLD + 5), [DOWN(2), UP(2)]);
  }
  const touch = new Gestures("touch");
  touch.down(1, 10, 20, 0);
  touch.tick(HOLD);
  assert.deepEqual(touch.up(1, HOLD + 5), [TO(10, 20), DOWN(2), UP(2)]);
});

test("held, then moved: a drag from where it was held", () => {
  const touch = new Gestures("touch");
  touch.down(1, 10, 20, 0);
  touch.tick(HOLD);
  assert.deepEqual(touch.move(1, 40, 20, HOLD + 10), [TO(10, 20), DOWN(0), TO(40, 20)]);
  assert.deepEqual(touch.move(1, 60, 25, HOLD + 20), [TO(60, 25)]);
  assert.deepEqual(touch.up(1, HOLD + 30), [UP(0)]);
  const pad = new Gestures("touchpad");
  pad.down(1, 10, 20, 0);
  pad.tick(HOLD);
  assert.deepEqual(kinds(pad.move(1, 40, 20, HOLD + 10)), ["button", "moveBy"]);
  assert.deepEqual(pad.up(1, HOLD + 30), [UP(0)]);
});

test("one finger moves: the pointer, or the view, or the page", () => {
  const pad = new Gestures("touchpad");
  pad.down(1, 0, 0, 0);
  const [first] = pad.move(1, 20, 0, 1000);
  assert.deepEqual(first, { a: "moveBy", dx: 20, dy: 0 }, "slowly: one for one, from where it started");
  assert.deepEqual(kinds(pad.move(1, 30, 0, 1010)), ["moveBy"]);
  assert.deepEqual(pad.up(1, 1100), [], "no click after a movement");
  for (const [zoomed, kind] of [[true, "pan"], [false, "scroll"]]) {
    const touch = new Gestures("touch", () => zoomed);
    touch.down(1, 0, 0, 0);
    const scrolled = { a: kind, dx: 0, dy: 20 };
    assert.deepEqual(touch.move(1, 0, 20, 10), zoomed ? [scrolled] : [TO(0, 0), scrolled], "a server scrolls what is under its pointer");
    assert.deepEqual(kinds(touch.move(1, 0, 40, 20)), [kind], "brought there once");
    assert.deepEqual(touch.up(1, 50), []);
  }
});

test("two fingers: a right click, scrolling, or a pinch", () => {
  const start = (mode = "touchpad") => {
    const g = new Gestures(mode);
    g.down(1, 100, 100, 0);
    g.down(2, 200, 100, 20);
    return g;
  };
  const tap = start();
  assert.deepEqual(tap.up(2, 100), [DOWN(2), UP(2)]);
  assert.deepEqual(tap.up(1, 110), [], "the other finger says nothing more");
  assert.deepEqual(start("touch").up(1, 100), [TO(150, 100), DOWN(2), UP(2)]);
  assert.deepEqual(start().up(1, 20 + HOLD), [], "rested, not tapped");

  const scroll = start();
  scroll.move(1, 100, 120, 30);
  const s = [...scroll.move(2, 200, 125, 40), ...scroll.move(1, 100, 130, 50)];
  assert.ok(s.length && s.every((x) => x.a === "scroll"), JSON.stringify(s));
  assert.equal(s.reduce((sum, x) => sum + x.dy, 0), 27.5, "the middle of the fingers, from the start");
  assert.deepEqual(scroll.up(1, 60), []);
  assert.deepEqual(scroll.move(2, 0, 0, 70), [], "a finger left behind does nothing");
  assert.deepEqual(scroll.up(2, 80), []);
  assert.deepEqual(start("touch").move(1, 100, 140, 30), [TO(150, 100), { a: "scroll", dx: 0, dy: 20 }], "under the fingers");

  const pinch = start();
  assert.deepEqual(pinch.move(1, 100 - PINCH_SLOP - 1, 100, 30), [], "it became a pinch");
  const z = pinch.move(2, 300, 100, 40);
  assert.deepEqual(kinds(z), ["pan", "zoom"]);
  assert.ok(z[1].factor > 1 && z[1].y === 100);
});

test("a movement of one finger can become a scroll with two", () => {
  const g = new Gestures("touchpad");
  g.down(1, 0, 0, 0);
  g.move(1, 50, 0, 100);
  g.down(2, 100, 0, 120);
  g.move(1, 50, 30, 130);
  assert.deepEqual(kinds(g.move(2, 100, 30, 140)), ["scroll"]);
});

test("nothing stays pressed: a third finger, or the system taking the touches away", () => {
  const dragging = () => {
    const g = new Gestures("touch");
    g.down(1, 0, 0, 0);
    g.tick(HOLD);
    g.move(1, 50, 0, HOLD + 1);
    return g;
  };
  assert.deepEqual(dragging().cancel(), [UP(0)]);
  const g = dragging();
  assert.deepEqual(g.down(2, 5, 5, HOLD + 2), [UP(0)]);
  assert.deepEqual([...g.move(1, 80, 0, HOLD + 3), ...g.up(1, HOLD + 4), ...g.up(2, HOLD + 5)], []);
  g.down(1, 0, 0, 5000);
  assert.deepEqual(kinds(g.up(1, 5050)), ["moveTo", "button", "button"], "and the next touch is a new one");
  const idle = new Gestures("touchpad");
  assert.deepEqual([...idle.cancel(), ...idle.up(9, 0), ...idle.move(9, 1, 1, 0)], []);
});

test("every press is let go, whatever the fingers do", () => {
  let seed = 7;
  const random = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  for (const mode of ["touchpad", "touch"]) {
    const g = new Gestures(mode, () => random(2) === 0);
    let held = 0;
    let now = 0;
    const take = (actions) => {
      for (const x of actions) {
        if (x.a !== "button") continue;
        held += x.down ? 1 : -1;
        assert.ok(held === 0 || held === 1, "one button at a time");
      }
    };
    const down = new Set();
    for (let i = 0; i < 20000; i++) {
      now += random(300);
      const id = 1 + random(3);
      const [x, y] = [random(400), random(400)];
      switch (random(5)) {
        case 0: down.add(id); take(g.down(id, x, y, now)); break;
        case 1: down.delete(id); take(g.up(id, now)); break;
        case 2: take(g.tick(now)); break;
        case 3: if (random(40) === 0) { down.clear(); take(g.cancel()); } break;
        default: take(g.move(id, x, y, now));
      }
      if (down.size === 0) assert.equal(held, 0, `step ${i}`);
    }
  }
});

test("a fast finger crosses the screen, a slow one is precise", () => {
  assert.deepEqual(accelerated(2, 0, 100), { a: "moveBy", dx: 2, dy: 0 });
  assert.deepEqual(accelerated(100, 0, 10), { a: "moveBy", dx: 300, dy: 0 });
});

test("scrolling goes in whole notches, the page following the fingers", () => {
  const n = new Notches();
  assert.deepEqual(n.add(0, 20), { vertical: 0, horizontal: 0 });
  assert.deepEqual(n.add(0, 20), { vertical: 1, horizontal: 0 }, "down: what is above, as the wheel turned away");
  assert.deepEqual(n.add(0, -80), { vertical: -2, horizontal: 0 });
  assert.deepEqual(n.add(40, 0), { vertical: 0, horizontal: -1 });
  n.reset();
  assert.deepEqual(n.add(0, 35), { vertical: 0, horizontal: 0 });
});
