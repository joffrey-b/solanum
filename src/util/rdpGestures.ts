// What fingers on a remote desktop mean (Android), as a state machine: touch
// points and times in, actions out. No timers of its own: `wake` says when it
// wants to be told the time (a finger held still), so that every gesture can
// be tested as a table.
//
// Two ways to point. "touchpad": the screen is a laptop's touchpad, and a
// finger moves the pointer from wherever it is. "touch": a tap clicks where
// it lands. Both: two fingers scroll, a pinch zooms, a two-finger tap is a
// right click, and so is a finger held still; held, then moved, it drags.

export type PointingMode = "touchpad" | "touch";

export type Action =
  /** The pointer moves by this much (touchpad), CSS pixels. */
  | { a: "moveBy"; dx: number; dy: number }
  /** The pointer goes to this place of the box (touch). */
  | { a: "moveTo"; x: number; y: number }
  /** A button (0 left, 2 right) is pressed or let go. */
  | { a: "button"; button: 0 | 2; down: boolean }
  /** The page under the fingers moves by this much, CSS pixels. */
  | { a: "scroll"; dx: number; dy: number }
  /** The view moves by this much. */
  | { a: "pan"; dx: number; dy: number }
  /** The view is zoomed about this place of the box. */
  | { a: "zoom"; factor: number; x: number; y: number };

/** How far a finger may wander and still be held still, or tapping. */
export const SLOP = 10;
/** How much two fingers must part or close before it is a pinch. */
export const PINCH_SLOP = 24;
/** How long a finger is held still before it is a right click or a drag (ms). */
export const HOLD = 450;
/** Two taps this close (ms, CSS pixels) are a double click: Windows wants the
 * second one within a few pixels of the first, which no finger manages. */
export const DOUBLE_MS = 400;
export const DOUBLE_SLOP = 28;

interface Finger {
  id: number;
  x: number;
  y: number;
}

type State =
  | { s: "idle" }
  /** One finger down, still. */
  | { s: "one"; x: number; y: number; at: number }
  /** Held still long enough: a right click if it is lifted now. */
  | { s: "held"; x: number; y: number }
  | { s: "moving"; at: number }
  | { s: "dragging"; at: number }
  /** Two fingers down, still. */
  | { s: "two"; x: number; y: number; apart: number; at: number }
  | { s: "scrolling"; x: number; y: number }
  | { s: "pinching"; x: number; y: number; apart: number }
  /** Over: nothing more until every finger is up. */
  | { s: "done" };

export class Gestures {
  private fingers: Finger[] = [];
  private state: State = { s: "idle" };
  private lastTap: { x: number; y: number; at: number } | null = null;

  /** `canPan`: part of the desktop is out of sight, so one finger moves the
   * view in "touch" (it scrolls the server's window otherwise). */
  constructor(public mode: PointingMode, private canPan: () => boolean = () => false) {}

  /** When `tick` wants to be called (ms, the clock of the events), or null. */
  get wake(): number | null {
    return this.state.s === "one" ? this.state.at + HOLD : null;
  }

  down(id: number, x: number, y: number, now: number): Action[] {
    this.fingers = this.fingers.filter((f) => f.id !== id);
    this.fingers.push({ id, x, y });
    const st = this.state;
    if (this.fingers.length === 1) {
      // A finger whose end was never told: its button is let go first.
      const out = this.stop();
      this.state = { s: "one", x, y, at: now };
      return out;
    }
    if (this.fingers.length === 2 && (st.s === "one" || st.s === "held" || st.s === "moving")) {
      const { x: cx, y: cy, apart } = this.pair();
      this.state = { s: "two", x: cx, y: cy, apart, at: now };
      return [];
    }
    return this.stop();
  }

  move(id: number, x: number, y: number, now: number): Action[] {
    const f = this.fingers.find((o) => o.id === id);
    if (!f) return [];
    const dx = x - f.x;
    const dy = y - f.y;
    f.x = x;
    f.y = y;
    const st = this.state;
    switch (st.s) {
      case "one": {
        const wx = x - st.x;
        const wy = y - st.y;
        if (Math.hypot(wx, wy) <= SLOP) return [];
        this.state = { s: "moving", at: now };
        // From where it started: nothing of the movement is lost.
        return this.under(st, this.travel(wx, wy, Math.max(1, now - st.at)));
      }
      case "moving": {
        const ms = Math.max(1, now - st.at);
        st.at = now;
        return this.travel(dx, dy, ms);
      }
      case "held": {
        const wx = x - st.x;
        const wy = y - st.y;
        if (Math.hypot(wx, wy) <= SLOP) return [];
        this.state = { s: "dragging", at: now };
        const press: Action = { a: "button", button: 0, down: true };
        return this.mode === "touch"
          ? [{ a: "moveTo", x: st.x, y: st.y }, press, { a: "moveTo", x, y }]
          : [press, { a: "moveBy", dx: wx, dy: wy }];
      }
      case "dragging": {
        const ms = Math.max(1, now - st.at);
        st.at = now;
        return this.mode === "touch" ? [{ a: "moveTo", x, y }] : [accelerated(dx, dy, ms)];
      }
      case "two": {
        const c = this.pair();
        const wandered = Math.hypot(c.x - st.x, c.y - st.y);
        const parted = Math.abs(c.apart - st.apart);
        if (parted > PINCH_SLOP && parted > wandered) {
          this.state = { s: "pinching", x: c.x, y: c.y, apart: c.apart };
        } else if (wandered > SLOP) {
          this.state = { s: "scrolling", x: c.x, y: c.y };
          return this.under(st, [{ a: "scroll", dx: c.x - st.x, dy: c.y - st.y }]);
        }
        return [];
      }
      case "scrolling": {
        const c = this.pair();
        const out: Action = { a: "scroll", dx: c.x - st.x, dy: c.y - st.y };
        this.state = { s: "scrolling", x: c.x, y: c.y };
        return [out];
      }
      case "pinching": {
        const c = this.pair();
        const out: Action[] = [
          { a: "pan", dx: c.x - st.x, dy: c.y - st.y },
          { a: "zoom", factor: c.apart / st.apart, x: c.x, y: c.y },
        ];
        this.state = { s: "pinching", x: c.x, y: c.y, apart: c.apart };
        return out;
      }
      default:
        return [];
    }
  }

  up(id: number, now: number): Action[] {
    if (!this.fingers.some((f) => f.id === id)) return [];
    this.fingers = this.fingers.filter((f) => f.id !== id);
    const st = this.state;
    const last = this.fingers.length === 0;
    switch (st.s) {
      case "one":
        this.state = { s: "idle" };
        // Held long enough, though nobody came to say so.
        return now - st.at >= HOLD ? this.click(2, st) : this.tap(st, now);
      case "held":
        this.state = { s: "idle" };
        return this.click(2, st);
      case "dragging":
        this.state = { s: "idle" };
        return [{ a: "button", button: 0, down: false }];
      case "two":
        // The first of the two to leave decides; the other says nothing more.
        this.state = last ? { s: "idle" } : { s: "done" };
        return now - st.at < HOLD ? this.click(2, st) : [];
      default:
        this.state = last ? { s: "idle" } : { s: "done" };
        return [];
    }
  }

  /** A finger may have been held still long enough by now. */
  tick(now: number): Action[] {
    if (this.state.s === "one" && now - this.state.at >= HOLD) this.state = { s: "held", x: this.state.x, y: this.state.y };
    return [];
  }

  /** Whether a held finger would now click right, or drag: worth showing. */
  get holding(): boolean {
    return this.state.s === "held" || this.state.s === "dragging";
  }

  /** The system took the touches away (a notification pulled down, the tab
   * hidden): nothing stays pressed. */
  cancel(): Action[] {
    this.fingers = [];
    const out = this.stop();
    this.state = { s: "idle" };
    return out;
  }

  private stop(): Action[] {
    const dragging = this.state.s === "dragging";
    this.state = { s: "done" };
    return dragging ? [{ a: "button", button: 0, down: false }] : [];
  }

  private pair(): { x: number; y: number; apart: number } {
    const [p, q] = this.fingers;
    return { x: (p.x + q.x) / 2, y: (p.y + q.y) / 2, apart: Math.max(1, Math.hypot(p.x - q.x, p.y - q.y)) };
  }

  private travel(dx: number, dy: number, ms: number): Action[] {
    if (this.mode === "touchpad") return [accelerated(dx, dy, ms)];
    return [this.canPan() ? { a: "pan", dx, dy } : { a: "scroll", dx, dy }];
  }

  /** A server scrolls what is under its pointer: in "touch", that is brought
   * to the fingers first. */
  private under(at: { x: number; y: number }, actions: Action[]): Action[] {
    return this.mode === "touch" && actions[0]?.a === "scroll" ? [{ a: "moveTo", x: at.x, y: at.y }, ...actions] : actions;
  }

  private tap(at: { x: number; y: number }, now: number): Action[] {
    const before = this.lastTap;
    const twice = before !== null && now - before.at <= DOUBLE_MS && Math.hypot(at.x - before.x, at.y - before.y) <= DOUBLE_SLOP;
    // The second tap of two lands where the first one did.
    const place = twice && before ? before : at;
    this.lastTap = twice ? null : { x: at.x, y: at.y, at: now };
    return this.click(0, place);
  }

  private click(button: 0 | 2, at: { x: number; y: number }): Action[] {
    const click: Action[] = [
      { a: "button", button, down: true },
      { a: "button", button, down: false },
    ];
    return this.mode === "touch" ? [{ a: "moveTo", x: at.x, y: at.y }, ...click] : click;
  }
}

/** The pointer's way for a finger's: one for one when slow, to hit small
 * things, up to three times as far when fast, to cross the screen. */
export function accelerated(dx: number, dy: number, ms: number): Action {
  const speed = Math.hypot(dx, dy) / Math.max(1, ms); // CSS pixels a millisecond
  const gain = 1 + 2 * Math.min(1, Math.max(0, (speed - 0.15) / 1.2));
  return { a: "moveBy", dx: dx * gain, dy: dy * gain };
}

/** Scrolling, in whole notches (120 units): xrdp takes any wheel event for
 * one. The rest waits for the next movement. */
export class Notches {
  private x = 0;
  private y = 0;

  /** The notches for a movement of the page under the fingers: positive up
   * and right, as RDP counts them. */
  add(dx: number, dy: number, perNotch = 36): { vertical: number; horizontal: number } {
    this.x += dx;
    this.y += dy;
    const take = (v: number) => Math.trunc(v / perNotch) || 0; // never -0
    const vertical = take(this.y);
    const horizontal = take(this.x);
    this.y -= vertical * perNotch;
    this.x -= horizontal * perNotch;
    // The page follows the fingers: up brings what is below, which is the
    // wheel turned towards the user. Sideways the wheel's signs are opposite.
    return { vertical, horizontal: horizontal === 0 ? 0 : -horizontal };
  }

  reset() {
    this.x = this.y = 0;
  }
}
