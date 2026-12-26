// Ctrl, Alt, Shift and Win on a phone's key bar (Android), as in the
// terminal's (MobileKeyBar): one tap arms a key for the next key or click, a
// second one locks it, a third lets go.
//
// A key is pressed on the server only when something uses it, so arming one
// and changing one's mind does nothing there (Win alone opens the Start menu,
// Alt alone a window's menu bar). A locked one then stays pressed until it is
// let go: Alt locked, Tab, Tab goes through the windows.

import { ALT, CTRL, SHIFT, WINDOWS, chord, type KeyEvent } from "./rdpKeys";

export type Modifier = "ctrl" | "alt" | "shift" | "win";
export type ModifierState = "off" | "armed" | "locked";

export const MODIFIERS: { id: Modifier; label: string; code: number }[] = [
  { id: "ctrl", label: "Ctrl", code: CTRL },
  { id: "alt", label: "Alt", code: ALT },
  { id: "shift", label: "Shift", code: SHIFT },
  { id: "win", label: "Win", code: WINDOWS },
];

export type ModifierStates = Record<Modifier, ModifierState>;

const NEXT: Record<ModifierState, ModifierState> = { off: "armed", armed: "locked", locked: "off" };

export class Modifiers {
  private states: ModifierStates = { ctrl: "off", alt: "off", shift: "off", win: "off" };
  private held = new Set<Modifier>();

  get state(): ModifierStates {
    return { ...this.states };
  }

  get any(): boolean {
    return MODIFIERS.some((m) => this.states[m.id] !== "off");
  }

  /** Whether what is typed now is a shortcut, not text: Shift alone is not. */
  get shortcut(): boolean {
    return MODIFIERS.some((m) => m.id !== "shift" && this.states[m.id] !== "off");
  }

  /** A tap on its key: armed, locked, off. */
  tap(id: Modifier): KeyEvent[] {
    this.states[id] = NEXT[this.states[id]];
    return this.states[id] === "off" ? this.letGo((m) => m === id) : [];
  }

  /** Before a key or a button: what is armed or locked (`lockedOnly`, for a
   * wheel, which has no end) is pressed. */
  press(lockedOnly = false): KeyEvent[] {
    const out: KeyEvent[] = [];
    for (const { id, code } of MODIFIERS) {
      if (this.states[id] === "off" || this.held.has(id) || (lockedOnly && this.states[id] !== "locked")) continue;
      this.held.add(id);
      out.push({ t: "key", code, down: true });
    }
    return out;
  }

  /** After it: what was armed is used up. */
  used(): KeyEvent[] {
    const armed = MODIFIERS.filter((m) => this.states[m.id] === "armed").map((m) => m.id);
    for (const id of armed) this.states[id] = "off";
    return this.letGo((m) => armed.includes(m));
  }

  /** A key, or a combination, with what is armed or locked around it. One of
   * its keys may be a modifier the bar already holds (Ctrl locked, then Copy):
   * it is not pressed again, nor let go with the rest. */
  around(...codes: number[]): KeyEvent[] {
    const pressed = this.press();
    const held = MODIFIERS.filter((m) => this.held.has(m.id)).map((m) => m.code);
    return [...pressed, ...chord(...codes.filter((code) => !held.includes(code))), ...this.used()];
  }

  /** The server was told to release every key: none is pressed any more. A
   * locked one is pressed again at its next use. */
  forget(): void {
    this.held.clear();
  }

  /** All off. */
  reset(): KeyEvent[] {
    for (const { id } of MODIFIERS) this.states[id] = "off";
    return this.letGo(() => true);
  }

  private letGo(which: (id: Modifier) => boolean): KeyEvent[] {
    const out: KeyEvent[] = [];
    for (const { id, code } of [...MODIFIERS].reverse()) {
      if (this.held.has(id) && which(id)) {
        this.held.delete(id);
        out.push({ t: "key", code, down: false });
      }
    }
    return out;
  }
}
