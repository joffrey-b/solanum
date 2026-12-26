// Typing on a phone's keyboard into a remote desktop (Android). Such a
// keyboard sends no keys a server could use: it changes a text field, and may
// rewrite a word it already typed. So a hidden field is compared with what it
// held before, and the difference is typed: Backspaces, then the characters,
// as characters (`rdp_input`'s "text"), right whatever the server's layout.
//
// A shortcut is different: Ctrl+Z is a key, and which one depends on the
// layout. The server is told one (`rdp_connect`'s keyboardLayout) and the
// same table is used here.

import { SHIFT } from "./rdpKeys";

/** What the field holds when nothing was typed: a Backspace needs something to
 * delete, or the keyboard would not send it. Short words, because a keyboard
 * held on Backspace deletes a word at a time, and each character is one
 * Backspace on the server. No space at the end: two make a full stop. */
export const FILLER = "xxxxx,".repeat(11);

/** Whether the field should start over from FILLER: little left to delete, or
 * more kept than any keyboard looks back at. */
export function worn(value: string): boolean {
  return value.length < 32 || value.length > 200;
}

/** What turns `before` into `after`: characters deleted at its end, then
 * `text` typed. (The field's caret stays at its end.) */
export function typed(before: string, after: string): { backspaces: number; text: string } {
  // By character, not by UTF-16 unit: half an emoji is never sent, and one
  // Backspace deletes a whole one on the server.
  const a = Array.from(before);
  const b = Array.from(after);
  let same = 0;
  while (same < a.length && same < b.length && a[same] === b[same]) same += 1;
  return { backspaces: a.length - same, text: b.slice(same).join("") };
}

/** Text cut into batches Rust takes (`rdp::MAX_TEXT_INPUT`, 4096 bytes), never
 * in the middle of a character. */
export function batches(text: string, most = 1000): string[] {
  const chars = Array.from(text);
  const out: string[] = [];
  for (let i = 0; i < chars.length; i += most) out.push(chars.slice(i, i + most).join(""));
  return out;
}

/** Events in the groups Rust takes (`rdp::MAX_INPUT_EVENTS`, and one batch of
 * text each), in order. */
export function packets<T extends { t: string }>(events: T[], most = 256): T[][] {
  const out: T[][] = [];
  let text = false;
  for (const e of events) {
    const last = out[out.length - 1];
    if (!last || last.length >= most || (e.t === "text" && text)) {
      out.push([e]);
      text = e.t === "text";
    } else {
      last.push(e);
      text = text || e.t === "text";
    }
  }
  return out;
}

// The letters of each layout, by the rows of the keyboard: the first one of a
// row sits on the key whose scancode is given.
const ROWS = [0x10, 0x1e, 0x2c];
const QWERTY = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
const AZERTY = ["azertyuiop", "qsdfghjklm", "wxcvbn"];
const QWERTZ = ["qwertzuiop", "asdfghjkl", "yxcvbnm"];
// Dvorak's rows start with punctuation, which shortcuts use too.
const DVORAK = ["',.pyfgcrl", "aoeuidhtns", ";qjkxbmwvz"];
const RUSSIAN = ["йцукенгшщзхъ", "фывапролджэ", "ячсмитьбю"];

// Where a digit takes Shift.
const DIGITS_SHIFTED = [0x040c, 0x0813];

const LETTERS: Record<number, string[][]> = {
  0x00010409: [DVORAK],
  0x040c: [AZERTY],
  0x0813: [AZERTY],
  0x100c: [QWERTZ],
  0x0807: [QWERTZ],
  0x0407: [QWERTZ],
  0x0419: [QWERTY, RUSSIAN],
};

/** The keys that type `char` on `layout` (a Windows keyboard layout ID),
 * Shift first if it needs it; null for one without keys here. + - * / are the
 * number pad's. For a `shortcut`, a digit is its row's key alone: Ctrl+1 is
 * that key on an AZERTY keyboard too, where typing a 1 takes Shift. */
export function keysFor(char: string, layout: number, shortcut = true): number[] | null {
  const digit = "1234567890".indexOf(char);
  if (char.length === 1 && digit >= 0) return !shortcut && DIGITS_SHIFTED.includes(layout) ? [SHIFT, 0x02 + digit] : [0x02 + digit];
  const others: Record<string, number> = { " ": 0x39, "+": 0x4e, "-": 0x4a, "*": 0x37, "/": 0xe035 };
  if (Object.prototype.hasOwnProperty.call(others, char)) return [others[char]];
  const lower = char.toLowerCase();
  for (const rows of LETTERS[layout] ?? [QWERTY]) {
    for (let r = 0; r < rows.length; r++) {
      const at = lower.length === 1 ? rows[r].indexOf(lower) : -1;
      if (at >= 0) return lower === char ? [ROWS[r] + at] : [SHIFT, ROWS[r] + at];
    }
  }
  return null;
}

// The phone's language to the layout its user most likely has on a computer.
// More precise ones first.
const BY_LANGUAGE: [string, number][] = [
  ["en-gb", 0x0809], ["en-ie", 0x0809], ["en", 0x0409],
  ["fr-be", 0x0813], ["nl-be", 0x0813], ["fr-ch", 0x100c], ["fr-ca", 0x0409], ["fr", 0x040c],
  ["de-ch", 0x0807], ["de", 0x0407], ["it", 0x0410],
  ["es-es", 0x040a], ["es-", 0x080a], ["es", 0x040a],
  ["pt-br", 0x0416], ["pt", 0x0816],
  ["da", 0x0406], ["fi", 0x040b], ["nb", 0x0414], ["nn", 0x0414], ["no", 0x0414], ["sv", 0x041d],
  ["pl", 0x0415], ["ru", 0x0419], ["ja", 0x0411], ["ko", 0x0412],
];

/** The keyboard layout told to a server whose saved one is its own. US for a
 * language without one here, as xrdp takes it. */
export function layoutOf(language: string | null | undefined): number {
  const l = (language || "").toLowerCase().replace("_", "-");
  const found = BY_LANGUAGE.find(([tag]) => l === tag || l.startsWith(tag.endsWith("-") ? tag : `${tag}-`));
  return found ? found[1] : 0x0409;
}
