// The desktop a phone asks an RDP server for (Android). Not the tab's size, as
// on a computer: the screen's own shape held sideways, whichever way the phone
// is held and whether its keyboard is open, so that the server does not
// rearrange every window each time the phone turns.
//
// In the screen's own pixels, one for one, with Windows' scale chosen so that
// the desktop is about 720 units high. The phone's own density (262 % on many)
// would leave about 411, less than many of Windows' dialogs need; zooming in
// makes up for the smaller text.

/** How high the desktop is, in Windows' units: fewer make everything larger. */
export type TextSize = "smaller" | "normal" | "larger";

export const TEXT_SIZES: { value: TextSize; label: string; units: number }[] = [
  { value: "smaller", label: "Smaller", units: 900 },
  { value: "normal", label: "Normal", units: 720 },
  { value: "larger", label: "Larger", units: 540 },
];

export const TEXT_SIZE_KEY = "solanum-rdp-text-size";

/** A saved choice, or the usual one. */
export function textSizeOf(saved: string | null | undefined): TextSize {
  return TEXT_SIZES.find((t) => t.value === saved)?.value ?? "normal";
}

const SCALE_STEP = 25;
const MIN_SCALE = 100;
const MAX_SCALE = 300;

/** What `rdp_connect` and `rdp_resize` take for a screen of `sideA` x `sideB`
 * of its own pixels: the size in units, and the scale (percent) that makes
 * pixels of them. Never more pixels than the screen has. */
export function phoneDesktop(sideA: number, sideB: number, size: TextSize = "normal"): { width: number; height: number; scale: number } {
  const units = TEXT_SIZES.find((t) => t.value === size)?.units ?? 720;
  const long = Math.max(1, sideA, sideB);
  const short = Math.max(1, Math.min(sideA, sideB));
  const wanted = Math.round((short * 100) / units / SCALE_STEP) * SCALE_STEP;
  const scale = Math.min(MAX_SCALE, Math.max(MIN_SCALE, wanted));
  // Rust multiplies back and drops what is left over: rounded down here, a
  // desktop is never larger than the screen, which would blur it.
  const toUnits = (px: number) => Math.max(1, Math.floor((px * 100) / scale));
  return { width: toUnits(long), height: toUnits(short), scale };
}
