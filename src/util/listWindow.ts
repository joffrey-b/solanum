// Which rows of a long list to render (A-002): only those on screen, plus a
// margin, between two spacers that keep the scroll height of the whole list.
// The file browser renders every listing this way, so a folder of 200,000
// entries costs the window a few dozen rows, not millions of elements.

export interface WindowInput {
  /** Rows in the list. */
  count: number;
  /** Each row's height in CSS pixels (fixed per layout; may be fractional). */
  rowHeight: number;
  /** Where the first row starts inside the scroll container's content (the header, padding). */
  offset: number;
  /** The scroll container's scrollTop. */
  scrollTop: number;
  /** The scroll container's visible height. */
  viewport: number;
  /** Rows rendered beyond each edge. */
  overscan: number;
}

export interface ListWindow {
  /** First row rendered. */
  start: number;
  /** One past the last row rendered. */
  end: number;
  /** Height of the spacer above the rendered rows. */
  top: number;
  /** Height of the spacer below them. */
  bottom: number;
}

/** Rows rendered while the container cannot be measured (a hidden pane). */
export const UNMEASURED_ROWS = 100;

export function listWindow(input: WindowInput): ListWindow {
  const count = Math.max(0, Math.floor(input.count));
  if (count === 0) return { start: 0, end: 0, top: 0, bottom: 0 };
  const h = input.rowHeight;
  const overscan = Math.max(0, Math.floor(input.overscan));
  // Not measurable yet (hidden, or nothing rendered): the first rows only.
  if (!(h > 0) || !(input.viewport > 0) || !Number.isFinite(input.scrollTop)) {
    const end = Math.min(count, UNMEASURED_ROWS);
    return { start: 0, end, top: 0, bottom: (count - end) * (h > 0 ? h : 0) };
  }
  // The part of the list on screen, in list coordinates.
  const from = Math.max(0, input.scrollTop - input.offset);
  const to = Math.max(0, input.scrollTop + input.viewport - input.offset);
  let start = Math.floor(from / h) - overscan;
  let end = Math.ceil(to / h) + overscan;
  start = Math.min(Math.max(0, start), count);
  end = Math.min(Math.max(start, end), count);
  // Scrolled past the end (the list shrank): show the last screenful.
  if (start >= count) {
    const visible = Math.ceil(input.viewport / h) + overscan;
    start = Math.max(0, count - visible);
    end = count;
  }
  return { start, end, top: start * h, bottom: (count - end) * h };
}
