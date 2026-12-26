// A remote desktop on a phone's screen: fitted, zoomed and panned. Every
// length is in CSS pixels unless it says "desktop" (the server's own pixels).
// Pure: RdpTouch.tsx keeps the view and draws it.

export interface Size {
  w: number;
  h: number;
}

export interface Point {
  x: number;
  y: number;
}

/** `zoom` 1 shows the whole desktop; `x`, `y`: where its corner is in the box. */
export interface View {
  zoom: number;
  x: number;
  y: number;
}

export const WHOLE: View = { zoom: 1, x: 0, y: 0 };
export const MAX_ZOOM = 5;

/** The desktop's size at zoom 1: as large as the box allows. When that is
 * within a hundredth of one desktop pixel for one screen pixel (`ratio` of
 * them in a CSS pixel), exactly that: anything else would blur it. */
export function fitted(desktop: Size, box: Size, ratio: number): Size {
  if (desktop.w <= 0 || desktop.h <= 0 || box.w <= 0 || box.h <= 0) return { w: 0, h: 0 };
  const fit = Math.min(box.w / desktop.w, box.h / desktop.h);
  const exact = ratio > 0 ? 1 / ratio : 1;
  const scale = Math.abs(fit / exact - 1) <= 0.01 ? exact : fit;
  return { w: desktop.w * scale, h: desktop.h * scale };
}

/** The view kept over the box: centred where it is smaller, without a gap at
 * an edge where it is larger. */
export function clamped(view: View, base: Size, box: Size): View {
  const zoom = Math.min(MAX_ZOOM, Math.max(1, view.zoom));
  const axis = (at: number, size: number, room: number) => (size <= room ? (room - size) / 2 : Math.min(0, Math.max(room - size, at)));
  return { zoom, x: axis(view.x, base.w * zoom, box.w), y: axis(view.y, base.h * zoom, box.h) };
}

/** Zoomed by `factor` with what is under `at` staying there. */
export function zoomedAt(view: View, factor: number, at: Point, base: Size, box: Size): View {
  const zoom = Math.min(MAX_ZOOM, Math.max(1, view.zoom * factor));
  const by = zoom / view.zoom;
  return clamped({ zoom, x: at.x - (at.x - view.x) * by, y: at.y - (at.y - view.y) * by }, base, box);
}

export function pannedBy(view: View, dx: number, dy: number, base: Size, box: Size): View {
  return clamped({ ...view, x: view.x + dx, y: view.y + dy }, base, box);
}

/** Whether part of the desktop is outside the box. */
export function overflows(view: View, base: Size, box: Size): boolean {
  return base.w * view.zoom > box.w + 0.5 || base.h * view.zoom > box.h + 0.5;
}

/** The view moved as little as needed for `at` (desktop) to be in the box, a
 * margin away from its edges, so that there is something to see ahead. */
export function following(view: View, at: Point, desktop: Size, base: Size, box: Size): View {
  const p = toBox(view, at, desktop, base);
  const axis = (v: number, room: number) => {
    const margin = Math.min(48, room / 4);
    return v < margin ? margin - v : v > room - margin ? room - margin - v : 0;
  };
  return pannedBy(view, axis(p.x, box.w), axis(p.y, box.h), base, box);
}

/** Where a point of the desktop is in the box. */
export function toBox(view: View, at: Point, desktop: Size, base: Size): Point {
  const scale = desktop.w > 0 ? (base.w * view.zoom) / desktop.w : 0;
  return { x: view.x + at.x * scale, y: view.y + at.y * scale };
}

/** The desktop's pixel under a point of the box, the nearest one outside it. */
export function toDesktopPoint(view: View, at: Point, desktop: Size, base: Size): Point {
  const scale = desktop.w > 0 ? (base.w * view.zoom) / desktop.w : 0;
  if (scale <= 0) return { x: 0, y: 0 };
  return inside({ x: (at.x - view.x) / scale, y: (at.y - view.y) / scale }, desktop);
}

/** A point kept on the desktop. */
export function inside(at: Point, desktop: Size): Point {
  const axis = (v: number, size: number) => Math.min(Math.max(0, size - 1), Math.max(0, v));
  return { x: axis(at.x, desktop.w), y: axis(at.y, desktop.h) };
}
