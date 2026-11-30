// Full screen for the main window (an RDP tab's Full screen button).
//
// On Windows a maximized window is restored first and maximized again when it
// leaves full screen. Solanum's main window has no system frame (decorations
// off), and tao 0.35 (the window layer under Tauri) gives such a window, while
// it is maximized, the screen's work area as its client area (WM_NCCALCSIZE in
// tao's windows/event_loop.rs): the screen without the taskbar, or 1 px short
// on an auto-hidden taskbar's edge. It does so in full screen too, so a
// desktop of the screen's size came out a few pixels short, scaled down and
// blurred, with a line along the bottom. Other systems, and windows with a
// system frame (the RDP monitor windows), are not affected.

/** What full screen needs of a window: Tauri's `Window`, or a test's stand-in. */
export interface FullscreenWindow {
  isMaximized(): Promise<boolean>;
  toggleMaximize(): Promise<void>;
  setFullscreen(on: boolean): Promise<void>;
}

/** Puts `win` in full screen. Returns whether it was maximized (Windows only):
 * pass that to `leaveFullscreen` to maximize it again afterwards. */
export async function enterFullscreen(win: FullscreenWindow, windows: boolean): Promise<boolean> {
  const maximized = windows && (await win.isMaximized());
  if (maximized) await win.toggleMaximize();
  await win.setFullscreen(true);
  return maximized;
}

/** Takes `win` out of full screen, and maximizes it again if it was. */
export async function leaveFullscreen(win: FullscreenWindow, remaximize: boolean): Promise<void> {
  await win.setFullscreen(false);
  if (remaximize && !(await win.isMaximized())) await win.toggleMaximize();
}
