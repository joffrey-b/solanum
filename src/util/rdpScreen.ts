// Which remote desktop has the phone's screen (Android). Every RDP tab says
// whether it is the one shown; Android is told once per change, one message
// at a time, so that a tab that leaves and one that comes never cross.

export interface ScreenSize {
  width: number;
  height: number;
}

/** `android_remote_desktop`: answers with the screen's usable size. `used`:
 * someone typed, which keeps the screen on; nothing else said here does. */
type Tell = (shown: boolean, fullscreen: boolean, used: boolean) => Promise<ScreenSize>;

/** How often typing says that the screen is in use (ms): a keyboard on the
 * screen is another app's window, so Android does not see it by itself. */
export const USED_EVERY = 60_000;

export class ScreenHolder {
  private tabs = new Map<string, boolean>();
  private queue: Promise<unknown> = Promise.resolve();
  private told = "";
  private planned = false;
  private lastUse = 0;

  constructor(private tell: Tell, private now: () => number = () => Date.now()) {}

  /** The tab `id` shows its desktop, on the whole screen or not; `null`: it
   * no longer does. */
  set(id: string, fullscreen: boolean | null): void {
    if (fullscreen === null) this.tabs.delete(id);
    else this.tabs.set(id, fullscreen);
    if (this.planned) return;
    this.planned = true;
    // After every tab has said what changed with it.
    queueMicrotask(() => {
      this.planned = false;
      if (this.wanted() !== this.told) void this.send();
    });
  }

  /** The screen's usable size, or null if Android does not say. */
  size(): Promise<ScreenSize | null> {
    return this.send();
  }

  /** Something was typed in the desktop. */
  used(): void {
    if (this.tabs.size === 0 || this.now() - this.lastUse < USED_EVERY) return;
    this.lastUse = this.now();
    void this.send(true);
  }

  private wanted(): string {
    return this.tabs.size === 0 ? "" : [...this.tabs.values()].some(Boolean) ? "full" : "shown";
  }

  private send(used = false): Promise<ScreenSize | null> {
    const run = this.queue.then(async () => {
      const wanted = this.wanted();
      this.told = wanted;
      try {
        const size = await this.tell(wanted !== "", wanted === "full", used);
        return size && size.width > 0 && size.height > 0 ? size : null;
      } catch {
        return null;
      }
    });
    this.queue = run;
    return run;
  }
}
