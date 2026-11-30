// RDP servers (schemas 8 to 12): their settings as the window holds them, in the
// shape `save_server` takes and `get_servers` returns (rdp::RdpSettings in
// Rust, camelCase). Rust checks every value again when saving and when
// connecting; this is for the form to say what is wrong before it sends
// anything, and for the labels.

export type Performance = "quality" | "balanced" | "speed";

export interface RdpSettings {
  /** The desktop size; 0 x 0 takes the tab's size when connecting. */
  width: number;
  height: number;
  /** Require NLA (Network Level Authentication). Off for xrdp. */
  nla: boolean;
  /** Share the clipboard with the server (schema 9). */
  clipboard: boolean;
  /** What the server draws (schema 9). */
  performance: Performance;
  /** A desktop that fits the tab follows the screen's scale (schema 9). */
  hidpi: boolean;
  /** Files in the clipboard, both ways, when it is shared (schema 10). */
  files: boolean;
  /** The server's sound plays here (schema 10). */
  sound: boolean;
  /** A folder of this computer the server sees as a drive, "" for none (schema 10). */
  drive: string;
  /** The server may change, create and delete files in it (schema 10). */
  driveWritable: boolean;
  /** Monitors the server sees: the tab, and the others in windows of their own (schema 11). */
  monitors: number;
  /** The keyboard layout the server is told (schema 12): 0, the server's own,
   * or a Windows keyboard layout ID from `KEYBOARD_LAYOUTS`. */
  keyboardLayout: number;
}

/** The most monitors a server is given (rdp::MAX_MONITORS). */
export const MAX_MONITORS = 4;

/** The keyboard layouts a server can be told besides its own: Windows
 * keyboard layout IDs that xrdp maps too. Rust accepts exactly these
 * (rdp::KEYBOARD_LAYOUTS, in this order: a test compares them). */
export const KEYBOARD_LAYOUTS: { id: number; label: string }[] = [
  { id: 0x0409, label: "English (US)" },
  { id: 0x00010409, label: "English (US, Dvorak)" },
  { id: 0x0809, label: "English (UK)" },
  { id: 0x040c, label: "French (AZERTY)" },
  { id: 0x0813, label: "Belgian (AZERTY)" },
  { id: 0x100c, label: "Swiss French" },
  { id: 0x0807, label: "Swiss German" },
  { id: 0x0407, label: "German" },
  { id: 0x0410, label: "Italian" },
  { id: 0x040a, label: "Spanish" },
  { id: 0x080a, label: "Latin American" },
  { id: 0x0816, label: "Portuguese" },
  { id: 0x0416, label: "Portuguese (Brazil, ABNT2)" },
  { id: 0x0406, label: "Danish" },
  { id: 0x040b, label: "Finnish" },
  { id: 0x0414, label: "Norwegian" },
  { id: 0x041d, label: "Swedish" },
  { id: 0x0415, label: "Polish" },
  { id: 0x0419, label: "Russian" },
  { id: 0x0411, label: "Japanese" },
  { id: 0x0412, label: "Korean" },
];

export const PERFORMANCES: { value: Performance; label: string; hint: string }[] = [
  { value: "quality", label: "Best picture", hint: "Wallpaper, animations, window contents while dragging: for a fast network." },
  { value: "balanced", label: "Balanced", hint: "As Windows' own client on a fast network: no animations or window contents while dragging." },
  { value: "speed", label: "Fastest", hint: "No wallpaper, themes or animations: for a slow or distant link." },
];

export const RDP_PORT = 3389;
export const MIN_SIZE = 200;
export const MAX_SIZE = 8192;

/** Sizes the form offers besides "fit to the tab". */
export const COMMON_SIZES: [number, number][] = [
  [1280, 720], [1280, 800], [1366, 768], [1600, 900], [1920, 1080], [1920, 1200], [2560, 1440],
];

export function defaultRdp(): RdpSettings {
  return { width: 0, height: 0, nla: true, clipboard: true, performance: "balanced", hidpi: true, files: true, sound: true, drive: "", driveWritable: false, monitors: 1, keyboardLayout: 0 };
}

/** The longest shared folder path saved (rdp::MAX_DRIVE_PATH). */
export const MAX_DRIVE_PATH = 1024;

/** What is wrong with a shared folder's path, or null (as
 * `rdp::saved_drive_problem`): a full path of any system, no control characters. */
export function driveProblem(path: string): string | null {
  if (path === "") return null;
  // eslint-disable-next-line no-control-regex
  if (new TextEncoder().encode(path).length > MAX_DRIVE_PATH || /[\u0000-\u001f\u007f-\u009f]/.test(path)) return "The shared folder's path is not valid.";
  if (!(path.startsWith("/") || /^[A-Za-z]:[\\/]/.test(path) || path.startsWith("\\\\"))) return "The shared folder must be a full path (choose it with Browse).";
  return null;
}

/** What is wrong with these settings, or null (as `RdpSettings::problem`). */
export function rdpProblem(s: RdpSettings): string | null {
  const { width: w, height: h } = s;
  if (!PERFORMANCES.some((p) => p.value === s.performance)) return "Choose a performance setting.";
  if (!Number.isInteger(w) || !Number.isInteger(h)) return "The desktop size must be whole numbers.";
  if (!Number.isInteger(s.monitors) || s.monitors < 1 || s.monitors > MAX_MONITORS) return `A server has 1 to ${MAX_MONITORS} monitors.`;
  if (s.keyboardLayout !== 0 && !KEYBOARD_LAYOUTS.some((k) => k.id === s.keyboardLayout)) return "Choose a keyboard layout from the list, or the server's own.";
  const drive = driveProblem(s.drive ?? "");
  if (drive) return drive;
  if (w === 0 && h === 0) return null;
  if (w === 0 || h === 0) return "Give the desktop size both a width and a height, or neither to fit the tab.";
  if (w < MIN_SIZE || w > MAX_SIZE || h < MIN_SIZE || h > MAX_SIZE) {
    return `The desktop size must be ${MIN_SIZE} to ${MAX_SIZE} pixels each way.`;
  }
  return null;
}

/** Whether a row of `get_servers` is an RDP server. */
export function isRdpServer(server: { connection_type?: string } | null | undefined): boolean {
  return server?.connection_type === "rdp";
}

/** Whether a row of `get_servers` is anything but SSH (a serial port, an RDP
 * server): no jump host, monitor, tunnels or SFTP. */
export function isNotSsh(server: { connection_type?: string } | null | undefined): boolean {
  return !!server?.connection_type && server.connection_type !== "ssh";
}

/** An RDP server's settings from its `get_servers` row, or null for the
 * others. Values the form cannot show fall back to the defaults. */
export function rdpFromServer(server: { connection_type?: string; rdp?: Partial<RdpSettings> | null } | null | undefined): RdpSettings | null {
  if (!isRdpServer(server)) return null;
  const d = defaultRdp();
  const s = server?.rdp ?? {};
  const size = (v: unknown) => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : 0);
  const width = size(s.width);
  const height = size(s.height);
  return {
    width: width && height ? width : 0,
    height: width && height ? height : 0,
    nla: typeof s.nla === "boolean" ? s.nla : d.nla,
    clipboard: typeof s.clipboard === "boolean" ? s.clipboard : d.clipboard,
    performance: PERFORMANCES.some((p) => p.value === s.performance) ? (s.performance as Performance) : d.performance,
    hidpi: typeof s.hidpi === "boolean" ? s.hidpi : d.hidpi,
    files: typeof s.files === "boolean" ? s.files : d.files,
    sound: typeof s.sound === "boolean" ? s.sound : d.sound,
    drive: typeof s.drive === "string" ? s.drive : d.drive,
    driveWritable: typeof s.driveWritable === "boolean" ? s.driveWritable : d.driveWritable,
    monitors: typeof s.monitors === "number" && Number.isInteger(s.monitors) && s.monitors >= 1 && s.monitors <= MAX_MONITORS ? s.monitors : d.monitors,
    keyboardLayout: KEYBOARD_LAYOUTS.some((k) => k.id === s.keyboardLayout) ? (s.keyboardLayout as number) : d.keyboardLayout,
  };
}

/** "Fits the tab", "1920 × 1080". */
export function rdpSizeLabel(s: RdpSettings): string {
  return s.width === 0 ? "Fits the tab" : `${s.width} × ${s.height}`;
}

/** What a server card shows under an RDP server's name: its address, and
 * the port when it is not the usual one. */
export function rdpCardLabel(server: { host?: string; port?: number }): string {
  const host = server.host || "";
  return server.port && server.port !== RDP_PORT ? `${host}:${server.port}` : host;
}
