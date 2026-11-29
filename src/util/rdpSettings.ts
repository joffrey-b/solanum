// RDP servers (schemas 8 to 11): their settings as the window holds them, in the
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
}

/** The most monitors a server is given (rdp::MAX_MONITORS). */
export const MAX_MONITORS = 4;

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
  return { width: 0, height: 0, nla: true, clipboard: true, performance: "balanced", hidpi: true, files: true, sound: true, drive: "", driveWritable: false, monitors: 1 };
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
