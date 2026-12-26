// What an RDP session sends the window (rdp::wire in Rust): raw bytes over a
// Tauri Channel, an 8-byte header (kind, count: little-endian u32), then the
// body. Pixels are not copied here: a rectangle or pointer says where its
// RGBA bytes start in the message.

export const HEADER_LEN = 8;

export const Kind = {
  Rects: 1,
  Desktop: 2,
  Ended: 3,
  Pointer: 4,
  PointerDefault: 5,
  PointerHidden: 6,
  Log: 7,
  Prompt: 8,
  PromptDismiss: 9,
  Audio: 10,
  Notice: 11,
  FilesOffer: 12,
  Keyboard: 13,
} as const;

/** How a session ended (rdp::EndKind). */
export const EndKind = {
  Closed: 0,
  ByServer: 1,
  Lost: 2,
  Failed: 3,
  AuthFailed: 4,
  NeedsPassword: 5,
  CertificateRefused: 6,
} as const;

export type LogLevel = "info" | "success" | "warn" | "error";
const LEVELS: LogLevel[] = ["info", "success", "warn", "error"];

export interface RectAt { x: number; y: number; w: number; h: number; offset: number }

export interface CertificatePrompt {
  host: string;
  port: number;
  fingerprint: string;
  thumbprint: string;
  subject: string;
  mismatch: boolean;
  priorFingerprints: string[];
  nonce: string;
}

export type RdpMessage =
  | { kind: "rects"; rects: RectAt[] }
  | { kind: "desktop"; width: number; height: number; scale: number; x: number; y: number }
  | { kind: "ended"; code: number; text: string }
  | { kind: "pointer"; width: number; height: number; hotX: number; hotY: number; offset: number }
  | { kind: "pointerDefault" }
  | { kind: "pointerHidden" }
  | { kind: "log"; level: LogLevel; text: string }
  | { kind: "prompt"; prompt: CertificatePrompt }
  | { kind: "promptDismiss"; nonce: string }
  | { kind: "audio"; channels: number; rate: number; offset: number; frames: number }
  | { kind: "notice"; level: LogLevel; text: string }
  | { kind: "filesOffer"; count: number; total: number; offer: number }
  /** Whether the server takes characters, beside keys, and the layout it was
   * told (0: its own). Before the desktop. */
  | { kind: "keyboard"; unicode: boolean; layout: number }
  | { kind: "unknown" };

/** Tauri's postMessage fallback hands raw bytes over as a list of numbers. */
export function toArrayBuffer(message: ArrayBuffer | number[]): ArrayBuffer {
  return message instanceof ArrayBuffer ? message : Uint8Array.from(message).buffer;
}

const decoder = new TextDecoder();

function textAfterCode(buf: ArrayBuffer): { code: number; text: string } {
  const bytes = new Uint8Array(buf);
  return { code: bytes[HEADER_LEN] ?? 0, text: decoder.decode(bytes.subarray(HEADER_LEN + 1)) };
}

/** Reads one message. Anything malformed comes back as `unknown`, so the
 * window never draws outside a message's bytes. */
export function parseRdpMessage(buf: ArrayBuffer): RdpMessage {
  if (buf.byteLength < HEADER_LEN) return { kind: "unknown" };
  const dv = new DataView(buf);
  const kind = dv.getUint32(0, true);
  const count = dv.getUint32(4, true);
  switch (kind) {
    case Kind.Rects: {
      const rects: RectAt[] = [];
      let off = HEADER_LEN;
      for (let i = 0; i < count; i++) {
        if (off + 8 > buf.byteLength) return { kind: "unknown" };
        const x = dv.getUint16(off, true);
        const y = dv.getUint16(off + 2, true);
        const w = dv.getUint16(off + 4, true);
        const h = dv.getUint16(off + 6, true);
        off += 8;
        const len = w * h * 4;
        if (w === 0 || h === 0 || off + len > buf.byteLength) return { kind: "unknown" };
        rects.push({ x, y, w, h, offset: off });
        off += len;
      }
      return { kind: "rects", rects };
    }
    case Kind.Desktop: {
      if (buf.byteLength < HEADER_LEN + 6) return { kind: "unknown" };
      const scale = dv.getUint16(HEADER_LEN + 4, true);
      // Where this window's monitor sits in the desktop (0, 0 for the tab).
      const at = buf.byteLength >= HEADER_LEN + 10;
      return {
        kind: "desktop",
        width: dv.getUint16(HEADER_LEN, true),
        height: dv.getUint16(HEADER_LEN + 2, true),
        scale: scale >= 100 ? scale : 100,
        x: at ? dv.getUint16(HEADER_LEN + 6, true) : 0,
        y: at ? dv.getUint16(HEADER_LEN + 8, true) : 0,
      };
    }
    case Kind.Ended: {
      const { code, text } = textAfterCode(buf);
      return { kind: "ended", code, text };
    }
    case Kind.Pointer: {
      if (buf.byteLength < HEADER_LEN + 8) return { kind: "unknown" };
      const width = dv.getUint16(HEADER_LEN, true);
      const height = dv.getUint16(HEADER_LEN + 2, true);
      const offset = HEADER_LEN + 8;
      if (width === 0 || height === 0 || offset + width * height * 4 !== buf.byteLength) return { kind: "unknown" };
      return { kind: "pointer", width, height, hotX: dv.getUint16(HEADER_LEN + 4, true), hotY: dv.getUint16(HEADER_LEN + 6, true), offset };
    }
    case Kind.PointerDefault:
      return { kind: "pointerDefault" };
    case Kind.PointerHidden:
      return { kind: "pointerHidden" };
    case Kind.Log: {
      const { code, text } = textAfterCode(buf);
      return { kind: "log", level: LEVELS[code] ?? "info", text };
    }
    case Kind.Prompt: {
      try {
        const p = JSON.parse(textAfterCode(buf).text);
        if (!p || typeof p.nonce !== "string" || typeof p.fingerprint !== "string") return { kind: "unknown" };
        return {
          kind: "prompt",
          prompt: {
            host: String(p.host ?? ""),
            port: Number(p.port) || 0,
            fingerprint: p.fingerprint,
            thumbprint: String(p.thumbprint ?? ""),
            subject: String(p.subject ?? ""),
            mismatch: p.mismatch === true,
            priorFingerprints: Array.isArray(p.priorFingerprints) ? p.priorFingerprints.map(String) : [],
            nonce: p.nonce,
          },
        };
      } catch {
        return { kind: "unknown" };
      }
    }
    case Kind.PromptDismiss:
      return { kind: "promptDismiss", nonce: textAfterCode(buf).text };
    case Kind.Notice: {
      const { code, text } = textAfterCode(buf);
      return { kind: "notice", level: LEVELS[code] ?? "info", text };
    }
    case Kind.FilesOffer: {
      // The offer's number goes back with "Save to…" (rdp_save_files), so
      // the list saved is the one shown.
      if (buf.byteLength < HEADER_LEN + 16) return { kind: "unknown" };
      return {
        kind: "filesOffer",
        count: dv.getUint32(HEADER_LEN, true),
        total: Number(dv.getBigUint64(HEADER_LEN + 4, true)),
        offer: dv.getUint32(HEADER_LEN + 12, true),
      };
    }
    case Kind.Keyboard:
      if (buf.byteLength < HEADER_LEN + 4) return { kind: "unknown" };
      return { kind: "keyboard", unicode: count === 1, layout: dv.getUint32(HEADER_LEN, true) };
    case Kind.Audio: {
      // 16-bit samples, interleaved: whole frames only, a sane rate.
      if (buf.byteLength < HEADER_LEN + 6) return { kind: "unknown" };
      const channels = dv.getUint16(HEADER_LEN, true);
      const rate = dv.getUint32(HEADER_LEN + 2, true);
      const offset = HEADER_LEN + 6;
      const bytes = buf.byteLength - offset;
      if ((channels !== 1 && channels !== 2) || rate < 8000 || rate > 192000 || bytes === 0 || bytes % (2 * channels) !== 0) return { kind: "unknown" };
      return { kind: "audio", channels, rate, offset, frames: bytes / (2 * channels) };
    }
    default:
      return { kind: "unknown" };
  }
}

/** Where the desktop is drawn inside a box of `boxW` x `boxH` CSS pixels:
 * scaled down to fit when it is larger, never up, centred. */
export function fitDesktop(desktopW: number, desktopH: number, boxW: number, boxH: number): { width: number; height: number; scale: number } {
  if (desktopW <= 0 || desktopH <= 0 || boxW <= 0 || boxH <= 0) return { width: desktopW, height: desktopH, scale: 1 };
  const scale = Math.min(1, boxW / desktopW, boxH / desktopH);
  return { width: Math.floor(desktopW * scale), height: Math.floor(desktopH * scale), scale };
}

/** A pointer event's place on the desktop, from its place in the canvas as
 * shown (`rectW` x `rectH` CSS pixels for a `desktopW` x `desktopH` desktop). */
export function toDesktop(offsetX: number, offsetY: number, rectW: number, rectH: number, desktopW: number, desktopH: number): { x: number; y: number } {
  const clamp = (v: number, max: number) => Math.max(0, Math.min(max - 1, Math.round(v)));
  if (rectW <= 0 || rectH <= 0) return { x: 0, y: 0 };
  return { x: clamp((offsetX / rectW) * desktopW, desktopW), y: clamp((offsetY / rectH) * desktopH, desktopH) };
}
