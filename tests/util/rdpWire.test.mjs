import test from "node:test";
import assert from "node:assert/strict";
import { parseRdpMessage, toArrayBuffer, fitDesktop, toDesktop, Kind, EndKind, HEADER_LEN } from "./rdpWire.mjs";

function message(kind, count, body) {
  const out = new Uint8Array(HEADER_LEN + body.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, kind, true);
  dv.setUint32(4, count, true);
  out.set(body, HEADER_LEN);
  return out.buffer;
}

function u16s(...values) {
  const b = new Uint8Array(values.length * 2);
  const dv = new DataView(b.buffer);
  values.forEach((v, i) => dv.setUint16(i * 2, v, true));
  return [...b];
}

const text = (code, s) => [code, ...new TextEncoder().encode(s)];

test("rectangles point at their pixels inside the message", () => {
  const body = [...u16s(1, 2, 2, 1), 1, 2, 3, 255, 4, 5, 6, 255, ...u16s(0, 0, 1, 1), 9, 9, 9, 255];
  const m = parseRdpMessage(message(Kind.Rects, 2, body));
  assert.deepEqual(m, { kind: "rects", rects: [{ x: 1, y: 2, w: 2, h: 1, offset: 16 }, { x: 0, y: 0, w: 1, h: 1, offset: 32 }] });
});

test("a message that would make the window read past its end is refused", () => {
  assert.equal(parseRdpMessage(message(Kind.Rects, 1, [...u16s(0, 0, 2, 2), 1, 2, 3])).kind, "unknown", "short pixels");
  assert.equal(parseRdpMessage(message(Kind.Rects, 2, [...u16s(0, 0, 1, 1), 1, 2, 3, 4])).kind, "unknown", "count too high");
  assert.equal(parseRdpMessage(message(Kind.Rects, 1, [...u16s(0, 0, 0, 5)])).kind, "unknown", "empty rectangle");
  assert.equal(parseRdpMessage(message(Kind.Pointer, 0, [...u16s(2, 2, 0, 0), 1, 2, 3, 4])).kind, "unknown");
  assert.equal(parseRdpMessage(message(Kind.Desktop, 0, [1])).kind, "unknown");
  assert.equal(parseRdpMessage(message(Kind.Keyboard, 1, [0, 0])).kind, "unknown");
  assert.equal(parseRdpMessage(new Uint8Array([1, 0, 0]).buffer).kind, "unknown");
  assert.equal(parseRdpMessage(message(42, 0, [])).kind, "unknown");
});

test("desktop, pointer, end and log messages", () => {
  assert.deepEqual(parseRdpMessage(message(Kind.Desktop, 0, u16s(1950, 991, 100))), { kind: "desktop", width: 1950, height: 991, scale: 100, x: 0, y: 0 });
  assert.deepEqual(parseRdpMessage(message(Kind.Desktop, 0, u16s(3000, 2000, 150))), { kind: "desktop", width: 3000, height: 2000, scale: 150, x: 0, y: 0 });
  assert.equal(parseRdpMessage(message(Kind.Desktop, 0, u16s(800, 600))).kind, "unknown", "no scale");
  assert.deepEqual(parseRdpMessage(message(Kind.Desktop, 0, u16s(1024, 768, 100, 1280, 0))), { kind: "desktop", width: 1024, height: 768, scale: 100, x: 1280, y: 0 }, "a monitor window's place");
  assert.deepEqual(parseRdpMessage(message(Kind.Pointer, 0, [...u16s(1, 1, 0, 0), 1, 2, 3, 4])), { kind: "pointer", width: 1, height: 1, hotX: 0, hotY: 0, offset: 16 });
  assert.deepEqual(parseRdpMessage(message(Kind.PointerHidden, 0, [])), { kind: "pointerHidden" });
  assert.deepEqual(parseRdpMessage(message(Kind.Ended, 0, text(EndKind.AuthFailed, "Refusé"))), { kind: "ended", code: 4, text: "Refusé" });
  assert.deepEqual(parseRdpMessage(message(Kind.Log, 0, text(2, "careful"))), { kind: "log", level: "warn", text: "careful" });
  assert.deepEqual(parseRdpMessage(message(Kind.Log, 0, text(9, "?"))), { kind: "log", level: "info", text: "?" });
});

test("the certificate prompt", () => {
  const p = { host: "win", port: 3389, fingerprint: "SHA256:abc", thumbprint: "A9", subject: "CN=WIN", mismatch: true, priorFingerprints: ["SHA256:old"], nonce: "n1" };
  assert.deepEqual(parseRdpMessage(message(Kind.Prompt, 0, text(0, JSON.stringify(p)))), { kind: "prompt", prompt: p });
  assert.equal(parseRdpMessage(message(Kind.Prompt, 0, text(0, "{not json"))).kind, "unknown");
  assert.equal(parseRdpMessage(message(Kind.Prompt, 0, text(0, JSON.stringify({ host: "x" })))).kind, "unknown", "no nonce");
  assert.deepEqual(parseRdpMessage(message(Kind.PromptDismiss, 0, text(0, "n1"))), { kind: "promptDismiss", nonce: "n1" });
});

test("sound: whole 16-bit frames of one or two channels, or nothing", () => {
  const head = (channels, rate) => { const b = new Uint8Array(6); const dv = new DataView(b.buffer); dv.setUint16(0, channels, true); dv.setUint32(2, rate, true); return [...b]; };
  assert.deepEqual(parseRdpMessage(message(Kind.Audio, 0, [...head(2, 48000), 1, 0, 2, 0, 3, 0, 4, 0])), { kind: "audio", channels: 2, rate: 48000, offset: 14, frames: 2 });
  assert.equal(parseRdpMessage(message(Kind.Audio, 0, [...head(2, 48000), 1, 0, 2])).kind, "unknown", "half a frame");
  assert.equal(parseRdpMessage(message(Kind.Audio, 0, [...head(6, 48000), 0, 0])).kind, "unknown", "six channels");
  assert.equal(parseRdpMessage(message(Kind.Audio, 0, [...head(1, 100), 0, 0])).kind, "unknown", "a rate Web Audio refuses");
  assert.equal(parseRdpMessage(message(Kind.Audio, 0, head(1, 44100))).kind, "unknown", "no samples");
});

test("notices, and files too many to fetch by themselves", () => {
  assert.deepEqual(parseRdpMessage(message(Kind.Notice, 0, text(1, "3 files copied"))), { kind: "notice", level: "success", text: "3 files copied" });
  const offer = new Uint8Array(16);
  const dv = new DataView(offer.buffer);
  dv.setUint32(0, 4200, true);
  dv.setBigUint64(4, 5n * 2n ** 30n, true);
  dv.setUint32(12, 7, true);
  assert.deepEqual(parseRdpMessage(message(Kind.FilesOffer, 0, [...offer])), { kind: "filesOffer", count: 4200, total: 5 * 2 ** 30, offer: 7 });
  assert.equal(parseRdpMessage(message(Kind.FilesOffer, 0, [1, 2, 3])).kind, "unknown");
  assert.equal(parseRdpMessage(message(Kind.FilesOffer, 0, [...offer.slice(0, 12)])).kind, "unknown", "the offer's number is needed");
});

test("bytes from Tauri's fallback route are read the same", () => {
  const buf = message(Kind.Desktop, 0, u16s(800, 600, 100));
  assert.deepEqual(parseRdpMessage(toArrayBuffer([...new Uint8Array(buf)])), { kind: "desktop", width: 800, height: 600, scale: 100, x: 0, y: 0 });
  assert.equal(toArrayBuffer(buf), buf);
});

test("the desktop is scaled down to fit, never up, and clicks land on it", () => {
  assert.deepEqual(fitDesktop(1920, 1080, 960, 1000), { width: 960, height: 540, scale: 0.5 });
  assert.deepEqual(fitDesktop(800, 600, 1920, 1080), { width: 800, height: 600, scale: 1 });
  assert.deepEqual(toDesktop(480, 270, 960, 540, 1920, 1080), { x: 960, y: 540 });
  assert.deepEqual(toDesktop(-5, 9999, 960, 540, 1920, 1080), { x: 0, y: 1079 });
});

test("how the server takes typing: characters or keys only, and the layout it was told", () => {
  assert.deepEqual(parseRdpMessage(message(Kind.Keyboard, 1, [0x0c, 0x04, 0, 0])), { kind: "keyboard", unicode: true, layout: 0x040c });
  assert.deepEqual(parseRdpMessage(message(Kind.Keyboard, 0, [0, 0, 0, 0])), { kind: "keyboard", unicode: false, layout: 0 });
});
