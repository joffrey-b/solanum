import { useCallback, useEffect, useRef, useState } from "react";
import { Channel, invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Check, ChevronDown, Keyboard, KeyRound, Maximize2, Minimize2, Monitor, MonitorUp, Pin, PinOff, RotateCw, ShieldAlert, Unplug, X } from "lucide-react";
import PasswordField from "./PasswordField";
import { visibleText } from "../util/visibleName";
import { EndKind, fitDesktop, parseRdpMessage, toArrayBuffer, toDesktop, type CertificatePrompt, type LogLevel } from "../util/rdpWire";
import { ALT, CTRL, DELETE, LEFT, RIGHT, TAB, WINDOWS, chord, scancodeOf, type KeyEvent } from "../util/rdpKeys";
import { reconnectDelay, retriesAfter } from "../util/rdpReconnect";
import { formatSize } from "../util/formatSize";
import { enterFullscreen, leaveFullscreen } from "../util/fullscreen";
import { IS_ANDROID, IS_WINDOWS } from "../util/platform";
import { TEXT_SIZE_KEY, phoneDesktop, textSizeOf, type TextSize } from "../util/rdpPhone";
import { Modifiers } from "../util/rdpModifiers";
import { ScreenHolder, type ScreenSize } from "../util/rdpScreen";
import { layoutOf } from "../util/rdpText";
import RdpTouch, { type PointerShape } from "./RdpTouch";

// An RDP server's tab (schema 8). Like SerialView, not a branch of
// SessionView: there is no SSH connection and no terminal. It keeps the same
// contract toward DesktopApp (onStatusChange / onTerminalsChange, the
// session-reconnect-<id> event), so tab dots and the close question work
// unchanged; it reports no terminals, so the Wall and broadcast leave it out.
//
// Rust connects (rdp_connect) with the server's address, login and settings
// from the vault, and sends everything over one Channel (src/util/rdpWire.ts):
// the connection log, the certificate prompt, the desktop's changed
// rectangles, the pointer, the end. The canvas holds the desktop at its own
// size and is scaled down to fit the tab (never up). Each picture message is
// acknowledged once drawn (rdp_ack), which is what lets Rust send the next.

interface RdpSession {
  id: string;
  serverId: number;
  serverName: string;
  /** `password`: typed in Quick connect for this server, used by the
   * first connect only. `fit`: the desktop takes the tab's size, and follows
   * it (no fixed size saved). */
  rdp?: { label: string; password?: string; fit?: boolean; monitors?: number };
}

interface SessionTerm { id: string; title: string; ended?: boolean }

interface Props {
  session: RdpSession;
  /** Whether the tab is shown. A hidden tab stays mounted (at opacity 0), so
   * its canvas lets go of the focus: no keys, and its clipboard is not in use. */
  shown?: boolean;
  onClose: () => void;
  onStatusChange: (sessionId: string, status: string) => void;
  onTerminalsChange: (sid: string, terms: SessionTerm[], activeTermId: string) => void;
}

type InputEvent =
  | { t: "move"; x: number; y: number }
  | { t: "button"; button: number; down: boolean }
  | { t: "wheel"; vertical: boolean; units: number }
  | { t: "text"; text: string }
  | KeyEvent
  | { t: "releaseAll" };

type Phase = "connecting" | "connected" | "ended";

/** The window's device pixel ratio, in percent (150 on a screen scaled 150 %). */
const currentScreenScale = () => Math.round((window.devicePixelRatio || 1) * 100);

const RIBBON_PINNED_KEY = "solanum-rdp-ribbon-pinned";
// The width (CSS pixels) below which the toolbar's key buttons go into a menu:
// all of them, the server's name and its desktop's size need about this much.
const COMPACT_BELOW = 1100;

const savedTextSize = (): TextSize => {
  try {
    return textSizeOf(localStorage.getItem(TEXT_SIZE_KEY));
  } catch {
    return textSizeOf(null);
  }
};

/** Android's side of a remote desktop: its bars, the screen kept on. */
const androidScreen = new ScreenHolder((shown, fullscreen, used) => invoke<ScreenSize>("android_remote_desktop", { shown, fullscreen, used }));

/** Orders what Rust is told about the clipboard (`rdp_clipboard`'s `turn`),
 * for every tab and every connection. */
let clipboardTurn = 0;

/** How often a phone's desktop says it is seen, input or not: Rust answers
 * then that its channel stalled, which someone who only watches would not
 * notice (ms). */
const SEEN_EVERY = 15_000;

/** The desktop's size on a phone: the screen's own, not the tab's. Android
 * says it, less the camera's cutout; the page's own idea of it otherwise. */
const phoneSize = async (textSize: TextSize) => {
  const late = new Promise<null>((resolve) => window.setTimeout(() => resolve(null), 1000));
  const ratio = window.devicePixelRatio || 1;
  const { width, height } = (await Promise.race([androidScreen.size(), late])) ?? {
    width: Math.round(window.screen.width * ratio),
    height: Math.round(window.screen.height * ratio),
  };
  return phoneDesktop(width, height, textSize);
};

/** What Rust says without its code: "[RDP] BUSY: the server ..." */
const reasonOf = (e: unknown) => String(e).replace(/^\[[A-Z]+\] [A-Z_]+: /, "");

/** A phone, not a tablet: its remote desktop takes the whole screen by itself. */
const isPhone = () => IS_ANDROID && Math.min(window.screen.width, window.screen.height) < 600;

/** Test builds only (VITE_RDP_STATS=1): how fast pictures arrive and are drawn. */
const SHOW_STATS = import.meta.env.VITE_RDP_STATS === "1";

/** How far ahead sound is scheduled (rdp_sound::WINDOW_LATENCY), and how far
 * it may run behind before blocks are dropped (seconds). */
const AUDIO_CUSHION = 0.08;
const AUDIO_MAX_AHEAD = 0.5;

const LOG_COLOURS: Record<LogLevel, string> = {
  info: "text-zinc-400",
  success: "text-emerald-400",
  warn: "text-amber-400",
  error: "text-rose-400",
};

const RdpView = ({ session, shown: tabShown = true, onClose, onStatusChange, onTerminalsChange }: Props) => {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const [phase, setPhase] = useState<Phase>("connecting");
  const phaseRef = useRef<Phase>("connecting");
  phaseRef.current = phase;
  // The desktop in its own pixels, and the scale (percent) its server was
  // told: it is shown at w x h * 100 / scale CSS pixels.
  const [desktop, setDesktop] = useState<{ w: number; h: number; scale: number } | null>(null);
  const desktopRef = useRef<{ w: number; h: number; scale: number } | null>(null);
  // The screen's scale (percent), followed as the window moves between screens.
  const [screenScale, setScreenScale] = useState(currentScreenScale);
  const [shown, setShown] = useState<{ width: number; height: number } | null>(null);
  const [log, setLog] = useState<{ level: LogLevel; text: string }[]>([]);
  const [prompt, setPrompt] = useState<CertificatePrompt | null>(null);
  const [ended, setEnded] = useState<{ code: number; text: string } | null>(null);
  const [password, setPassword] = useState("");
  const [cursor, setCursor] = useState("default");
  // Android draws the pointer itself (RdpTouch): the image as the server sent
  // it. The rest of what a phone needs beside the canvas: the field its
  // keyboard types into, the keys held for the next one, and what the server
  // was told and takes.
  const [pointer, setPointer] = useState<PointerShape>("default");
  const fieldRef = useRef<HTMLInputElement>(null);
  const [modifiers] = useState(() => new Modifiers());
  const [unicode, setUnicode] = useState(true);
  const [layout, setLayout] = useState(() => layoutOf(navigator.language));
  const [textSize, setTextSize] = useState(savedTextSize);
  // A short notice over the desktop (files ready to paste, saved, refused).
  const [notice, setNotice] = useState<{ level: LogLevel; text: string } | null>(null);
  const noticeTimer = useRef<number | undefined>(undefined);
  const showNotice = (level: LogLevel, text: string) => {
    setNotice({ level, text });
    window.clearTimeout(noticeTimer.current);
    noticeTimer.current = window.setTimeout(() => setNotice(null), 6000);
  };
  // Whose screen this is, when a desktop took all of it by itself: beside the
  // notices, so that none of them (a server can cause some) replaces it.
  const [whose, setWhose] = useState(false);
  const whoseTimer = useRef<number | undefined>(undefined);
  // Files copied on the server, too many to fetch by themselves: "Save to…".
  const [filesOffer, setFilesOffer] = useState<{ count: number; total: number; offer: number } | null>(null);
  // Full screen: the window fills the screen and this tab fills the window; a
  // ribbon at the top centre, shown when pointed at, holds the controls.
  const [fullscreen, setFullscreen] = useState(false);
  const fullscreenRef = useRef(false);
  // The window was maximized before full screen (Windows: `enterFullscreen`).
  const remaximizeRef = useRef(false);
  // On a phone the tab fills the screen by itself, once: leaving it stays.
  const autoFullscreen = useRef(false);
  const [ribbon, setRibbon] = useState(false);
  const ribbonTimer = useRef<number | undefined>(undefined);
  // Pinned, the ribbon stays shown; remembered for every RDP tab.
  const [ribbonPinned, setRibbonPinned] = useState(() => {
    try {
      return localStorage.getItem(RIBBON_PINNED_KEY) === "1";
    } catch {
      return false;
    }
  });
  const toggleRibbonPinned = () => {
    const next = !ribbonPinned;
    setRibbonPinned(next);
    try {
      localStorage.setItem(RIBBON_PINNED_KEY, next ? "1" : "0");
    } catch {
      /* not remembered, still applied */
    }
    canvasRef.current?.focus();
  };
  const fits = session.rdp?.fit !== false;
  // A hidden tab stays mounted: whatever it does by itself (connecting again,
  // most of all) must not take the focus, and with it the keys and the
  // clipboard, from the tab in use.
  const tabShownRef = useRef(tabShown);
  tabShownRef.current = tabShown;
  const focusDesktop = () => {
    // On a phone, not while its keyboard is open: it would close.
    const typing = fieldRef.current !== null && document.activeElement === fieldRef.current;
    if (tabShownRef.current && !typing) canvasRef.current?.focus();
  };
  const stats = useRef({ pictures: 0, bytes: 0, drawing: 0, burstStart: 0, burstEnd: 0, burstBytes: 0, burst: "" });
  const [statsText, setStatsText] = useState("");
  useEffect(() => {
    if (!SHOW_STATS) return;
    const t = window.setInterval(() => {
      const s = stats.current;
      const each = s.pictures ? s.drawing / s.pictures : 0;
      setStatsText(`${s.pictures} pict/s · ${(s.bytes / 1048576).toFixed(1)} MiB/s · ${each.toFixed(1)} ms each · last large change: ${s.burst || "none yet"}`);
      s.pictures = s.bytes = s.drawing = 0;
    }, 1000);
    return () => window.clearInterval(t);
  }, []);
  // A run of pictures without a pause of 60 ms is one change of the desktop.
  const countPicture = (bytes: number, start: number) => {
    const s = stats.current;
    const end = performance.now();
    if (start - s.burstEnd > 60) {
      s.burstStart = start;
      s.burstBytes = 0;
    }
    s.burstEnd = end;
    s.burstBytes += bytes;
    s.pictures += 1;
    s.bytes += bytes;
    s.drawing += end - start;
    if (s.burstBytes > 2 * 1048576) s.burst = `${(s.burstBytes / 1048576).toFixed(1)} MiB in ${Math.round(end - s.burstStart)} ms`;
  };
  // Each connect gets its own number: messages of an older channel (a
  // reconnect meanwhile) are ignored.
  const attempt = useRef(0);

  const askingPassword = phase === "ended" && (ended?.code === EndKind.NeedsPassword || ended?.code === EndKind.AuthFailed);

  // A password typed for this tab (or given by Quick connect), for when it
  // connects again after a lost connection. Forgotten when the server refuses
  // it, signs the session out, or the user disconnects.
  const typedPasswordRef = useRef<string | undefined>(session.rdp?.password || undefined);
  // Connecting again by itself after a lost connection (src/util/rdpReconnect.ts):
  // the attempt (0 when not), and when the next one starts.
  const retryAttempt = useRef(0);
  const retryTimer = useRef<number | undefined>(undefined);
  const [retry, setRetry] = useState<{ attempt: number; at: number } | null>(null);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    onStatusChange(session.id, phase === "connected" ? "connected" : phase === "connecting" ? "connecting" : "disconnected");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id, phase]);

  useEffect(() => {
    onTerminalsChange(session.id, [], "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id]);

  // ---- Input -------------------------------------------------------------
  const pendingMove = useRef<{ x: number; y: number } | null>(null);
  const moveScheduled = useRef(false);
  const queue = useRef<InputEvent[]>([]);

  const flush = useCallback(() => {
    moveScheduled.current = false;
    const events = queue.current;
    queue.current = [];
    if (pendingMove.current) {
      events.unshift({ t: "move", ...pendingMove.current });
      pendingMove.current = null;
    }
    // A full queue (the server stopped reading) or a session that has just
    // ended refuses input; the tab shows the end anyway.
    const mine = attempt.current;
    if (events.length) invoke("rdp_input", { sessionId: session.id, events }).catch((e) => refusedRef.current(mine, e));
  }, [session.id]);

  const send = useCallback((...events: InputEvent[]) => {
    queue.current.push(...events);
    flush();
  }, [flush]);

  const position = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const d = desktopRef.current;
    const r = e.currentTarget.getBoundingClientRect();
    return d ? toDesktop(e.clientX - r.left, e.clientY - r.top, r.width, r.height, d.w, d.h) : { x: 0, y: 0 };
  };

  const moveTo = (x: number, y: number) => {
    pendingMove.current = { x, y };
    if (!moveScheduled.current) {
      moveScheduled.current = true;
      requestAnimationFrame(flush);
    }
  };

  const onMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (phase !== "connected") return;
    const { x, y } = position(e);
    moveTo(x, y);
  };

  const onMouseButton = (e: React.MouseEvent<HTMLCanvasElement>, down: boolean) => {
    if (phase !== "connected") return;
    e.preventDefault();
    if (down) {
      e.currentTarget.focus();
      resumeAudio();
    }
    pendingMove.current = position(e);
    send({ t: "button", button: e.button, down });
  };

  // Wheels and touchpads report in pixels, lines or pages; RDP wants 120
  // units a notch. Small touchpad steps add up until they make a unit.
  const wheelRest = useRef({ v: 0, h: 0 });
  const onWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (phase !== "connected") return;
    const perNotch = e.deltaMode === 1 ? 3 : e.deltaMode === 2 ? 1 : 100;
    const rest = wheelRest.current;
    rest.v += (-e.deltaY / perNotch) * 120;
    rest.h += (e.deltaX / perNotch) * 120;
    const events: InputEvent[] = [];
    for (const [key, vertical] of [["v", true], ["h", false]] as const) {
      let units = Math.trunc(rest[key]);
      rest[key] -= units;
      while (units !== 0) {
        const step = Math.max(-255, Math.min(255, units));
        events.push({ t: "wheel", vertical, units: step });
        units -= step;
      }
    }
    if (events.length) send(...events);
  };

  const onKey = (e: React.KeyboardEvent<HTMLElement>, down: boolean) => {
    if (phase !== "connected") return;
    // Ctrl+Alt+Enter is Solanum's: full screen on and off (never sent).
    if (e.code === "Enter" && e.ctrlKey && e.altKey) {
      e.preventDefault();
      e.stopPropagation();
      if (down && !e.repeat) void toggleFullscreen();
      return;
    }
    const code = scancodeOf(e.code);
    if (code === undefined) return;
    if (down) resumeAudio();
    e.preventDefault();
    e.stopPropagation();
    send({ t: "key", code, down });
  };

  const sendChord = (...keys: number[]) => {
    send(...chord(...keys));
    canvasRef.current?.focus();
  };

  // ---- A narrow tab ----------------------------------------------------------
  // Below COMPACT_BELOW the toolbar's key buttons go into a "Keys" menu, so the
  // server's name keeps its place in the toolbar (D-016).
  const viewRef = useRef<HTMLDivElement>(null);
  const [compact, setCompact] = useState(false);
  const [keysOpen, setKeysOpen] = useState(false);
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const update = () => setCompact(view.clientWidth > 0 && view.clientWidth < COMPACT_BELOW);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(view);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    if (!keysOpen) return;
    const away = (e: MouseEvent) => {
      if (!(e.target instanceof Element && e.target.closest("[data-keys-menu]"))) setKeysOpen(false);
    };
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") setKeysOpen(false);
    };
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("keydown", escape);
    };
  }, [keysOpen]);

  // ---- Monitors ------------------------------------------------------------
  // A server with several monitors: the tab is the first, each other one a
  // window of its own (rdp_open_monitors; RdpMonitorView). They open once
  // connected; the toolbar's button opens again those closed meanwhile.
  const monitorsOpened = useRef(false);
  const openMonitors = () => {
    invoke("rdp_open_monitors", { sessionId: session.id }).catch((e) => {
      setNotice({ level: "warn", text: reasonOf(e) });
    });
  };

  // ---- Clipboard -----------------------------------------------------------
  // The desktop is "in use" while its canvas has the focus in the focused
  // window. Taking it, Rust reads the clipboard here (only if the window has
  // the focus) and offers it to the server when it changed; while it is in
  // use, what is copied on the server comes here, and a copy made there
  // meanwhile comes when it is back. Rust ignores this for a server that does
  // not share the clipboard. Each state is sent once (reset per connection).
  const clipboardInUse = useRef<boolean | null>(null);
  const syncClipboard = useCallback((inUse: boolean) => {
    if (clipboardInUse.current === inUse) return;
    clipboardInUse.current = inUse;
    clipboardTurn += 1;
    invoke("rdp_clipboard", { sessionId: session.id, turn: clipboardTurn, active: inUse }).catch(() => {});
  }, [session.id]);
  // On a phone the field its keyboard types into is the desktop as well.
  const holdsFocus = (e: Element | null) => e !== null && (e === canvasRef.current || e === fieldRef.current);
  const canvasInUse = () => holdsFocus(document.activeElement) && document.hasFocus();
  // Android lets an app read the clipboard once its window has the focus, and
  // may tell the page about that a moment too early.
  const enterTimer = useRef<number | undefined>(undefined);
  const enterDesktop = useCallback(() => {
    if (!IS_ANDROID) {
      syncClipboard(document.hasFocus());
      return;
    }
    window.clearTimeout(enterTimer.current);
    enterTimer.current = window.setTimeout(() => {
      if (canvasInUse()) syncClipboard(true);
    }, 300);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [syncClipboard]);
  const leaveDesktop = (e: React.FocusEvent<HTMLElement>) => {
    if (holdsFocus(e.relatedTarget as Element | null)) return;
    window.clearTimeout(enterTimer.current);
    syncClipboard(false);
    if (phase === "connected") send({ t: "releaseAll" });
    modifiers.forget();
  };

  useEffect(() => {
    const onWindowFocus = () => {
      if (!holdsFocus(document.activeElement)) return;
      if (IS_ANDROID) enterDesktop();
      else syncClipboard(true);
    };
    const onWindowBlur = () => {
      window.clearTimeout(enterTimer.current);
      syncClipboard(false);
    };
    window.addEventListener("focus", onWindowFocus);
    window.addEventListener("blur", onWindowBlur);
    return () => {
      window.clearTimeout(enterTimer.current);
      window.removeEventListener("focus", onWindowFocus);
      window.removeEventListener("blur", onWindowBlur);
    };
  }, [syncClipboard, enterDesktop]);

  // A hidden tab keeps nothing: WebKit on macOS does not move the focus when
  // another view's button is clicked.
  useEffect(() => {
    if (!tabShown && document.activeElement === canvasRef.current) canvasRef.current?.blur();
  }, [tabShown]);

  // ---- Sound -----------------------------------------------------------------
  // The server's 16-bit PCM (rdp_sound.rs), played through Web Audio in order,
  // AUDIO_CUSHION ahead; a window that falls more than AUDIO_MAX_AHEAD behind
  // drops blocks rather than letting the delay grow. WebKit may start an
  // AudioContext suspended until the user acts: input in the desktop resumes it.
  const audio = useRef<{ ctx: AudioContext; next: number } | null>(null);
  const playAudio = (buf: ArrayBuffer, channels: number, rate: number, offset: number, frames: number) => {
    let a = audio.current;
    if (!a) {
      try {
        a = audio.current = { ctx: new AudioContext(), next: 0 };
      } catch {
        return;
      }
    }
    const { ctx } = a;
    if (ctx.state === "suspended") ctx.resume().catch(() => {});
    const now = ctx.currentTime;
    if (a.next > now + AUDIO_MAX_AHEAD) return;
    const block = ctx.createBuffer(channels, frames, rate);
    const samples = new DataView(buf, offset, frames * channels * 2);
    for (let c = 0; c < channels; c++) {
      const out = block.getChannelData(c);
      for (let i = 0; i < frames; i++) out[i] = samples.getInt16((i * channels + c) * 2, true) / 32768;
    }
    const source = ctx.createBufferSource();
    source.buffer = block;
    source.connect(ctx.destination);
    if (a.next < now + 0.01) a.next = now + AUDIO_CUSHION;
    source.start(a.next);
    a.next += block.duration;
  };
  const resumeAudio = () => {
    const a = audio.current;
    if (a && a.ctx.state === "suspended") a.ctx.resume().catch(() => {});
  };
  const stopAudio = () => {
    audio.current?.ctx.close().catch(() => {});
    audio.current = null;
  };

  // ---- From Rust ------------------------------------------------------------
  const drawPointer = (buf: ArrayBuffer, width: number, height: number, hotX: number, hotY: number, offset: number) => {
    const c = document.createElement("canvas");
    c.width = width;
    c.height = height;
    const ctx = c.getContext("2d");
    if (!ctx) return;
    ctx.putImageData(new ImageData(new Uint8ClampedArray(buf, offset, width * height * 4), width, height), 0, 0);
    const [x, y] = [Math.min(hotX, width - 1), Math.min(hotY, height - 1)];
    const url = c.toDataURL("image/png");
    setCursor(`url("${url}") ${x} ${y}, default`);
    if (IS_ANDROID) setPointer({ url, w: width, h: height, hotX: x, hotY: y });
  };

  const onMessage = useCallback((buf: ArrayBuffer) => {
    const m = parseRdpMessage(buf);
    switch (m.kind) {
      case "rects": {
        const ctx = ctxRef.current;
        const start = SHOW_STATS ? performance.now() : 0;
        if (ctx) {
          for (const r of m.rects) {
            ctx.putImageData(new ImageData(new Uint8ClampedArray(buf, r.offset, r.w * r.h * 4), r.w, r.h), r.x, r.y);
          }
        }
        if (SHOW_STATS) countPicture(buf.byteLength, start);
        invoke("rdp_ack", { sessionId: session.id, bytes: buf.byteLength }).catch(() => {});
        break;
      }
      case "desktop": {
        const canvas = canvasRef.current;
        if (canvas) {
          canvas.width = m.width;
          canvas.height = m.height;
          ctxRef.current = canvas.getContext("2d", { alpha: false });
        }
        desktopRef.current = { w: m.width, h: m.height, scale: m.scale };
        retryAttempt.current = 0;
        // The other monitors' windows, once per connection.
        if (!IS_ANDROID && !monitorsOpened.current && (session.rdp?.monitors ?? 1) > 1) {
          monitorsOpened.current = true;
          openMonitors();
        }
        setDesktop({ w: m.width, h: m.height, scale: m.scale });
        setPrompt(null);
        setPhase("connected");
        if (isPhone() && !fullscreenRef.current && tabShownRef.current && !autoFullscreen.current) {
          autoFullscreen.current = true;
          void setWindowFullscreen(true);
          setWhose(true);
          window.clearTimeout(whoseTimer.current);
          whoseTimer.current = window.setTimeout(() => setWhose(false), 6000);
        }
        requestAnimationFrame(() => {
          focusDesktop();
          // A canvas that already had the focus gets no focus event.
          syncClipboard(canvasInUse());
        });
        break;
      }
      case "pointer":
        drawPointer(buf, m.width, m.height, m.hotX, m.hotY, m.offset);
        break;
      case "pointerDefault":
        setCursor("default");
        setPointer("default");
        break;
      case "pointerHidden":
        setCursor("none");
        setPointer("hidden");
        break;
      case "keyboard":
        setUnicode(m.unicode);
        setLayout(m.layout || layoutOf(navigator.language));
        break;
      case "log":
        setLog((l) => [...l.slice(-49), { level: m.level, text: m.text }]);
        break;
      case "prompt":
        setPrompt(m.prompt);
        break;
      case "promptDismiss":
        setPrompt((p) => (p && p.nonce === m.nonce ? null : p));
        break;
      case "audio":
        playAudio(buf, m.channels, m.rate, m.offset, m.frames);
        break;
      case "notice":
        showNotice(m.level, m.text);
        break;
      case "filesOffer":
        setFilesOffer({ count: m.count, total: m.total, offer: m.offer });
        break;
      case "ended":
        stopAudio();
        setFilesOffer(null);
        setEnded({ code: m.code, text: m.text });
        setPrompt(null);
        setCursor("default");
        setPhase("ended");
        break;
      default:
        break;
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id, syncClipboard]);

  // `auto`: an attempt of the automatic reconnect, which goes on; any other
  // connect ends it.
  const connect = useCallback((typedPassword?: string, auto = false) => {
    const mine = ++attempt.current;
    phaseRef.current = "connecting";
    // What was meant for the session before is not for this one.
    queue.current = [];
    pendingMove.current = null;
    monitorsOpened.current = false;
    clipboardInUse.current = null;
    window.clearTimeout(retryTimer.current);
    retryTimer.current = undefined;
    setRetry(null);
    if (!auto) retryAttempt.current = 0;
    if (typedPassword) typedPasswordRef.current = typedPassword;
    const password = typedPassword || typedPasswordRef.current;
    setPhase("connecting");
    setEnded(null);
    setPrompt(null);
    setLog([]);
    setCursor("default");
    setPointer("default");
    modifiers.reset();
    waitingToRetry.current = false;
    const wrap = wrapRef.current;
    const frames = new Channel<ArrayBuffer | number[]>();
    frames.onmessage = (message) => {
      if (attempt.current === mine) onMessage(toArrayBuffer(message));
    };
    const start = ({ width, height, scale }: { width: number; height: number; scale: number }) => {
      if (attempt.current !== mine) return;
      // A server left to its own layout is told the phone's: the keys of a
      // shortcut are found with it (rdpText). Rust answers with the one it
      // told (the "keyboard" message).
      const keyboardLayout = IS_ANDROID ? layoutOf(navigator.language) : null;
      invoke("rdp_connect", { sessionId: session.id, serverId: session.serverId, width, height, scale, password: password || null, keyboardLayout, frames })
        .then(() => {
          if (attempt.current === mine && !visibleRef.current) tellVisible();
        })
        .catch((e) => {
          if (attempt.current !== mine) return;
          setEnded({ code: EndKind.Failed, text: reasonOf(e) });
          setPhase("ended");
        });
    };
    if (IS_ANDROID) void phoneSize(savedTextSize()).then(start);
    else {
      start({
        width: Math.max(1, Math.floor(wrap?.clientWidth ?? 1024)),
        height: Math.max(1, Math.floor(wrap?.clientHeight ?? 768)),
        scale: currentScreenScale(),
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id, session.serverId, onMessage, modifiers]);

  // ---- Shown or not (Android) ------------------------------------------------
  // A phone's desktop is drawn and heard only while it can be seen: Rust is
  // told when its tab is hidden, or Solanum is in the background. Nothing
  // connects by itself meanwhile; that waits until it is back.
  const [pageShown, setPageShown] = useState(() => document.visibilityState !== "hidden");
  useEffect(() => {
    if (!IS_ANDROID) return;
    const changed = () => setPageShown(document.visibilityState !== "hidden");
    document.addEventListener("visibilitychange", changed);
    return () => document.removeEventListener("visibilitychange", changed);
  }, []);
  const visible = !IS_ANDROID || (tabShown && pageShown);
  const visibleRef = useRef(visible);
  const waitingToRetry = useRef(false);
  const tellVisible = () => {
    const mine = attempt.current;
    invoke("rdp_visible", { sessionId: session.id, visible: visibleRef.current }).catch((e) => refusedRef.current(mine, e));
  };
  useEffect(() => {
    if (visibleRef.current === visible) return;
    visibleRef.current = visible;
    if (phaseRef.current !== "ended") tellVisible();
    else if (visible && waitingToRetry.current) connect(undefined, true);
    else if (!visible && retryTimer.current !== undefined) {
      window.clearTimeout(retryTimer.current);
      retryTimer.current = undefined;
      waitingToRetry.current = true;
      setRetry(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visible]);
  useEffect(() => {
    if (!IS_ANDROID || !visible || phase !== "connected") return;
    const t = window.setInterval(tellVisible, SEEN_EVERY);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visible, phase]);

  // What a session of attempt `mine` answers when it takes nothing from this
  // page any more (Android). It stopped taking pictures: connect again, or,
  // while nobody sees it, once it is seen. It is gone, and its end never came
  // (a message lost while the page slept): that is a lost connection.
  const refusedRef = useRef<(mine: number, e: unknown) => void>(() => {});
  refusedRef.current = (mine, e) => {
    if (!IS_ANDROID || attempt.current !== mine) return;
    const text = String(e);
    const lost = () => {
      attempt.current += 1;
      stopAudio();
      setPrompt(null);
      setEnded({ code: EndKind.Lost, text: "The connection was lost." });
      phaseRef.current = "ended";
      setPhase("ended");
    };
    if (text.includes("BUSY")) showNotice("warn", reasonOf(e));
    else if (phaseRef.current !== "connected") return;
    else if (text.includes("WINDOW_STALLED")) {
      if (visibleRef.current) connect(undefined, true);
      else {
        invoke("rdp_disconnect", { sessionId: session.id }).catch(() => {});
        lost();
      }
    } else if (text.includes("NOT_CONNECTED")) {
      window.setTimeout(() => {
        if (attempt.current === mine && phaseRef.current === "connected") lost();
      }, 1500);
    }
  };

  // Connect when the tab opens; disconnect when it closes (the session stays
  // signed in on the server, as with the Windows client).
  useEffect(() => {
    connect(session.rdp?.password);
    return () => {
      attempt.current += 1;
      invoke("rdp_disconnect", { sessionId: session.id }).catch(() => {});
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id]);

  // After a lost connection the tab connects again by itself, with a growing
  // wait, until it is back or something that retrying would not fix ends it.
  useEffect(() => {
    if (phase !== "ended" || !ended) return;
    if (ended.code === EndKind.AuthFailed || ended.code === EndKind.ByServer || ended.code === EndKind.Closed) {
      typedPasswordRef.current = undefined;
    }
    if (!retriesAfter(ended.code, retryAttempt.current > 0)) {
      retryAttempt.current = 0;
      return;
    }
    const next = retryAttempt.current + 1;
    retryAttempt.current = next;
    // On a phone, not while nobody sees it: when it is back.
    if (!visibleRef.current) {
      waitingToRetry.current = true;
      return;
    }
    const delay = reconnectDelay(next);
    setRetry({ attempt: next, at: Date.now() + delay });
    retryTimer.current = window.setTimeout(() => connect(undefined, true), delay);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, ended]);
  useEffect(() => {
    if (!retry) return;
    setNow(Date.now());
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [retry]);
  const stopRetrying = () => {
    window.clearTimeout(retryTimer.current);
    retryTimer.current = undefined;
    retryAttempt.current = 0;
    waitingToRetry.current = false;
    setRetry(null);
  };

  // The tab menu's Reconnect.
  useEffect(() => {
    const onReconnect = () => connect();
    const name = `session-reconnect-${session.id}`;
    window.addEventListener(name, onReconnect);
    return () => window.removeEventListener(name, onReconnect);
  }, [session.id, connect]);

  // The desktop is scaled down to fit the tab. One that fits the tab also
  // follows it: once the tab has kept a new size for a moment, the server is
  // asked to change the desktop to it (rdp_resize), and the new size arrives
  // as a new desktop message.
  const resizeTimer = useRef<number | undefined>(undefined);
  useEffect(() => {
    const wrap = wrapRef.current;
    if (!wrap) return;
    const update = () => {
      const d = desktopRef.current;
      setShown(d ? fitDesktop((d.w * 100) / d.scale, (d.h * 100) / d.scale, wrap.clientWidth, wrap.clientHeight) : null);
      // On a phone the desktop keeps the screen's size however it is held.
      if (!fits || IS_ANDROID) return;
      window.clearTimeout(resizeTimer.current);
      resizeTimer.current = window.setTimeout(() => {
        const cur = desktopRef.current;
        const width = Math.floor(wrap.clientWidth);
        const height = Math.floor(wrap.clientHeight);
        if (phaseRef.current !== "connected" || !cur || width < 1 || height < 1) return;
        // Rust works out the desktop (and ignores a request for the one it has).
        const cssW = (cur.w * 100) / cur.scale;
        const cssH = (cur.h * 100) / cur.scale;
        if (Math.abs(cssW - width) <= 2 && Math.abs(cssH - height) <= 1 && cur.scale === screenScale) return;
        invoke("rdp_resize", { sessionId: session.id, width, height, scale: screenScale }).catch(() => {});
      }, 500);
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(wrap);
    return () => {
      observer.disconnect();
      window.clearTimeout(resizeTimer.current);
    };
  }, [desktop, fits, session.id, screenScale]);

  // Moving the window to a screen of another scale changes the ratio.
  useEffect(() => {
    const query = window.matchMedia(`(resolution: ${screenScale / 100}dppx)`);
    const changed = () => setScreenScale(currentScreenScale());
    query.addEventListener("change", changed);
    return () => query.removeEventListener("change", changed);
  }, [screenScale]);

  const showRibbon = (ms?: number) => {
    window.clearTimeout(ribbonTimer.current);
    setRibbon(true);
    if (ms) ribbonTimer.current = window.setTimeout(() => setRibbon(false), ms);
  };
  const hideRibbonSoon = () => {
    window.clearTimeout(ribbonTimer.current);
    ribbonTimer.current = window.setTimeout(() => setRibbon(false), 700);
  };

  const setWindowFullscreen = async (on: boolean) => {
    fullscreenRef.current = on;
    setFullscreen(on);
    // Android has no window to resize: the tab covers the page, and Android
    // hides its bars (androidScreen). Its Back goes back in the page while
    // there is somewhere to go: an entry of the history that leaves full
    // screen when it is left.
    if (IS_ANDROID) {
      if (on) {
        historyEntry.current = true;
        window.history.pushState({ solanumRdp: session.id }, "");
      } else if (historyEntry.current) {
        historyEntry.current = false;
        window.history.back();
      }
      requestAnimationFrame(focusDesktop);
      return;
    }
    try {
      if (on) {
        remaximizeRef.current = await enterFullscreen(getCurrentWindow(), IS_WINDOWS);
      } else {
        const remaximize = remaximizeRef.current;
        remaximizeRef.current = false;
        await leaveFullscreen(getCurrentWindow(), remaximize);
      }
    } catch (e) {
      setLog((l) => [...l, { level: "warn", text: `Full screen: ${e}` }]);
    }
    if (on) showRibbon(2500);
    requestAnimationFrame(focusDesktop);
  };
  const toggleFullscreen = () => setWindowFullscreen(!fullscreenRef.current);

  // Android: Back, the bars, the screen kept on, and a tab that is hidden.
  const historyEntry = useRef(false);
  useEffect(() => {
    if (!IS_ANDROID) return;
    const onPop = () => {
      if (!historyEntry.current) return;
      historyEntry.current = false;
      void setWindowFullscreen(false);
    };
    window.addEventListener("popstate", onPop);
    return () => {
      window.removeEventListener("popstate", onPop);
      if (historyEntry.current) window.history.back();
      androidScreen.set(session.id, null);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id]);
  useEffect(() => {
    if (!IS_ANDROID) return;
    // Connecting again in full screen keeps it.
    androidScreen.set(session.id, tabShown && (phase === "connected" || (fullscreen && phase === "connecting")) ? fullscreen : null);
    if (!tabShown && fullscreenRef.current) void setWindowFullscreen(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id, tabShown, phase, fullscreen]);

  const chooseTextSize = async (size: TextSize) => {
    setTextSize(size);
    try {
      localStorage.setItem(TEXT_SIZE_KEY, size);
    } catch {
      /* not remembered, still applied */
    }
    const { width, height, scale } = await phoneSize(size);
    invoke("rdp_resize", { sessionId: session.id, width, height, scale }).catch(() => {});
  };

  // Leaving full screen when the session ends or the tab goes.
  useEffect(() => {
    if (phase === "ended" && fullscreenRef.current) {
      // A phone's desktop that comes back takes the screen again.
      autoFullscreen.current = false;
      void setWindowFullscreen(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);
  useEffect(() => () => {
    window.clearTimeout(ribbonTimer.current);
    window.clearTimeout(retryTimer.current);
    window.clearTimeout(noticeTimer.current);
    window.clearTimeout(whoseTimer.current);
    stopAudio();
    if (fullscreenRef.current && !IS_ANDROID) leaveFullscreen(getCurrentWindow(), remaximizeRef.current).catch(() => {});
  }, []);

  const answerCertificate = async (accepted: boolean) => {
    const nonce = prompt?.nonce;
    setPrompt(null);
    if (!nonce) return;
    try {
      await invoke("verify_fingerprint_response", { nonce, accepted });
    } catch (e) {
      setLog((l) => [...l, { level: "error", text: `The answer was not delivered: ${e}` }]);
    }
  };

  const submitPassword = () => {
    if (!password) return;
    const typed = password;
    setPassword("");
    connect(typed);
  };

  const button = "h-6 px-2 shrink-0 flex items-center gap-1 rounded text-[10.5px] font-bold uppercase tracking-wider transition-all disabled:opacity-40 disabled:cursor-not-allowed";
  const keyButton = `${button} text-zinc-300 border border-white/10 hover:text-white hover:bg-white/10`;

  const keyButtons = (
    <>
      <button onClick={() => sendChord(CTRL, ALT, DELETE)} title="Send Ctrl+Alt+Del (this computer keeps the real one for itself)" className={keyButton}>
        Ctrl+Alt+Del
      </button>
      <button onClick={() => sendChord(WINDOWS)} title="Send the Windows key" className={keyButton}>
        Win
      </button>
      <button onClick={() => sendChord(ALT, TAB)} title="Send Alt+Tab" className={keyButton}>
        Alt+Tab
      </button>
      {/* Windows' own virtual desktops: Task View, and the one before or after. */}
      <button onClick={() => sendChord(WINDOWS, TAB)} title="Task View: the server's windows and virtual desktops (Win+Tab)" className={keyButton}>
        Task View
      </button>
      <button onClick={() => sendChord(CTRL, WINDOWS, LEFT)} title="The server's previous virtual desktop (Ctrl+Win+Left)" className={keyButton} aria-label="Previous desktop">
        ‹ Desktop
      </button>
      <button onClick={() => sendChord(CTRL, WINDOWS, RIGHT)} title="The server's next virtual desktop (Ctrl+Win+Right)" className={keyButton} aria-label="Next desktop">
        Desktop ›
      </button>
    </>
  );

  // Android's are in RdpTouch, behind a handle; these two are the toolbar's.
  const androidControls = (
    <>
      <button onClick={() => void toggleFullscreen()} title="Full screen" aria-label="Full screen" className={`${keyButton} h-8 w-9 justify-center`}>
        <Maximize2 size={14} />
      </button>
      <button
        onClick={() => invoke("rdp_disconnect", { sessionId: session.id }).catch(() => {})}
        title="Disconnect: the session stays signed in on the server"
        aria-label="Disconnect"
        className={`${keyButton} h-8 w-9 justify-center`}
      >
        <Unplug size={14} />
      </button>
    </>
  );

  const controls = IS_ANDROID ? androidControls : (
    <>
      {(session.rdp?.monitors ?? 1) > 1 && (
        <button onClick={() => { openMonitors(); canvasRef.current?.focus(); }} title="Open the windows of the other monitors (one closed meanwhile)" className={keyButton}>
          <MonitorUp size={11} /> Monitors
        </button>
      )}
      {compact ? (
        // A narrow tab: the keys in a menu, so the server's name keeps its
        // place (they stay in the page, hidden, while it is closed).
        <div className="relative shrink-0" data-keys-menu>
          <button onClick={() => setKeysOpen((open) => !open)} aria-expanded={keysOpen} aria-haspopup="menu" title="Keys and shortcuts to send to the server" className={keyButton}>
            <Keyboard size={11} /> Keys <ChevronDown size={10} />
          </button>
          <div
            role="menu"
            onClick={() => setKeysOpen(false)}
            className={`${keysOpen ? "flex" : "hidden"} absolute right-0 top-full mt-1 z-40 flex-col items-stretch gap-1 p-1.5 rounded-lg border border-white/10 bg-[#111114]/95 shadow-2xl`}
          >
            {keyButtons}
          </div>
        </div>
      ) : (
        keyButtons
      )}
      <button
        onClick={() => void toggleFullscreen()}
        title={fullscreen ? "Leave full screen (Ctrl+Alt+Enter)" : "Full screen (Ctrl+Alt+Enter)"}
        className={keyButton}
      >
        {fullscreen ? <Minimize2 size={11} /> : <Maximize2 size={11} />} {fullscreen ? "Exit full screen" : "Full screen"}
      </button>
      <button
        onClick={() => invoke("rdp_disconnect", { sessionId: session.id }).catch(() => {})}
        title="Disconnect: the session stays signed in on the server"
        className={keyButton}
      >
        <Unplug size={11} /> Disconnect
      </button>
    </>
  );

  return (
    <div ref={viewRef} className={fullscreen ? "fixed inset-0 z-[300] flex flex-col overflow-hidden bg-black" : "flex-1 flex flex-col h-full overflow-hidden bg-[#09090b]"}>
      {fullscreen && phase === "connected" && !IS_ANDROID && (
        <>
          {/* Where pointing shows the ribbon: the top edge's middle, a strip
              thin enough to leave the remote desktop's own top to it. */}
          <div className="absolute top-0 left-1/3 right-1/3 h-1.5 z-20" onMouseEnter={() => showRibbon()} />
          <div
            role="toolbar"
            aria-label="Remote desktop controls"
            onMouseEnter={() => showRibbon()}
            onMouseLeave={hideRibbonSoon}
            className={`absolute top-0 left-1/2 -translate-x-1/2 z-30 w-max max-w-[96vw] flex items-center gap-2 px-3 h-10 rounded-b-xl border border-t-0 border-white/10 bg-[#111114]/95 shadow-2xl transition-transform duration-200 ${ribbon || ribbonPinned ? "translate-y-0" : "-translate-y-full"}`}
          >
            <button
              onClick={toggleRibbonPinned}
              title={ribbonPinned ? "Unpin: hide this bar until you point at the top of the screen" : "Pin: keep this bar shown"}
              aria-pressed={ribbonPinned}
              className={`h-6 w-6 shrink-0 flex items-center justify-center rounded transition-all ${ribbonPinned ? "text-primary bg-primary/15 border border-primary/30" : "text-zinc-400 border border-white/10 hover:text-white hover:bg-white/10"}`}
            >
              {ribbonPinned ? <PinOff size={12} /> : <Pin size={12} />}
            </button>
            <span className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-zinc-300 mr-1 whitespace-nowrap">
              <Monitor size={12} className="text-primary" />
              {session.serverName}
              {desktop && <span className="font-mono normal-case tracking-normal text-zinc-500 font-normal">· {desktop.w} × {desktop.h}</span>}
            </span>
            {controls}
          </div>
        </>
      )}
      <div className={`h-10 px-3 shrink-0 flex items-center justify-between gap-2 border-b border-white/5 bg-white/[0.02] ${fullscreen ? "hidden" : ""}`}>
        <span className="flex items-center gap-2 min-w-0 flex-1 text-[11px] font-bold uppercase tracking-wider text-zinc-300">
          <Monitor size={13} className="text-primary shrink-0" />
          <span className="truncate min-w-0">
            {session.serverName}
            {session.rdp && <span className="font-mono normal-case tracking-normal text-zinc-500 font-normal"> · {session.rdp.label}</span>}
            {desktop && phase === "connected" && (
              <span className="font-mono normal-case tracking-normal text-zinc-600 font-normal"> · {desktop.w} × {desktop.h}</span>
            )}
          </span>
        </span>
        {phase === "connected" && controls}
        {phase === "ended" && !askingPassword && (
          <button onClick={() => connect()} title="Connect again" className={`${button} text-primary bg-primary/10 border border-primary/30 hover:bg-primary/20`}>
            <RotateCw size={11} /> Reconnect
          </button>
        )}
        <button
          onClick={onClose}
          title="Close"
          className="h-6 w-6 shrink-0 flex items-center justify-center rounded text-zinc-500 hover:text-white hover:bg-white/10 transition-all"
        >
          <X size={14} />
        </button>
      </div>

      <div ref={wrapRef} className={`relative flex-1 min-h-0 flex items-center justify-center overflow-hidden bg-black ${IS_ANDROID && phase === "connected" ? "touch-none select-none" : ""}`}>
        {SHOW_STATS && phase === "connected" && (
          <div className="absolute top-1 left-1 z-20 px-2 py-1 rounded bg-black/70 text-[10px] font-mono text-emerald-300 pointer-events-none">{statsText}</div>
        )}
        {phase === "connected" && (notice || filesOffer || whose) && (
          // Whose screen this is goes above the pointer (RdpTouch, z-20),
          // whose picture is the server's.
          <div className={`absolute ${IS_ANDROID ? "top-9 pointer-events-none" : "bottom-3"} ${whose ? "z-30" : "z-20"} left-1/2 -translate-x-1/2 w-max max-w-[92%] space-y-2`}>
            {filesOffer && (
              <div className="flex items-center gap-3 px-3 py-2 rounded-lg border border-white/10 bg-[#111114]/95 shadow-2xl text-[12px] text-zinc-200">
                <span className="min-w-0">
                  {filesOffer.count} file{filesOffer.count === 1 ? "" : "s"} ({formatSize(filesOffer.total)}) copied on the server: too much to fetch by itself.
                </span>
                <button
                  onClick={async () => {
                    try {
                      if (await invoke<boolean>("rdp_save_files", { sessionId: session.id, offer: filesOffer.offer })) setFilesOffer(null);
                    } catch (e) {
                      setNotice({ level: "warn", text: reasonOf(e) });
                    }
                    canvasRef.current?.focus();
                  }}
                  className="h-6 px-2 shrink-0 rounded text-[10.5px] font-bold uppercase tracking-wider text-primary border border-primary/30 bg-primary/10 hover:bg-primary/20 transition-all"
                >
                  Save to…
                </button>
                <button
                  onClick={() => {
                    setFilesOffer(null);
                    canvasRef.current?.focus();
                  }}
                  title="Dismiss"
                  className="h-6 w-6 shrink-0 flex items-center justify-center rounded text-zinc-500 hover:text-white hover:bg-white/10 transition-all"
                >
                  <X size={12} />
                </button>
              </div>
            )}
            {whose && (
              <div role="status" className="px-3 py-2 rounded-lg border border-white/10 bg-[#111114]/95 shadow-2xl text-[12px] text-zinc-200">
                All you see now is {session.serverName}. Back leaves full screen.
              </div>
            )}
            {notice && (
              <div role="status" className={`px-3 py-2 rounded-lg border border-white/10 bg-[#111114]/95 shadow-2xl text-[12px] ${LOG_COLOURS[notice.level]}`}>
                {notice.text}
              </div>
            )}
          </div>
        )}
        <canvas
          ref={canvasRef}
          tabIndex={0}
          aria-label={`Remote desktop of ${session.serverName}`}
          className={`outline-none ${phase === "connected" ? "" : "opacity-30"} ${IS_ANDROID ? "absolute left-0 top-0 origin-top-left max-w-none" : ""}`}
          style={{
            cursor: phase === "connected" ? cursor : "default",
            // On Android its size and place are RdpTouch's, which zooms it.
            ...(IS_ANDROID ? {} : { width: shown ? `${shown.width}px` : undefined, height: shown ? `${shown.height}px` : undefined }),
            visibility: desktop ? "visible" : "hidden",
          }}
          onMouseMove={onMouseMove}
          onMouseDown={(e) => onMouseButton(e, true)}
          onMouseUp={(e) => onMouseButton(e, false)}
          onContextMenu={(e) => e.preventDefault()}
          onWheel={onWheel}
          onKeyDown={(e) => onKey(e, true)}
          onKeyUp={(e) => onKey(e, false)}
          onFocus={enterDesktop}
          onBlur={leaveDesktop}
        />

        {IS_ANDROID && phase === "connected" && desktop && (
          <RdpTouch
            serverName={session.serverName}
            canvas={canvasRef}
            box={wrapRef}
            field={fieldRef}
            modifiers={modifiers}
            desktop={desktop}
            pointer={pointer}
            unicode={unicode}
            layout={layout}
            shown={tabShown}
            fullscreen={fullscreen}
            textSize={fits ? textSize : null}
            send={send}
            moveTo={moveTo}
            onKey={onKey}
            onFocus={enterDesktop}
            onBlur={leaveDesktop}
            onUse={() => { resumeAudio(); androidScreen.used(); }}
            onTextSize={(size) => void chooseTextSize(size)}
            onFullscreen={() => void toggleFullscreen()}
            onDisconnect={() => { invoke("rdp_disconnect", { sessionId: session.id }).catch(() => {}); }}
            onNotice={(text) => showNotice("warn", text)}
          />
        )}

        {phase !== "connected" && (
          <div className="absolute inset-0 overflow-y-auto custom-scrollbar flex items-start justify-center p-6">
            <div className="w-full max-w-[640px] space-y-4">
              {(log.length > 0 || phase === "connecting") && (
                <div className="p-4 rounded-xl border border-white/10 bg-[#111114]/95 font-mono text-[11.5px] leading-relaxed space-y-0.5">
                  {log.map((l, i) => (
                    <div key={i} className={`${LOG_COLOURS[l.level]} break-words`}>{l.text}</div>
                  ))}
                  {phase === "connecting" && log.length === 0 && <div className="text-zinc-500">Starting…</div>}
                </div>
              )}

              {prompt && (
                <div className={`p-4 border rounded-xl ${prompt.mismatch ? "border-red-500/40 bg-red-500/10" : "border-amber-500/30 bg-amber-500/5"}`}>
                  <div className="flex items-start gap-3">
                    <ShieldAlert className={`${prompt.mismatch ? "text-red-400" : "text-amber-500"} mt-1 shrink-0`} size={20} />
                    <div className="min-w-0">
                      <h3 className={`text-sm font-bold uppercase tracking-widest ${prompt.mismatch ? "text-red-400" : "text-amber-500"}`}>
                        {prompt.mismatch ? "Server certificate has CHANGED" : "Unknown server certificate"}
                      </h3>
                      <p className="text-zinc-300 mt-2 leading-relaxed text-[12.5px]">
                        {prompt.mismatch
                          ? `${visibleText(prompt.host)}:${prompt.port} presents a different certificate than the one you trusted before. This is what a man-in-the-middle attack looks like, but it can also mean the server got a new certificate. Neither your user name nor your password has been sent to it yet.`
                          : `The certificate of ${visibleText(prompt.host)}:${prompt.port} can't be verified yet. Neither your user name nor your password has been sent to the server yet; once you accept, Solanum remembers it and warns you if it ever changes.`}
                      </p>
                      <dl className="mt-3 text-[11px] grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                        <dt className="text-zinc-500">Subject</dt>
                        <dd className="text-zinc-200 font-mono break-all">{visibleText(prompt.subject) || "—"}</dd>
                        <dt className="text-zinc-500">Fingerprint</dt>
                        <dd className="text-white font-mono font-bold break-all">{prompt.fingerprint}</dd>
                        <dt className="text-zinc-500">Thumbprint</dt>
                        <dd className="text-zinc-300 font-mono break-all">
                          {prompt.thumbprint} <span className="text-zinc-600 font-sans">(SHA-1, as Windows shows it)</span>
                        </dd>
                        {prompt.priorFingerprints.length > 0 && (
                          <>
                            <dt className="text-zinc-500">Trusted before</dt>
                            <dd className="text-zinc-400 font-mono break-all">{prompt.priorFingerprints.join(", ")}</dd>
                          </>
                        )}
                      </dl>
                      <p className="mt-3 text-[11px] text-zinc-500 leading-relaxed">
                        To check it on the server: Certificates (Local Computer) › Remote Desktop, or{" "}
                        <span className="font-mono text-zinc-400">Get-ChildItem 'Cert:\LocalMachine\Remote Desktop'</span> in PowerShell, shows the thumbprint.
                      </p>
                      <div className="flex gap-3 mt-4">
                        <button
                          onClick={() => answerCertificate(true)}
                          className={`px-5 py-2 font-bold text-xs uppercase tracking-wider rounded-lg transition-colors flex items-center gap-2 ${
                            prompt.mismatch ? "bg-red-500 text-white hover:bg-red-400" : "bg-amber-500 text-black hover:bg-amber-400"
                          }`}
                        >
                          <Check size={14} /> {prompt.mismatch ? "Accept new certificate" : "Accept & save"}
                        </button>
                        <button
                          onClick={() => answerCertificate(false)}
                          className="px-5 py-2 bg-white/5 text-zinc-300 font-bold text-xs uppercase tracking-wider rounded-lg hover:bg-white/10 transition-colors flex items-center gap-2"
                        >
                          <X size={14} /> {prompt.mismatch ? "Abort" : "Reject"}
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {phase === "ended" && ended && !askingPassword && (
                <div className={`p-4 rounded-xl border ${ended.code === EndKind.Closed || ended.code === EndKind.ByServer ? "border-white/10 bg-white/[0.03]" : "border-rose-500/30 bg-rose-500/5"}`}>
                  <p className={`text-[12.5px] leading-relaxed ${ended.code === EndKind.Closed || ended.code === EndKind.ByServer ? "text-zinc-300" : "text-rose-300"}`}>
                    {ended.text}
                  </p>
                  {retry && (
                    <p className="mt-2 text-[12px] text-amber-300">
                      Connecting again in {Math.max(0, Math.ceil((retry.at - now) / 1000))} s{retry.attempt > 1 ? ` (attempt ${retry.attempt})` : ""}…
                    </p>
                  )}
                  <div className="mt-3 flex gap-2">
                    <button
                      onClick={() => (retry ? connect(undefined, true) : connect())}
                      className="px-4 py-2 bg-primary/15 text-primary border border-primary/30 font-bold text-xs uppercase tracking-wider rounded-lg hover:bg-primary/25 transition-colors flex items-center gap-2"
                    >
                      <RotateCw size={13} /> {retry ? "Reconnect now" : "Reconnect"}
                    </button>
                    {retry && (
                      <button onClick={stopRetrying} className="px-4 py-2 bg-white/5 text-zinc-300 border border-white/10 font-bold text-xs uppercase tracking-wider rounded-lg hover:bg-white/10 transition-colors">
                        Stop
                      </button>
                    )}
                    <button onClick={onClose} className="px-4 py-2 bg-white/5 text-zinc-300 border border-white/10 font-bold text-xs uppercase tracking-wider rounded-lg hover:bg-white/10 transition-colors flex items-center gap-2">
                      <X size={13} /> Close tab
                    </button>
                  </div>
                </div>
              )}

              {askingPassword && ended && (
                <div className="p-4 rounded-xl border border-primary/30 bg-primary/5">
                  <div className="flex items-start gap-3">
                    <KeyRound className="text-primary mt-1 shrink-0" size={18} />
                    <div className="flex-1 min-w-0 space-y-3">
                      <p className={`text-[12.5px] leading-relaxed ${ended.code === EndKind.AuthFailed ? "text-rose-300" : "text-zinc-300"}`}>{ended.text}</p>
                      <PasswordField
                        value={password}
                        onChange={setPassword}
                        autoFocus
                        placeholder="Password"
                        onKeyDown={(e: React.KeyboardEvent) => e.key === "Enter" && submitPassword()}
                        className="w-full h-9 bg-[#1a1a1e] rounded-lg px-3 text-[12px] text-white border border-white/10 outline-none focus:border-primary/50 transition-all shadow-inner"
                      />
                      <p className="text-[10.5px] text-zinc-500">Kept for this tab only, to connect again if the network drops. To save it, edit the server.</p>
                      <div className="flex gap-2">
                        <button
                          onClick={submitPassword}
                          disabled={!password}
                          className="px-4 py-2 bg-primary text-black font-bold text-xs uppercase tracking-wider rounded-lg hover:brightness-110 transition-all disabled:opacity-40"
                        >
                          Connect
                        </button>
                        <button onClick={onClose} className="px-4 py-2 bg-white/5 text-zinc-300 border border-white/10 font-bold text-xs uppercase tracking-wider rounded-lg hover:bg-white/10 transition-colors flex items-center gap-2">
                          <X size={13} /> Close tab
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default RdpView;
