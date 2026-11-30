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
import { IS_WINDOWS } from "../util/platform";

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
  | KeyEvent
  | { t: "releaseAll" };

type Phase = "connecting" | "connected" | "ended";

/** The window's device pixel ratio, in percent (150 on a screen scaled 150 %). */
const currentScreenScale = () => Math.round((window.devicePixelRatio || 1) * 100);

const RIBBON_PINNED_KEY = "solanum-rdp-ribbon-pinned";
// The width (CSS pixels) below which the toolbar's key buttons go into a menu:
// all of them, the server's name and its desktop's size need about this much.
const COMPACT_BELOW = 1100;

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
  // A short notice over the desktop (files ready to paste, saved, refused).
  const [notice, setNotice] = useState<{ level: LogLevel; text: string } | null>(null);
  const noticeTimer = useRef<number | undefined>(undefined);
  // Files copied on the server, too many to fetch by themselves: "Save to…".
  const [filesOffer, setFilesOffer] = useState<{ count: number; total: number; offer: number } | null>(null);
  // Full screen: the window fills the screen and this tab fills the window; a
  // ribbon at the top centre, shown when pointed at, holds the controls.
  const [fullscreen, setFullscreen] = useState(false);
  const fullscreenRef = useRef(false);
  // The window was maximized before full screen (Windows: `enterFullscreen`).
  const remaximizeRef = useRef(false);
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
    if (events.length) invoke("rdp_input", { sessionId: session.id, events }).catch(() => {});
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

  const onMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (phase !== "connected") return;
    pendingMove.current = position(e);
    if (!moveScheduled.current) {
      moveScheduled.current = true;
      requestAnimationFrame(flush);
    }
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

  const onKey = (e: React.KeyboardEvent<HTMLCanvasElement>, down: boolean) => {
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
      setNotice({ level: "warn", text: String(e).replace(/^\[[A-Z]+\] [A-Z_]+: /, "") });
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
    invoke("rdp_clipboard", { sessionId: session.id, active: inUse }).catch(() => {});
  }, [session.id]);
  const canvasInUse = () => document.activeElement === canvasRef.current && document.hasFocus();

  useEffect(() => {
    const onWindowFocus = () => {
      if (document.activeElement === canvasRef.current) syncClipboard(true);
    };
    const onWindowBlur = () => syncClipboard(false);
    window.addEventListener("focus", onWindowFocus);
    window.addEventListener("blur", onWindowBlur);
    return () => {
      window.removeEventListener("focus", onWindowFocus);
      window.removeEventListener("blur", onWindowBlur);
    };
  }, [syncClipboard]);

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
    setCursor(`url("${c.toDataURL("image/png")}") ${Math.min(hotX, width - 1)} ${Math.min(hotY, height - 1)}, default`);
  };

  const onMessage = useCallback((buf: ArrayBuffer) => {
    const m = parseRdpMessage(buf);
    switch (m.kind) {
      case "rects": {
        const ctx = ctxRef.current;
        if (ctx) {
          for (const r of m.rects) {
            ctx.putImageData(new ImageData(new Uint8ClampedArray(buf, r.offset, r.w * r.h * 4), r.w, r.h), r.x, r.y);
          }
        }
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
        if (!monitorsOpened.current && (session.rdp?.monitors ?? 1) > 1) {
          monitorsOpened.current = true;
          openMonitors();
        }
        setDesktop({ w: m.width, h: m.height, scale: m.scale });
        setPrompt(null);
        setPhase("connected");
        requestAnimationFrame(() => {
          canvasRef.current?.focus();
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
        break;
      case "pointerHidden":
        setCursor("none");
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
        setNotice({ level: m.level, text: m.text });
        window.clearTimeout(noticeTimer.current);
        noticeTimer.current = window.setTimeout(() => setNotice(null), 6000);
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
    const wrap = wrapRef.current;
    const width = Math.max(1, Math.floor(wrap?.clientWidth ?? 1024));
    const height = Math.max(1, Math.floor(wrap?.clientHeight ?? 768));
    const frames = new Channel<ArrayBuffer | number[]>();
    frames.onmessage = (message) => {
      if (attempt.current === mine) onMessage(toArrayBuffer(message));
    };
    invoke("rdp_connect", { sessionId: session.id, serverId: session.serverId, width, height, scale: currentScreenScale(), password: password || null, frames })
      .catch((e) => {
        if (attempt.current !== mine) return;
        setEnded({ code: EndKind.Failed, text: String(e).replace(/^\[[A-Z]+\] [A-Z_]+: /, "") });
        setPhase("ended");
      });
  }, [session.id, session.serverId, onMessage]);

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
  const phaseRef = useRef<Phase>("connecting");
  phaseRef.current = phase;
  useEffect(() => {
    const wrap = wrapRef.current;
    if (!wrap) return;
    const update = () => {
      const d = desktopRef.current;
      setShown(d ? fitDesktop((d.w * 100) / d.scale, (d.h * 100) / d.scale, wrap.clientWidth, wrap.clientHeight) : null);
      if (!fits) return;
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
    requestAnimationFrame(() => canvasRef.current?.focus());
  };
  const toggleFullscreen = () => setWindowFullscreen(!fullscreenRef.current);

  // Leaving full screen when the session ends or the tab goes.
  useEffect(() => {
    if (phase === "ended" && fullscreenRef.current) void setWindowFullscreen(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);
  useEffect(() => () => {
    window.clearTimeout(ribbonTimer.current);
    window.clearTimeout(retryTimer.current);
    window.clearTimeout(noticeTimer.current);
    stopAudio();
    if (fullscreenRef.current) leaveFullscreen(getCurrentWindow(), remaximizeRef.current).catch(() => {});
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

  const controls = (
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
      {fullscreen && phase === "connected" && (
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

      <div ref={wrapRef} className="relative flex-1 min-h-0 flex items-center justify-center overflow-hidden bg-black">
        {phase === "connected" && (notice || filesOffer) && (
          <div className="absolute bottom-3 left-1/2 -translate-x-1/2 z-20 w-max max-w-[92%] space-y-2">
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
                      setNotice({ level: "warn", text: String(e).replace(/^\[[A-Z]+\] [A-Z_]+: /, "") });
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
          className={`outline-none ${phase === "connected" ? "" : "opacity-30"}`}
          style={{
            cursor: phase === "connected" ? cursor : "default",
            width: shown ? `${shown.width}px` : undefined,
            height: shown ? `${shown.height}px` : undefined,
            visibility: desktop ? "visible" : "hidden",
          }}
          onMouseMove={onMouseMove}
          onMouseDown={(e) => onMouseButton(e, true)}
          onMouseUp={(e) => onMouseButton(e, false)}
          onContextMenu={(e) => e.preventDefault()}
          onWheel={onWheel}
          onKeyDown={(e) => onKey(e, true)}
          onKeyUp={(e) => onKey(e, false)}
          onFocus={() => syncClipboard(document.hasFocus())}
          onBlur={() => {
            syncClipboard(false);
            if (phase === "connected") send({ t: "releaseAll" });
          }}
        />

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
