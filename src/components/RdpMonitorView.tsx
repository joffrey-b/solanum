import { useCallback, useEffect, useRef, useState } from "react";
import { Channel, invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Maximize2, Minimize2 } from "lucide-react";
import { EndKind, fitDesktop, parseRdpMessage, toArrayBuffer, toDesktop } from "../util/rdpWire";
import { scancodeOf } from "../util/rdpKeys";

// One monitor of an RDP session beside its tab, in a window of its own
// (label rdp-monitor-*, opened by rdp_open_monitors, with a capability of its
// own: only this monitor's commands, which Rust accepts only from this
// window, and full screen). It attaches its channel, draws its part of the
// desktop (the session cuts it out: rectangles arrive in this monitor's
// coordinates), sends the pointer in the desktop's coordinates (its monitor's
// origin added) and the keys, and says its size: the server's layout follows
// it. It cannot close itself, nor hear its own closing (no event permission:
// events are app-wide): Rust takes its monitor out of the layout when the
// window goes, and closes it on Disconnect, a closed tab or a lock. After any
// other end it waits, attaching again until the tab has connected again.

type Input =
  | { t: "move"; x: number; y: number }
  | { t: "button"; button: number; down: boolean }
  | { t: "wheel"; vertical: boolean; units: number }
  | { t: "key"; code: number; down: boolean }
  | { t: "releaseAll" };

const ATTACH_RETRY_MS = 3000;
const currentScreenScale = () => Math.round((window.devicePixelRatio || 1) * 100);

export default function RdpMonitorView({ sessionId, monitor }: { sessionId: string; monitor: number }) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const desktopRef = useRef<{ w: number; h: number; scale: number; x: number; y: number } | null>(null);
  const [desktop, setDesktop] = useState<{ w: number; h: number; scale: number } | null>(null);
  const [shown, setShown] = useState<{ width: number; height: number } | null>(null);
  const [cursor, setCursor] = useState("default");
  const [waiting, setWaiting] = useState<string | null>("Connecting…");
  const [fullscreen, setFullscreen] = useState(false);
  const attempt = useRef(0);
  const retry = useRef<number | undefined>(undefined);

  const send = useCallback((...events: Input[]) => {
    invoke("rdp_input", { sessionId, events, monitor }).catch(() => {});
  }, [sessionId, monitor]);

  const onMessage = useCallback((buf: ArrayBuffer) => {
    const m = parseRdpMessage(buf);
    switch (m.kind) {
      case "rects": {
        const ctx = ctxRef.current;
        if (ctx) {
          for (const r of m.rects) ctx.putImageData(new ImageData(new Uint8ClampedArray(buf, r.offset, r.w * r.h * 4), r.w, r.h), r.x, r.y);
        }
        invoke("rdp_ack", { sessionId, bytes: buf.byteLength, monitor }).catch(() => {});
        break;
      }
      case "desktop": {
        const canvas = canvasRef.current;
        if (canvas) {
          canvas.width = m.width;
          canvas.height = m.height;
          ctxRef.current = canvas.getContext("2d", { alpha: false });
        }
        desktopRef.current = { w: m.width, h: m.height, scale: m.scale, x: m.x, y: m.y };
        setDesktop({ w: m.width, h: m.height, scale: m.scale });
        setWaiting(null);
        break;
      }
      case "pointer": {
        const c = document.createElement("canvas");
        c.width = m.width;
        c.height = m.height;
        c.getContext("2d")?.putImageData(new ImageData(new Uint8ClampedArray(buf, m.offset, m.width * m.height * 4), m.width, m.height), 0, 0);
        setCursor(`url("${c.toDataURL("image/png")}") ${Math.min(m.hotX, m.width - 1)} ${Math.min(m.hotY, m.height - 1)}, default`);
        break;
      }
      case "pointerDefault":
        setCursor("default");
        break;
      case "pointerHidden":
        setCursor("none");
        break;
      case "ended":
        // Disconnected, the tab closed or the profile locked: Rust closes
        // this window. Any other end, or a session replaced by a new
        // connect of its tab: wait for it, and attach again.
        setWaiting(m.code === EndKind.Closed ? "The session has ended." : "Waiting for the session to connect again…");
        window.clearTimeout(retry.current);
        retry.current = window.setTimeout(() => attachRef.current(), ATTACH_RETRY_MS);
        break;
      default:
        break;
    }
  }, [sessionId, monitor]);

  // Attaches a new channel; on refusal (the tab not connected yet) tries again.
  const attachRef = useRef<() => void>(() => {});
  attachRef.current = () => {
    const mine = ++attempt.current;
    const frames = new Channel<ArrayBuffer | number[]>();
    frames.onmessage = (message) => {
      if (attempt.current === mine) onMessage(toArrayBuffer(message));
    };
    invoke("rdp_monitor_attach", { sessionId, monitor, frames }).catch(() => {
      if (attempt.current !== mine) return;
      retry.current = window.setTimeout(() => attachRef.current(), ATTACH_RETRY_MS);
    });
  };

  useEffect(() => {
    document.title = `Monitor ${monitor + 1}`;
    attachRef.current();
    return () => {
      attempt.current += 1;
      window.clearTimeout(retry.current);
    };
  }, [sessionId, monitor]);

  // Shown scaled down to fit; the monitor follows the window's size.
  const resizeTimer = useRef<number | undefined>(undefined);
  useEffect(() => {
    const wrap = wrapRef.current;
    if (!wrap) return;
    const update = () => {
      const d = desktopRef.current;
      setShown(d ? fitDesktop((d.w * 100) / d.scale, (d.h * 100) / d.scale, wrap.clientWidth, wrap.clientHeight) : null);
      window.clearTimeout(resizeTimer.current);
      resizeTimer.current = window.setTimeout(() => {
        const width = Math.floor(wrap.clientWidth);
        const height = Math.floor(wrap.clientHeight);
        if (width < 1 || height < 1) return;
        invoke("rdp_resize", { sessionId, width, height, scale: currentScreenScale(), monitor }).catch(() => {});
      }, 500);
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(wrap);
    return () => {
      observer.disconnect();
      window.clearTimeout(resizeTimer.current);
    };
  }, [desktop, sessionId, monitor]);

  const position = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const d = desktopRef.current;
    const r = e.currentTarget.getBoundingClientRect();
    if (!d) return { x: 0, y: 0 };
    const p = toDesktop(e.clientX - r.left, e.clientY - r.top, r.width, r.height, d.w, d.h);
    return { x: p.x + d.x, y: p.y + d.y };
  };
  const pendingMove = useRef<{ x: number; y: number } | null>(null);
  const moveScheduled = useRef(false);
  const flushMove = () => {
    moveScheduled.current = false;
    if (pendingMove.current) send({ t: "move", ...pendingMove.current });
    pendingMove.current = null;
  };
  const wheelRest = useRef({ v: 0, h: 0 });

  const toggleFullscreen = async () => {
    const next = !fullscreen;
    setFullscreen(next);
    await getCurrentWindow().setFullscreen(next).catch(() => {});
    canvasRef.current?.focus();
  };

  return (
    <div ref={wrapRef} className="fixed inset-0 flex items-center justify-center bg-black overflow-hidden group">
      <canvas
        ref={canvasRef}
        tabIndex={0}
        aria-label={`Remote desktop, monitor ${monitor + 1}`}
        className="outline-none"
        style={{ cursor, width: shown ? `${shown.width}px` : undefined, height: shown ? `${shown.height}px` : undefined, visibility: desktop ? "visible" : "hidden" }}
        onMouseMove={(e) => {
          pendingMove.current = position(e);
          if (!moveScheduled.current) {
            moveScheduled.current = true;
            requestAnimationFrame(flushMove);
          }
        }}
        onMouseDown={(e) => {
          e.preventDefault();
          e.currentTarget.focus();
          send({ t: "move", ...position(e) }, { t: "button", button: e.button, down: true });
        }}
        onMouseUp={(e) => {
          e.preventDefault();
          send({ t: "move", ...position(e) }, { t: "button", button: e.button, down: false });
        }}
        onContextMenu={(e) => e.preventDefault()}
        onWheel={(e) => {
          const perNotch = e.deltaMode === 1 ? 3 : e.deltaMode === 2 ? 1 : 100;
          const rest = wheelRest.current;
          rest.v += (-e.deltaY / perNotch) * 120;
          rest.h += (e.deltaX / perNotch) * 120;
          const events: Input[] = [];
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
        }}
        onKeyDown={(e) => {
          if (e.code === "Enter" && e.ctrlKey && e.altKey) {
            e.preventDefault();
            if (!e.repeat) void toggleFullscreen();
            return;
          }
          const code = scancodeOf(e.code);
          if (code === undefined) return;
          e.preventDefault();
          send({ t: "key", code, down: true });
        }}
        onKeyUp={(e) => {
          const code = scancodeOf(e.code);
          if (code === undefined) return;
          e.preventDefault();
          send({ t: "key", code, down: false });
        }}
        onBlur={() => send({ t: "releaseAll" })}
      />
      {waiting && <div className="absolute inset-0 flex items-center justify-center text-[13px] text-zinc-400">{waiting}</div>}
      <button
        onClick={() => void toggleFullscreen()}
        title={fullscreen ? "Leave full screen (Ctrl+Alt+Enter)" : "Full screen (Ctrl+Alt+Enter)"}
        className="absolute top-2 right-2 h-7 px-2 flex items-center gap-1 rounded text-[11px] font-bold uppercase tracking-wider text-zinc-300 border border-white/10 bg-[#111114]/90 opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity"
      >
        {fullscreen ? <Minimize2 size={12} /> : <Maximize2 size={12} />} {fullscreen ? "Exit full screen" : "Full screen"}
      </button>
    </div>
  );
}
