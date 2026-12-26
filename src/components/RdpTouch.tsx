import { useCallback, useEffect, useLayoutEffect, useRef, useState, type FocusEvent, type KeyboardEvent, type PointerEvent as ReactPointerEvent, type RefObject } from "react";
import { ChevronDown, ChevronUp, Command, Expand, Keyboard, Maximize2, Minimize2, Monitor, MoreHorizontal, Mouse, Pointer, Unplug } from "lucide-react";
import { ALT, CTRL, DELETE, LEFT, RIGHT, SHIFT, TAB, WINDOWS, scancodeOf, type KeyEvent } from "../util/rdpKeys";
import { Gestures, Notches, type Action, type PointingMode } from "../util/rdpGestures";
import { MODIFIERS, type Modifier, type ModifierStates, type Modifiers } from "../util/rdpModifiers";
import { TEXT_SIZES, type TextSize } from "../util/rdpPhone";
import { FILLER, batches, keysFor, packets, typed, worn } from "../util/rdpText";
import { WHOLE, clamped, fitted, following, inside, overflows, pannedBy, toBox, toDesktopPoint, zoomedAt, type Point, type Size, type View } from "../util/rdpViewport";

// A remote desktop under fingers (Android only): RdpView keeps the session and
// the canvas, this keeps where the canvas is in its box (zoomed, panned), the
// pointer drawn over it, what fingers mean, the phone's keyboard, the bar of
// keys it lacks, and the controls behind a small handle.
//
// A finger and a stylus are this component's; a mouse and a real keyboard
// plugged into the phone go to RdpView's own handlers, as on a computer. The
// deciding is in tested modules (rdpGestures, rdpViewport, rdpText,
// rdpModifiers); the view and the pointer live in refs and are put on the page
// directly, because a finger moves them many times a second.

/** The pointer as the server last sent it. */
export type PointerShape = "default" | "hidden" | { url: string; w: number; h: number; hotX: number; hotY: number };

export type TouchInput =
  | { t: "move"; x: number; y: number }
  | { t: "button"; button: number; down: boolean }
  | { t: "wheel"; vertical: boolean; units: number }
  | { t: "text"; text: string }
  | KeyEvent;

interface Props {
  serverName: string;
  canvas: RefObject<HTMLCanvasElement>;
  /** What holds the canvas and this component. */
  box: RefObject<HTMLDivElement>;
  /** The hidden field the phone's keyboard types into (made here; RdpView
   * asks whether it has the focus). */
  field: RefObject<HTMLInputElement>;
  modifiers: Modifiers;
  /** The desktop, in the server's pixels. */
  desktop: Size;
  pointer: PointerShape;
  /** Whether the server takes characters, and the layout it goes by. */
  unicode: boolean;
  layout: number;
  /** Whether the tab is shown. */
  shown: boolean;
  fullscreen: boolean;
  /** The desktop's text size, or null for a server with a fixed size. */
  textSize: TextSize | null;
  send: (...events: TouchInput[]) => void;
  /** The pointer went here; only the newest place of a frame is sent. */
  moveTo: (x: number, y: number) => void;
  /** A key of a real keyboard, typed while the field has the focus. */
  onKey: (e: KeyboardEvent<HTMLElement>, down: boolean) => void;
  onFocus: () => void;
  onBlur: (e: FocusEvent<HTMLElement>) => void;
  /** Something was done in the desktop. */
  onUse: () => void;
  onTextSize: (size: TextSize) => void;
  onFullscreen: () => void;
  onDisconnect: () => void;
  onNotice: (text: string) => void;
}

const POINTING_KEY = "solanum-rdp-pointing";
/** What the page must have lost in height for a keyboard to be open. */
const KEYBOARD_AT_LEAST = 120;
/** The smallest a server's pointer image is drawn (CSS pixels): a whole
 * desktop on an upright phone is shown at a sixth of its size. */
const POINTER_AT_LEAST = 26;

const DEFAULT_POINTER = {
  url:
    "data:image/svg+xml," +
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" width="22" height="28" viewBox="0 0 22 28"><path d="M2 2v20l5-4.6L10.3 25l3.6-1.6-3.3-7.4H18z" fill="#fff" stroke="#000" stroke-width="1.6" stroke-linejoin="round"/></svg>',
    ),
  w: 22,
  h: 28,
  hotX: 2,
  hotY: 2,
};

const key = (name: string) => scancodeOf(name) as number;
const ENTER = key("Enter");
const BACKSPACE = key("Backspace");
// Keys a phone's keyboard may send by name only, without a physical key.
const NAMED = ["Enter", "Tab", "Escape", "Delete", "Insert", "Home", "End", "PageUp", "PageDown", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"];

const savedMode = (): PointingMode => {
  try {
    return localStorage.getItem(POINTING_KEY) === "touch" ? "touch" : "touchpad";
  } catch {
    return "touchpad";
  }
};

const RdpTouch = (props: Props) => {
  const { serverName, canvas, box, field, modifiers, desktop, pointer, unicode, layout, shown, fullscreen, textSize } = props;
  // The newest props, for listeners and timers that outlive a render.
  const latest = useRef(props);
  latest.current = props;

  const [mode, setMode] = useState<PointingMode>(savedMode);
  const [panel, setPanel] = useState(false);
  const [keysOpen, setKeysOpen] = useState(false);
  const [row, setRow] = useState<"f" | "more" | null>(null);
  const [keyboard, setKeyboard] = useState(false);
  const [modifierStates, setModifierStates] = useState<ModifierStates>(() => modifiers.state);
  const [zoomed, setZoomed] = useState(false);
  const [mouse, setMouse] = useState(false);

  // ---- Where the desktop is ------------------------------------------------
  const view = useRef<View>(WHOLE);
  const base = useRef<Size>({ w: 0, h: 0 });
  const room = useRef<Size>({ w: 0, h: 0 });
  const at = useRef<Point>({ x: 0, y: 0 });
  const pointerRef = useRef<HTMLImageElement>(null);
  const holdRef = useRef<HTMLDivElement>(null);
  const barRef = useRef<HTMLDivElement>(null);
  // The page's height without a keyboard, for each width (the phone turned).
  const tallest = useRef(new Map<number, number>());

  const keyboardHeight = () => {
    const most = Math.max(tallest.current.get(window.innerWidth) ?? 0, window.innerHeight);
    tallest.current.set(window.innerWidth, most);
    const lost = most - window.innerHeight;
    return lost > KEYBOARD_AT_LEAST ? lost : 0;
  };

  /** Puts the view and the pointer on the page. */
  const draw = useCallback(() => {
    const c = canvas.current;
    const p = pointerRef.current;
    const v = view.current;
    const ratio = window.devicePixelRatio || 1;
    // On the screen's own pixels: half a pixel off would blur everything.
    const whole = (n: number) => Math.round(n * ratio) / ratio;
    if (c) {
      c.style.width = `${base.current.w}px`;
      c.style.height = `${base.current.h}px`;
      c.style.transform = `translate(${whole(v.x)}px, ${whole(v.y)}px) scale(${v.zoom})`;
    }
    if (p) {
      const { desktop: d, pointer: shape } = latest.current;
      const image = typeof shape === "string" ? DEFAULT_POINTER : shape;
      const scale = d.w > 0 ? (base.current.w * v.zoom) / d.w : 1;
      const size = typeof shape === "string" ? 1 : Math.max(scale, POINTER_AT_LEAST / Math.max(image.w, image.h, 1));
      const place = toBox(v, at.current, d, base.current);
      p.style.width = `${image.w * size}px`;
      p.style.height = `${image.h * size}px`;
      p.style.transform = `translate(${place.x - image.hotX * size}px, ${place.y - image.hotY * size}px)`;
    }
    setZoomed(v.zoom > 1.01);
  }, [canvas]);

  /** Measures the box again. An open keyboard, or the bar of keys, covers part
   * of the desktop instead of making it smaller; the pointer stays in sight. */
  const place = useCallback(() => {
    const b = box.current;
    if (!b) return;
    const lost = keyboardHeight();
    const bar = barRef.current?.offsetHeight ?? 0;
    setKeyboard(lost > 0 && document.activeElement === field.current);
    room.current = { w: b.clientWidth, h: Math.max(1, b.clientHeight - bar) };
    const d = latest.current.desktop;
    base.current = fitted(d, { w: b.clientWidth, h: b.clientHeight + lost }, window.devicePixelRatio || 1);
    view.current = clamped(view.current, base.current, room.current);
    if (lost > 0 || bar > 0) view.current = following(view.current, at.current, d, base.current, room.current);
    draw();
  }, [box, field, draw]);

  // Another desktop (another text size): shown whole, the pointer in its middle.
  useLayoutEffect(() => {
    view.current = WHOLE;
    at.current = { x: desktop.w / 2, y: desktop.h / 2 };
    place();
  }, [desktop.w, desktop.h, place]);
  useLayoutEffect(draw, [draw, pointer, mouse]);
  useEffect(() => {
    const observer = new ResizeObserver(place);
    if (box.current) observer.observe(box.current);
    window.addEventListener("resize", place);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", place);
    };
  }, [box, place]);
  const barShown = keyboard || keysOpen;
  useLayoutEffect(place, [place, barShown, row]);

  // ---- Fingers ---------------------------------------------------------------
  const [gestures] = useState(() => new Gestures(mode, () => overflows(view.current, base.current, room.current)));
  const [notches] = useState(() => new Notches());
  gestures.mode = mode;
  const wake = useRef<number | undefined>(undefined);

  const showModifiers = useCallback(() => {
    setModifierStates((old) => {
      const now = modifiers.state;
      return MODIFIERS.every((m) => old[m.id] === now[m.id]) ? old : now;
    });
  }, [modifiers]);

  const submit = useCallback((events: TouchInput[]) => {
    if (events.length === 0) return;
    for (const p of packets(events)) latest.current.send(...p);
    latest.current.onUse();
    showModifiers();
  }, [showModifiers]);

  const run = useCallback((actions: Action[]) => {
    if (actions.length === 0) return;
    const d = latest.current.desktop;
    const out: TouchInput[] = [];
    const here = (): TouchInput => ({ t: "move", x: Math.round(at.current.x), y: Math.round(at.current.y) });
    let moved = false;
    let follow = false;
    for (const x of actions) {
      switch (x.a) {
        case "moveBy": {
          const scale = d.w > 0 ? (base.current.w * view.current.zoom) / d.w : 1;
          at.current = inside({ x: at.current.x + x.dx / scale, y: at.current.y + x.dy / scale }, d);
          moved = follow = true;
          break;
        }
        case "moveTo":
          at.current = toDesktopPoint(view.current, x, d, base.current);
          moved = true;
          break;
        case "button":
          // Always where the pointer is drawn, whatever the server's last word.
          out.push(here());
          moved = false;
          if (x.down) out.push(...modifiers.press(), { t: "button", button: x.button, down: true });
          else out.push({ t: "button", button: x.button, down: false }, ...modifiers.used());
          break;
        case "scroll": {
          const n = notches.add(x.dx, x.dy);
          if (n.vertical === 0 && n.horizontal === 0) break;
          out.push(here(), ...modifiers.press(true));
          moved = false;
          for (const [count, vertical] of [[n.vertical, true], [n.horizontal, false]] as const) {
            for (let i = 0; i < Math.abs(count); i++) out.push({ t: "wheel", vertical, units: 120 * Math.sign(count) });
          }
          break;
        }
        case "pan":
          view.current = pannedBy(view.current, x.dx, x.dy, base.current, room.current);
          break;
        case "zoom":
          view.current = zoomedAt(view.current, x.factor, x, base.current, room.current);
          break;
      }
    }
    if (moved && out.length > 0) out.push(here());
    else if (moved) latest.current.moveTo(Math.round(at.current.x), Math.round(at.current.y));
    submit(out);
    if (follow) view.current = following(view.current, at.current, d, base.current, room.current);
    draw();
  }, [draw, modifiers, notches, submit]);

  // The ring that says a finger was held long enough.
  const finger = useRef<Point>({ x: 0, y: 0 });
  const showHold = useCallback(() => {
    const ring = holdRef.current;
    if (!ring) return;
    const p = gestures.mode === "touch" ? finger.current : toBox(view.current, at.current, latest.current.desktop, base.current);
    ring.style.opacity = gestures.holding ? "1" : "0";
    ring.style.transform = `translate(${p.x}px, ${p.y}px)`;
  }, [gestures]);

  useEffect(() => {
    const b = box.current;
    if (!b) return;
    const mine = (e: Event) => e.target === b || e.target === canvas.current;
    const spot = (e: PointerEvent): Point => {
      const r = b.getBoundingClientRect();
      return { x: e.clientX - r.left, y: e.clientY - r.top };
    };
    const after = () => {
      window.clearTimeout(wake.current);
      if (gestures.wake !== null) {
        wake.current = window.setTimeout(() => {
          run(gestures.tick(performance.now()));
          after();
        }, Math.max(0, gestures.wake - performance.now()) + 1);
      }
      showHold();
    };
    const down = (e: PointerEvent) => {
      if (!mine(e)) return;
      setPanel(false);
      if (e.pointerType === "mouse") {
        setMouse(true);
        return;
      }
      // No mouse events are made of this finger, and the keyboard's field
      // keeps the focus.
      e.preventDefault();
      setMouse(false);
      latest.current.onUse();
      if (document.activeElement !== field.current) canvas.current?.focus({ preventScroll: true });
      notches.reset();
      finger.current = spot(e);
      run(gestures.down(e.pointerId, finger.current.x, finger.current.y, e.timeStamp));
      after();
    };
    const move = (e: PointerEvent) => {
      // RdpView's canvas follows a mouse by itself, and a stylus held over the
      // glass (its mouse events; touching it, they are cancelled above): only
      // where it is now, and the pointer drawn there for the stylus.
      const mouse = e.pointerType === "mouse";
      if (mouse || (e.pointerType === "pen" && e.buttons === 0)) {
        if (!mine(e)) return;
        setMouse(mouse);
        at.current = toDesktopPoint(view.current, spot(e), latest.current.desktop, base.current);
        if (!mouse) draw();
        return;
      }
      finger.current = spot(e);
      run(gestures.move(e.pointerId, finger.current.x, finger.current.y, e.timeStamp));
      after();
    };
    const up = (e: PointerEvent) => {
      if (e.pointerType === "mouse") return;
      run(gestures.up(e.pointerId, e.timeStamp));
      after();
    };
    const cancel = (e: PointerEvent) => {
      if (e.pointerType === "mouse") return;
      run(gestures.cancel());
      after();
    };
    // A long press would select, or open the WebView's own menu.
    const menu = (e: Event) => {
      if (mine(e)) e.preventDefault();
    };
    // Nor is it a scroll of the page's: after a quick one the browser would
    // take the next tap, on a button too, for stopping it, and send no click.
    const start = (e: TouchEvent) => {
      if (mine(e)) e.preventDefault();
    };
    b.addEventListener("touchstart", start, { passive: false });
    b.addEventListener("pointerdown", down, { passive: false });
    b.addEventListener("pointermove", move);
    b.addEventListener("pointerup", up);
    b.addEventListener("pointercancel", cancel);
    b.addEventListener("contextmenu", menu);
    return () => {
      b.removeEventListener("touchstart", start);
      b.removeEventListener("pointerdown", down);
      b.removeEventListener("pointermove", move);
      b.removeEventListener("pointerup", up);
      b.removeEventListener("pointercancel", cancel);
      b.removeEventListener("contextmenu", menu);
      window.clearTimeout(wake.current);
    };
  }, [box, canvas, draw, field, gestures, notches, run, showHold]);

  // The tab was hidden, or goes: nothing stays pressed. (Rust releases what a
  // hidden desktop still holds as well.)
  useEffect(() => {
    if (!shown) return;
    return () => {
      run(gestures.cancel());
      submit(modifiers.reset());
      showModifiers();
      field.current?.blur();
      setPanel(false);
    };
  }, [shown, field, gestures, modifiers, run, showModifiers, submit]);

  const choose = (next: PointingMode) => {
    setMode(next);
    try {
      localStorage.setItem(POINTING_KEY, next);
    } catch {
      /* not remembered, still applied */
    }
  };

  // ---- The phone's keyboard --------------------------------------------------
  const before = useRef(FILLER);
  const composing = useRef(false);

  const startOver = useCallback(() => {
    const f = field.current;
    if (!f) return;
    f.value = before.current = FILLER;
    f.setSelectionRange(FILLER.length, FILLER.length);
  }, [field]);

  // Once a password field, always one to Chromium, which then asks for a
  // keyboard that suggests nothing and learns nothing: what is typed here may
  // be a Windows password. As text again, it can be compared and corrected.
  useEffect(() => {
    const f = field.current;
    if (!f) return;
    f.type = "password";
    f.type = "text";
    startOver();
  }, [field, startOver]);

  const pressKeys = useCallback((...codes: number[]) => submit(modifiers.around(...codes)), [modifiers, submit]);

  const type = (backspaces: number, text: string) => {
    const out: TouchInput[] = [];
    for (let i = 0; i < backspaces; i++) out.push(...modifiers.around(BACKSPACE));
    let plain = "";
    let missed = "";
    const typePlain = () => {
      for (const part of batches(plain)) out.push({ t: "text", text: part });
      plain = "";
    };
    for (const c of text) {
      if (unicode && !modifiers.any) {
        plain += c;
        continue;
      }
      typePlain();
      // A shortcut is a key, never a character; so is everything typed to a
      // server that takes keys only.
      const keys = keysFor(c, layout, modifiers.shortcut);
      if (keys) out.push(...modifiers.around(...keys));
      else if (unicode && !modifiers.shortcut) {
        out.push({ t: "text", text: c }, ...modifiers.used());
      } else missed ||= c;
    }
    typePlain();
    submit(out);
    if (missed) latest.current.onNotice(modifiers.shortcut ? `No shortcut with “${missed}”: it has no key of its own on the server's keyboard layout.` : `The server does not take “${missed}” from a phone's keyboard.`);
  };

  const onInput = () => {
    const f = field.current;
    if (!f) return;
    const { backspaces, text } = typed(before.current, f.value);
    before.current = f.value;
    type(backspaces, text);
    if (!composing.current && worn(f.value)) startOver();
  };

  const onFieldKey = (e: KeyboardEvent<HTMLInputElement>, down: boolean) => {
    // A real keyboard names the physical key; one on the screen does not.
    if (scancodeOf(e.code) !== undefined) {
      props.onKey(e, down);
      return;
    }
    if (!NAMED.includes(e.key)) return;
    e.preventDefault();
    if (down) pressKeys(e.key === "Enter" ? ENTER : key(e.key));
  };

  const toggleKeyboard = () => {
    const f = field.current;
    if (!f) return;
    setPanel(false);
    // Through the canvas, so that the desktop stays in use; and Android shows
    // a keyboard the user put away only for a field that gets the focus.
    canvas.current?.focus({ preventScroll: true });
    if (!keyboard) f.focus({ preventScroll: true });
  };

  // ---- Buttons ---------------------------------------------------------------
  // None takes the focus: the keyboard would close.
  const keepFocus = { onMouseDown: (e: { preventDefault: () => void }) => e.preventDefault() };
  const look = "shrink-0 h-10 rounded-md text-[11px] font-bold border transition-colors flex items-center justify-center gap-1.5";
  const plainLook = `${look} bg-white/[0.05] text-zinc-300 border-white/10 active:bg-white/20`;
  const chosenLook = `${look} bg-primary/20 text-primary border-primary/50`;

  // Not a component: one made here would be a new one at every render, and a
  // key held down would let go.
  const keyButton = (label: string, codes: number[], { title, repeat }: { title?: string; repeat?: boolean } = {}) => (
    <RepeatButton key={label} label={label} title={title} repeat={repeat} className={`${plainLook} min-w-[44px] px-2.5 whitespace-nowrap`} onPress={() => pressKeys(...codes)} />
  );

  const tapModifier = (id: Modifier) => {
    submit(modifiers.tap(id));
    showModifiers();
  };

  return (
    <div className="absolute inset-0 z-20 pointer-events-none select-none">
      <img
        ref={pointerRef}
        alt=""
        aria-hidden
        draggable={false}
        src={typeof pointer === "string" ? DEFAULT_POINTER.url : pointer.url}
        className="absolute left-0 top-0 max-w-none"
        style={{ visibility: mouse || pointer === "hidden" ? "hidden" : "visible" }}
      />
      <div ref={holdRef} aria-hidden className="absolute left-0 top-0 opacity-0 transition-opacity duration-100">
        <div className="w-16 h-16 -ml-8 -mt-8 rounded-full border-2 border-primary/80 bg-primary/10" />
      </div>
      <input
        ref={field}
        aria-label={`Type on ${serverName}`}
        tabIndex={-1}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        enterKeyHint="enter"
        // In the page and never seen: a hidden field gets no keyboard.
        className="absolute left-0 top-0 w-px h-px p-0 border-0 opacity-0 text-[16px]"
        onInput={onInput}
        onCompositionStart={() => { composing.current = true; }}
        onCompositionEnd={() => { composing.current = false; if (worn(before.current)) startOver(); }}
        onSelect={(e) => {
          // Typed text goes to the end: the server's caret is not this one.
          const f = e.currentTarget;
          if (!composing.current && f.selectionStart !== f.value.length) f.setSelectionRange(f.value.length, f.value.length);
        }}
        onKeyDown={(e) => onFieldKey(e, true)}
        onKeyUp={(e) => onFieldKey(e, false)}
        onFocus={() => { startOver(); props.onFocus(); }}
        onBlur={props.onBlur}
      />

      {!panel && (
        <button
          type="button"
          {...keepFocus}
          onClick={() => setPanel(true)}
          aria-label="Remote desktop controls"
          title="Controls"
          className="pointer-events-auto absolute top-0 left-1/2 -translate-x-1/2 w-24 h-7 flex items-start justify-center"
        >
          <span className="w-14 h-4 rounded-b-lg bg-black/60 border border-t-0 border-white/20 flex items-center justify-center text-zinc-300">
            <ChevronDown size={12} />
          </span>
        </button>
      )}
      {panel && (
        <div
          role="toolbar"
          aria-label="Remote desktop controls"
          {...keepFocus}
          className="pointer-events-auto absolute top-0 left-1/2 -translate-x-1/2 w-[min(96%,480px)] max-h-full overflow-y-auto no-scrollbar rounded-b-xl border border-t-0 border-white/10 bg-[#111114]/95 shadow-2xl p-3 space-y-2.5"
        >
          <div className="flex items-center gap-2 text-[12px] font-bold text-zinc-200">
            <Monitor size={13} className="text-primary shrink-0" />
            <span className="truncate min-w-0 flex-1">
              {serverName} <span className="font-mono font-normal text-zinc-500">· {desktop.w} × {desktop.h}</span>
            </span>
            <button type="button" onClick={() => setPanel(false)} aria-label="Close the controls" title="Close" className={`${plainLook} w-10`}>
              <ChevronUp size={16} />
            </button>
          </div>
          <div className="grid grid-cols-2 gap-1.5" role="group" aria-label="Pointing">
            <button type="button" aria-pressed={mode === "touchpad"} onClick={() => choose("touchpad")} title="Your finger moves the pointer; tap to click" className={mode === "touchpad" ? chosenLook : plainLook}>
              <Mouse size={14} /> Touchpad
            </button>
            <button type="button" aria-pressed={mode === "touch"} onClick={() => choose("touch")} title="Tap where you want to click" className={mode === "touch" ? chosenLook : plainLook}>
              <Pointer size={14} /> Touch
            </button>
          </div>
          <p className="text-[11px] leading-snug text-zinc-500">
            {mode === "touchpad" ? "One finger moves the pointer, a tap clicks where it is." : "A tap clicks there; one finger scrolls, or moves the view when zoomed in."} Two fingers scroll or zoom. Hold for a right click, hold and move to drag.
          </p>
          <div className="grid grid-cols-2 gap-1.5">
            <button type="button" onClick={toggleKeyboard} className={keyboard ? chosenLook : plainLook}>
              <Keyboard size={14} /> Keyboard
            </button>
            <button type="button" aria-pressed={keysOpen} onClick={() => { setKeysOpen(!keysOpen); setPanel(false); }} className={keysOpen ? chosenLook : plainLook}>
              <Command size={14} /> Ctrl, Alt, F1…
            </button>
            <button type="button" onClick={() => { setPanel(false); props.onFullscreen(); }} className={plainLook}>
              {fullscreen ? <Minimize2 size={14} /> : <Maximize2 size={14} />} {fullscreen ? "Exit full screen" : "Full screen"}
            </button>
            <button type="button" onClick={props.onDisconnect} title="The session stays signed in on the server" className={plainLook}>
              <Unplug size={14} /> Disconnect
            </button>
            {zoomed && (
              <button type="button" onClick={() => { view.current = clamped(WHOLE, base.current, room.current); draw(); setPanel(false); }} className={`${plainLook} col-span-2`}>
                <Expand size={14} /> Show the whole desktop
              </button>
            )}
          </div>
          {textSize && (
            <div className="flex items-center gap-1.5" role="group" aria-label="Text size">
              <span className="text-[11px] text-zinc-500 w-16 shrink-0">Text size</span>
              {TEXT_SIZES.map((t) => (
                <button key={t.value} type="button" aria-pressed={t.value === textSize} onClick={() => props.onTextSize(t.value)} className={`${t.value === textSize ? chosenLook : plainLook} flex-1`}>
                  {t.label}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {barShown && (
        <div ref={barRef} {...keepFocus} className="pointer-events-auto absolute bottom-0 inset-x-0 bg-[#0c0c0e] border-t border-white/10">
          {row === "f" && (
            <div className="flex gap-1.5 px-2 pt-1.5 overflow-x-auto no-scrollbar">
              {Array.from({ length: 12 }, (_, i) => keyButton(`F${i + 1}`, [key(`F${i + 1}`)]))}
            </div>
          )}
          {row === "more" && (
            <div className="flex gap-1.5 px-2 pt-1.5 overflow-x-auto no-scrollbar">
              {keyButton("Ctrl+Alt+Del", [CTRL, ALT, DELETE])}
              {keyButton("Start", [WINDOWS], { title: "The Windows key" })}
              {keyButton("Alt+Tab", [ALT, TAB])}
              {keyButton("Task View", [WINDOWS, TAB], { title: "Win+Tab" })}
              {keyButton("Copy", [CTRL, ...(keysFor("c", layout) ?? [])], { title: "Ctrl+C" })}
              {keyButton("Paste", [CTRL, ...(keysFor("v", layout) ?? [])], { title: "Ctrl+V" })}
              {keyButton("Task Manager", [CTRL, SHIFT, key("Escape")], { title: "Ctrl+Shift+Esc" })}
              {keyButton("‹ Desktop", [CTRL, WINDOWS, LEFT], { title: "Ctrl+Win+Left" })}
              {keyButton("Desktop ›", [CTRL, WINDOWS, RIGHT], { title: "Ctrl+Win+Right" })}
            </div>
          )}
          <div className="flex items-center gap-1.5 px-2 py-1.5 overflow-x-auto no-scrollbar">
            {!keyboard && (
              <button type="button" onClick={toggleKeyboard} aria-label="Keyboard" title="Keyboard" className={`${plainLook} w-11`}>
                <Keyboard size={15} />
              </button>
            )}
            {MODIFIERS.map((m) => {
              const s = modifierStates[m.id];
              return (
                <button
                  key={m.id}
                  type="button"
                  aria-pressed={s !== "off"}
                  title={s === "locked" ? `${m.label} locked: tap to let go` : s === "armed" ? `${m.label} for the next key: tap to lock it` : `${m.label} for the next key`}
                  onClick={() => tapModifier(m.id)}
                  className={`${s === "off" ? plainLook : s === "armed" ? chosenLook : `${look} bg-amber-500/25 text-amber-200 border-amber-500/50`} min-w-[44px] px-2.5`}
                >
                  {m.label}
                </button>
              );
            })}
            {keyButton("Esc", [key("Escape")])}
            {keyButton("Tab", [TAB])}
            {keyButton("←", [LEFT], { title: "Left", repeat: true })}
            {keyButton("↑", [key("ArrowUp")], { title: "Up", repeat: true })}
            {keyButton("↓", [key("ArrowDown")], { title: "Down", repeat: true })}
            {keyButton("→", [RIGHT], { title: "Right", repeat: true })}
            <button type="button" aria-pressed={row === "f"} onClick={() => setRow(row === "f" ? null : "f")} title="F1 to F12" className={`${row === "f" ? chosenLook : plainLook} min-w-[44px] px-2.5`}>
              Fn
            </button>
            <button type="button" aria-pressed={row === "more"} onClick={() => setRow(row === "more" ? null : "more")} aria-label="Key combinations" title="Key combinations" className={`${row === "more" ? chosenLook : plainLook} w-11`}>
              <MoreHorizontal size={15} />
            </button>
            {keyButton("Del", [DELETE], { repeat: true })}
            {keyButton("Home", [key("Home")])}
            {keyButton("End", [key("End")])}
            {keyButton("PgUp", [key("PageUp")], { repeat: true })}
            {keyButton("PgDn", [key("PageDown")], { repeat: true })}
          </div>
        </div>
      )}
    </div>
  );
};

/** A key's button: once per tap, or again and again while it is held. A finger
 * that scrolls the bar instead is taken back by the browser (pointercancel),
 * and no click comes. */
const RepeatButton = ({ label, title, repeat, className, onPress }: { label: string; title?: string; repeat?: boolean; className: string; onPress: () => void }) => {
  const timer = useRef<number | undefined>(undefined);
  const repeated = useRef(false);
  const press = useRef(onPress);
  press.current = onPress;
  const stop = () => window.clearTimeout(timer.current);
  useEffect(() => stop, []);
  const start = (e: ReactPointerEvent) => {
    repeated.current = false;
    if (!repeat || e.button !== 0) return;
    const again = () => {
      repeated.current = true;
      press.current();
      timer.current = window.setTimeout(again, 70);
    };
    timer.current = window.setTimeout(again, 420);
  };
  return (
    <button
      type="button"
      title={title}
      aria-label={title && label.length === 1 ? title : undefined}
      className={className}
      onPointerDown={start}
      onPointerUp={stop}
      onPointerCancel={stop}
      onPointerLeave={stop}
      onContextMenu={(e) => e.preventDefault()}
      onClick={() => {
        if (!repeated.current) onPress();
        repeated.current = false;
      }}
    >
      {label}
    </button>
  );
};

export default RdpTouch;
