import test from "node:test";
import assert from "node:assert/strict";
import { enterFullscreen, leaveFullscreen } from "./fullscreen.mjs";

// A window that records what it is asked, as Tauri's would do it.
function fakeWindow(maximized) {
  const calls = [];
  const win = {
    maximized,
    async isMaximized() {
      calls.push("isMaximized");
      return win.maximized;
    },
    async toggleMaximize() {
      calls.push("toggleMaximize");
      win.maximized = !win.maximized;
    },
    async setFullscreen(on) {
      calls.push(`setFullscreen(${on})`);
    },
  };
  return { win, calls };
}

test("Windows, maximized: restored before full screen, maximized again after", async () => {
  const { win, calls } = fakeWindow(true);
  const remaximize = await enterFullscreen(win, true);
  assert.equal(remaximize, true);
  assert.deepEqual(calls, ["isMaximized", "toggleMaximize", "setFullscreen(true)"], "never full screen while still maximized");
  assert.equal(win.maximized, false);
  calls.length = 0;
  await leaveFullscreen(win, remaximize);
  assert.deepEqual(calls, ["setFullscreen(false)", "isMaximized", "toggleMaximize"]);
  assert.equal(win.maximized, true, "back as it was");
});

test("Windows, not maximized: nothing but full screen, and nothing to give back", async () => {
  const { win, calls } = fakeWindow(false);
  const remaximize = await enterFullscreen(win, true);
  assert.equal(remaximize, false);
  assert.deepEqual(calls, ["isMaximized", "setFullscreen(true)"]);
  calls.length = 0;
  await leaveFullscreen(win, remaximize);
  assert.deepEqual(calls, ["setFullscreen(false)"]);
  assert.equal(win.maximized, false);
});

test("other systems: the maximized state is left alone", async () => {
  const { win, calls } = fakeWindow(true);
  const remaximize = await enterFullscreen(win, false);
  assert.equal(remaximize, false);
  assert.deepEqual(calls, ["setFullscreen(true)"]);
  calls.length = 0;
  await leaveFullscreen(win, remaximize);
  assert.deepEqual(calls, ["setFullscreen(false)"]);
});

test("a window maximized again meanwhile is not toggled back to normal", async () => {
  const { win, calls } = fakeWindow(true);
  const remaximize = await enterFullscreen(win, true);
  win.maximized = true;
  calls.length = 0;
  await leaveFullscreen(win, remaximize);
  assert.deepEqual(calls, ["setFullscreen(false)", "isMaximized"]);
  assert.equal(win.maximized, true);
});
