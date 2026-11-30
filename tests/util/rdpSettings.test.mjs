import test from "node:test";
import assert from "node:assert/strict";
import {
  defaultRdp, rdpProblem, isRdpServer, isNotSsh, rdpFromServer, rdpSizeLabel, rdpCardLabel, driveProblem,
  RDP_PORT, MIN_SIZE, MAX_SIZE, COMMON_SIZES, PERFORMANCES, MAX_DRIVE_PATH, KEYBOARD_LAYOUTS,
} from "./rdpSettings.mjs";

test("a new RDP server fits the tab and requires NLA", () => {
  assert.deepEqual(defaultRdp(), {
    width: 0, height: 0, nla: true, clipboard: true, performance: "balanced", hidpi: true,
    files: true, sound: true, drive: "", driveWritable: false, monitors: 1, keyboardLayout: 0,
  });
  assert.deepEqual(PERFORMANCES.map((p) => p.value), ["quality", "balanced", "speed"]);
  assert.equal(rdpProblem(defaultRdp()), null);
  assert.equal(RDP_PORT, 3389);
  assert.equal(rdpSizeLabel(defaultRdp()), "Fits the tab");
  assert.equal(rdpSizeLabel({ width: 1920, height: 1080, nla: true }), "1920 × 1080");
});

test("the form says what is wrong with a size, as Rust would", () => {
  const ok = { ...defaultRdp(), width: 1600, height: 900 };
  assert.equal(rdpProblem(ok), null);
  assert.match(rdpProblem({ ...ok, height: 0 }), /both/);
  assert.match(rdpProblem({ ...ok, width: 0 }), /both/);
  for (const [w, h] of [[MIN_SIZE - 1, 600], [800, MAX_SIZE + 1]]) {
    assert.match(rdpProblem({ ...ok, width: w, height: h }) ?? "", /200 to 8192/, `${w}x${h}`);
  }
  assert.match(rdpProblem({ ...ok, performance: "turbo" }) ?? "", /performance/);
  assert.match(rdpProblem({ ...ok, width: 1600.5 }) ?? "", /whole/);
  assert.equal(rdpProblem({ ...ok, width: MIN_SIZE, height: MAX_SIZE, nla: false }), null);
  for (const [w, h] of COMMON_SIZES) assert.equal(rdpProblem({ ...ok, width: w, height: h }), null);
});

test("server rows: RDP, not SSH, and settings that fall back to defaults", () => {
  assert.ok(isRdpServer({ connection_type: "rdp" }));
  assert.ok(!isRdpServer({ connection_type: "ssh" }) && !isRdpServer(null) && !isRdpServer({}));
  assert.ok(isNotSsh({ connection_type: "rdp" }) && isNotSsh({ connection_type: "serial" }));
  assert.ok(!isNotSsh({ connection_type: "ssh" }) && !isNotSsh({}) && !isNotSsh(undefined));
  assert.equal(rdpFromServer({ connection_type: "ssh", rdp: { width: 1, height: 1, nla: false } }), null);
  const all = { width: 1920, height: 1080, nla: false, clipboard: false, performance: "speed", hidpi: false, files: false, sound: false, drive: "/srv/share", driveWritable: true, monitors: 3, keyboardLayout: 0x040c };
  assert.deepEqual(rdpFromServer({ connection_type: "rdp", rdp: all }), all);
  assert.deepEqual(rdpFromServer({ connection_type: "rdp", rdp: { width: 1920, height: 1080, nla: false } }),
    { ...defaultRdp(), width: 1920, height: 1080, nla: false }, "older rows: the new settings' defaults");
  assert.equal(rdpFromServer({ connection_type: "rdp", rdp: { drive: 42 } }).drive, "", "a drive that is not text");
  assert.equal(rdpFromServer({ connection_type: "rdp", rdp: { monitors: 9 } }).monitors, 1);
  for (const m of [0, 5, 1.5]) assert.match(rdpProblem({ ...defaultRdp(), monitors: m }) ?? "", /1 to 4 monitors/, String(m));
  assert.equal(rdpProblem({ ...defaultRdp(), monitors: 4 }), null);
  assert.equal(rdpFromServer({ connection_type: "rdp", rdp: { performance: "turbo" } }).performance, "balanced");
  assert.deepEqual(rdpFromServer({ connection_type: "rdp", rdp: null }), defaultRdp());
  assert.deepEqual(rdpFromServer({ connection_type: "rdp", rdp: { width: 1920, height: 0, nla: "yes" } }), defaultRdp());
  assert.deepEqual(rdpFromServer({ connection_type: "rdp", rdp: { width: -3, height: 900 } }), defaultRdp());
});

test("a keyboard layout is the server's own or one of the list, as Rust says", () => {
  assert.equal(KEYBOARD_LAYOUTS.length, 21);
  assert.equal(new Set(KEYBOARD_LAYOUTS.map((k) => k.id)).size, KEYBOARD_LAYOUTS.length, "no layout twice");
  assert.ok(KEYBOARD_LAYOUTS.every((k) => k.id !== 0 && k.label), "0 is the server's own, not in the list");
  assert.equal(KEYBOARD_LAYOUTS.find((k) => k.id === 0x040c).label, "French (AZERTY)");
  for (const k of KEYBOARD_LAYOUTS) assert.equal(rdpProblem({ ...defaultRdp(), keyboardLayout: k.id }), null, k.label);
  for (const bad of [1, 0x0c0c, -1, 1.5]) assert.match(rdpProblem({ ...defaultRdp(), keyboardLayout: bad }) ?? "", /keyboard layout/, String(bad));
  assert.equal(rdpFromServer({ connection_type: "rdp", rdp: { keyboardLayout: 0x0c0c } }).keyboardLayout, 0, "one the form cannot show");
  assert.equal(rdpFromServer({ connection_type: "rdp", rdp: { keyboardLayout: 0x0407 } }).keyboardLayout, 0x0407);
});

test("a shared folder is a full path of some system, as Rust says", () => {
  for (const ok of ["", "/home/alice/share", "C:\\Users\\someone\\Share", "d:/data", "\\\\nas\\share"]) {
    assert.equal(driveProblem(ok), null, ok);
    assert.equal(rdpProblem({ ...defaultRdp(), drive: ok }), null, ok);
  }
  for (const bad of ["share", "./share", "~/share", "C:share", "/tmp/a\nb", "/tmp/\u007fx"]) {
    assert.ok(driveProblem(bad), JSON.stringify(bad));
  }
  assert.match(driveProblem("/" + "a".repeat(MAX_DRIVE_PATH)), /not valid/);
  assert.match(rdpProblem({ ...defaultRdp(), drive: "share" }) ?? "", /full path/);
});

test("a card shows the port only when it is not the usual one", () => {
  assert.equal(rdpCardLabel({ host: "win.example", port: 3389 }), "win.example");
  assert.equal(rdpCardLabel({ host: "win.example", port: 3390 }), "win.example:3390");
  assert.equal(rdpCardLabel({ host: "10.0.0.5" }), "10.0.0.5");
});
