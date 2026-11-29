import test from "node:test";
import assert from "node:assert/strict";
import { reconnectDelay, retriesAfter, RECONNECT_BASE_MS, RECONNECT_MAX_MS } from "./rdpReconnect.mjs";
import { EndKind } from "./rdpWire.mjs";

test("the wait doubles from 5 s to 60 s, within ±20 %, and never leaves those bounds", () => {
  assert.deepEqual([1, 2, 3, 4, 5, 9].map((n) => reconnectDelay(n, 0.5)), [5000, 10000, 20000, 40000, 60000, 60000]);
  assert.equal(reconnectDelay(2, 0), 8000);
  assert.equal(reconnectDelay(2, 0.999999), 12000);
  for (const n of [0, 1, 4, 5, 30]) {
    for (const r of [0, 0.5, 0.999999]) {
      const d = reconnectDelay(n, r);
      assert.ok(d >= RECONNECT_BASE_MS && d <= RECONNECT_MAX_MS, `${n} ${r}: ${d}`);
    }
  }
});

test("only a lost connection starts trying again; failed attempts go on, refusals stop it", () => {
  assert.ok(retriesAfter(EndKind.Lost, false));
  assert.ok(retriesAfter(EndKind.Lost, true));
  assert.ok(!retriesAfter(EndKind.Failed, false), "a first connect that fails is not retried");
  assert.ok(retriesAfter(EndKind.Failed, true), "the server still unreachable");
  for (const code of [EndKind.Closed, EndKind.ByServer, EndKind.AuthFailed, EndKind.NeedsPassword, EndKind.CertificateRefused]) {
    assert.ok(!retriesAfter(code, true) && !retriesAfter(code, false), String(code));
  }
});
