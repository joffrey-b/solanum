import test from "node:test";
import assert from "node:assert/strict";
import { ScreenHolder, USED_EVERY } from "./rdpScreen.mjs";

const settled = () => new Promise((r) => setTimeout(r, 5));

function phone(answer = { width: 2400, height: 1080 }) {
  const told = [];
  let running = 0;
  const clock = { now: 1_000_000 };
  const holder = new ScreenHolder(async (shown, fullscreen, used) => {
    assert.equal(++running, 1, "one message at a time");
    told.push(used ? [shown, fullscreen, "used"] : [shown, fullscreen]);
    await new Promise((r) => setTimeout(r, 1));
    running -= 1;
    if (answer instanceof Error) throw answer;
    return answer;
  }, () => clock.now);
  return { holder, told, clock };
}

test("a change is told once, and a tab that leaves for another never undoes it", async () => {
  const { holder, told } = phone();
  holder.set("a", false);
  await settled();
  holder.set("a", true);
  await settled();
  assert.deepEqual(told, [[true, false], [true, true]]);
  for (const [gone, come] of [["a", "b"], ["b", "a"]]) {
    // Whichever of the two speaks first.
    if (gone === "a") { holder.set(gone, null); holder.set(come, true); } else { holder.set(come, true); holder.set(gone, null); }
    await settled();
  }
  assert.equal(told.length, 2, "nothing changed for the phone");
  holder.set("a", null);
  await settled();
  assert.deepEqual(told[2], [false, false]);
});

test("changes while Android is being told arrive after, the last one last", async () => {
  const { holder, told } = phone();
  holder.set("a", true);
  await Promise.resolve();
  holder.set("a", null);
  await settled();
  assert.deepEqual(told.at(-1), [false, false]);
});

test("the size, when Android gives one", async () => {
  assert.deepEqual(await phone().holder.size(), { width: 2400, height: 1080 });
  assert.equal(await phone({}).holder.size(), null);
  assert.equal(await phone({ width: 0, height: 0 }).holder.size(), null);
  assert.equal(await phone(new Error("no")).holder.size(), null);
  const { holder, told } = phone();
  holder.set("a", true);
  await settled();
  await holder.size();
  assert.deepEqual(told, [[true, true], [true, true]], "asking for it changes nothing");
});

test("typing keeps the screen on, said now and then, only while a desktop is shown", async () => {
  const { holder, told, clock } = phone();
  holder.used();
  await settled();
  assert.deepEqual(told, []);
  holder.set("a", true);
  await settled();
  for (let i = 0; i < 5; i++) holder.used();
  await settled();
  assert.deepEqual(told, [[true, true], [true, true, "used"]]);
  clock.now += USED_EVERY;
  holder.used();
  await settled();
  assert.deepEqual(told.slice(2), [[true, true, "used"]]);
  // A desktop that connects again by itself is no use of the phone.
  holder.set("a", null);
  await settled();
  holder.set("a", true);
  await settled();
  await holder.size();
  assert.deepEqual(told.slice(3), [[false, false], [true, true], [true, true]]);
});
