import test from "node:test";
import assert from "node:assert/strict";
import { transferFile } from "./transfer.mjs";

const joinPath = (dir, name) => (dir.endsWith("/") ? `${dir}${name}` : `${dir}/${name}`);
const asked = [];
const pane = (id) => ({ id, sessionId: id === "remote" ? "s1" : undefined, joinPath, rename: async (from, to) => { asked.push([id, from, to]); } });
globalThis.window = { __TAURI_INTERNALS__: { invoke: async (cmd, args) => { asked.push([cmd, args]); } } };

async function drag(from, to, isDir, dir, overwrite) {
  asked.length = 0;
  await transferFile({ provider: pane(from), path: "/from/thing", name: "thing", isDir }, { provider: pane(to), dir }, overwrite);
  assert.equal(asked.length, 1);
  return asked[0];
}

test("an upload names the file or the folder on the server", async () => {
  const args = { sessionId: "s1", localPath: "/from/thing", overwrite: false };
  assert.deepEqual(await drag("local", "remote", false, "/srv"), ["sftp_upload_file", { ...args, remotePath: "/srv/thing" }]);
  assert.deepEqual(await drag("local", "remote", true, "/srv"), ["sftp_upload_dir", { ...args, remotePath: "/srv/thing" }]);
  assert.deepEqual(await drag("local", "remote", true, "/", true), ["sftp_upload_dir", { ...args, remotePath: "/thing", overwrite: true }]);
});

test("a download gives the folder alone: Rust names what lands in it", async () => {
  const args = { sessionId: "s1", remotePath: "/from/thing", localDir: "/home/me", overwrite: false };
  assert.deepEqual(await drag("remote", "local", false, "/home/me"), ["sftp_download_file", args]);
  assert.deepEqual(await drag("remote", "local", true, "/home/me"), ["sftp_download_dir", args]);
});

test("within one side a drag is a move", async () => {
  assert.deepEqual(await drag("local", "local", true, "/home/me"), ["local", "/from/thing", "/home/me/thing"]);
  assert.deepEqual(await drag("remote", "remote", false, "/srv"), ["remote", "/from/thing", "/srv/thing"]);
});
