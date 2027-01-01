// Offline harness for the embedded plugin, with the OpenCode host and fetch stubbed.
import assert from "node:assert/strict";
import fs from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const source = (name) => fs.readFileSync(new URL(`../plugins/ocrun-profiles/${name}`, import.meta.url), "utf8");
const moduleUrl = (text) => `data:text/javascript;base64,${Buffer.from(stripTypeScriptTypes(text)).toString("base64")}`;
const shared = moduleUrl(source("state.ts"));
const load = (text) => import(moduleUrl(text.replace("./state.ts", shared)));
const server = await load(source("index.ts")
  .replace('import { Plugin } from "@opencode/plugin";', "const Plugin = { define: x => x };") +
  "\nexport { parseManifestMappings, parseTreeMappings, readState, fetchRemoteFile, remoteLocalName, refreshRemoteIndex };");
const tui = await load(source("tui.tsx").split("export default")[0]
  .replace(/^import .* from "(?:@opencode\/plugin\/tui|solid-js)";$/gm, "") +
  "\nexport { toggleStateAtomic };");

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ocrun-ts-"));
  const file = path.join(dir, "state.json");
  const save = (state) => fs.writeFileSync(file, JSON.stringify(state));
  const read = () => server.readState(dir).state;
  const original = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("unexpected network request"); };
  t.after(() => {
    globalThis.fetch = original;
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { dir, file, save, read };
}

test("server commands and TUI toggles distinguish missing, malformed, and unreadable state", async (t) => {
  const { dir, file } = fixture(t);
  const previous = process.env.OCRUN_PROFILES_DIR;
  process.env.OCRUN_PROFILES_DIR = dir;
  t.after(() => {
    if (previous === undefined) delete process.env.OCRUN_PROFILES_DIR;
    else process.env.OCRUN_PROFILES_DIR = previous;
  });
  let command;
  await server.default.setup({
    session: { hook() {}, synthetic() {} },
    command: { transform(cb) { cb({ add(spec) { command = spec.execute; } }); } },
  });
  assert.equal(tui.toggleStateAtomic(dir), true);
  for (const body of ["{", "[]", '{"mappings":[]}', '{"remote":{"repo":"a/b","pins":[]}}']) {
    fs.writeFileSync(file, body);
    assert.throws(() => tui.toggleStateAtomic(dir));
    for (const text of ["toggle", "repo clear", "repo set a/b"]) {
      await command({ prompt: { text } });
      assert.equal(fs.readFileSync(file, "utf8"), body);
    }
  }
  fs.unlinkSync(file);
  fs.mkdirSync(file);
  assert.throws(() => tui.toggleStateAtomic(dir));
  await command({ prompt: { text: "on" } });
  assert.ok(fs.statSync(file).isDirectory());
});

test("incomplete indexes and stale downloads cannot remove or replace current profiles", async (t) => {
  assert.throws(() => server.parseTreeMappings('{"tree":[],"truncated":true}'));
  for (const mappings of [[], null, 1, { key: false }]) {
    assert.throws(() => server.parseManifestMappings(JSON.stringify({ mappings })));
  }
  const { dir, save, read } = fixture(t);
  for (const change of [{ repo: "a/c" }, { ref: "next" }, { manifestPath: "other.json" }]) {
    save({ enabled: true, remote: { repo: "a/b", mappings: { x: "x.md" } } });
    const { remote } = read();
    globalThis.fetch = async () => {
      save({ enabled: false, remote: { ...remote, ...change } });
      return new Response("stale");
    };
    await assert.rejects(server.fetchRemoteFile(dir, remote, "x.md", Date.now() + 2000), /changed/);
    assert.equal(read().enabled, false);
    assert.equal(fs.existsSync(path.join(dir, "remote")), false);
  }
  const { remote } = read();
  globalThis.fetch = async () => {
    save({ enabled: true, remote: { ...remote, pins: { y: "y.md" } } });
    return new Response('{"x":"x.md"}');
  };
  await server.refreshRemoteIndex(dir, remote, Date.now() + 2000);
  assert.equal(read().enabled, true);
  assert.equal(read().remote.pins.y, "y.md");
});

test("304 returns validated text, retries exactly once on cache loss and skips damaged cache", async (t) => {
  const { dir, save, read } = fixture(t);
  const localName = server.remoteLocalName("x.md");
  const file = path.join(dir, "remote", `${localName}.md`);
  fs.mkdirSync(path.dirname(file));
  fs.writeFileSync(file, "old");
  save({ remote: { repo: "a/b", mappings: { x: "x.md" },
    files: { "x.md": { localName, sizeBytes: 3, etag: "v1" } } } });
  const get = () => server.fetchRemoteFile(dir, read().remote, "x.md", Date.now() + 2000);
  globalThis.fetch = async () => new Response(null, { status: 304 });
  assert.equal((await get()).text, "old");
  const tags = [];
  globalThis.fetch = async (_, { headers }) => {
    tags.push(headers["If-None-Match"]);
    if (tags.length === 1) {
      fs.unlinkSync(file);
      return new Response(null, { status: 304 });
    }
    return new Response("new", { headers: { etag: "v2" } });
  };
  assert.equal((await get()).text, "new");
  assert.deepEqual(tags, ["v1", undefined]);
  fs.writeFileSync(file, Buffer.alloc(3, 255));
  assert.equal((await get()).text, "new");
  assert.equal(tags[2], undefined);
  let attempts = 0;
  globalThis.fetch = async () => {
    attempts++;
    fs.writeFileSync(file, "   ");
    return new Response(null, { status: 304 });
  };
  assert.equal((await get()).status, "failed");
  assert.equal(attempts, 2);
});
