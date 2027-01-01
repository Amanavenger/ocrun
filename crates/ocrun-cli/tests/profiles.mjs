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
const { withStateLock } = await import(shared);
const load = (text) => import(moduleUrl(text.replace("./state.ts", shared)));
const server = await load(source("index.ts")
  .replace('import { Plugin } from "@opencode/plugin";', "const Plugin = { define: x => x };") +
  "\nexport { parseManifestMappings, parseTreeMappings, readState, fetchRemoteFile, remoteLocalName, refreshRemoteIndex };");
const tui = await load(source("tui.tsx")
  .replace('import { Plugin } from "@opencode/plugin/tui";', "const Plugin = { define: x => x };")
  .replace(/^import .* from "solid-js";$/m,
    "const createSignal = v => [() => v, () => {}], onCleanup = fn => fn();")
  .replace(/const Badge = \(\) => \([\s\S]*?\n    \);/, "const Badge = () => null;") +
  "\nexport { toggleStateAtomic, consumeNotices };");

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ocrun-ts-"));
  const file = path.join(dir, "state.json");
  const save = (state) => fs.writeFileSync(file, JSON.stringify(state));
  const read = () => server.readState(dir).state;
  const original = globalThis.fetch;
  const previous = process.env.OCRUN_PROFILES_DIR;
  process.env.OCRUN_PROFILES_DIR = dir;
  globalThis.fetch = async () => { throw new Error("unexpected network request"); };
  t.after(() => {
    globalThis.fetch = original;
    if (previous === undefined) delete process.env.OCRUN_PROFILES_DIR;
    else process.env.OCRUN_PROFILES_DIR = previous;
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { dir, file, save, read };
}

async function plugin(directory) {
  let command, context, reply;
  await server.default.setup({
    location: { directory },
    session: { hook(_, callback) { context = callback; }, synthetic({ text }) { reply = text; } },
    command: { transform(cb) { cb({ add(spec) { command = spec.execute; } }); } },
  });
  return { command, async run(text) {
    await command({ prompt: { text } });
    return reply;
  }, async inject(id, sessionID) {
    const system = [];
    await context({ model: { providerID: "p", id }, sessionID, system });
    return system.map(item => item.text);
  } };
}

test("add and remove support quoted relative and ~/ paths, shared names and case-only replacement", async (t) => {
  const { dir, read, file } = fixture(t);
  const home = process.env.HOME;
  process.env.HOME = dir;
  t.after(() => { if (home === undefined) delete process.env.HOME; else process.env.HOME = home; });
  const project = path.join(dir, "my project");
  fs.mkdirSync(project);
  const guide = path.join(project, "Guide.MD");
  const dest = path.join(dir, "Guide.md");
  fs.writeFileSync(guide, "first");
  const { run } = await plugin(project);
  assert.match(await run(`add '~/my project/Guide.MD'`), /guide -> Guide/);
  assert.match(await run(`set P/X "Guide.MD"`), /p\/x -> Guide/);
  assert.equal(read().enabled, false);
  for (const target of [dest, file]) assert.equal(fs.statSync(target).mode & 0o777, 0o600);
  const before = fs.readFileSync(file, "utf8");
  fs.writeFileSync(guide, "changed");
  for (const prefix of ["guide", "other"]) {
    assert.match(await run(`add ${prefix} Guide.MD`), /rename the source file/);
  }
  assert.equal(fs.readFileSync(file, "utf8"), before);
  assert.equal(fs.readFileSync(dest, "utf8"), "first");
  const insensitive = fs.existsSync(path.join(dir, "guide.md"));
  fs.writeFileSync(path.join(project, "guide.md"), "changed");
  if (insensitive) assert.match(await run("add other guide.md"), /different contents/);
  assert.match(await run("remove P/X"), /unmapped: p\/x/);
  assert.ok(fs.existsSync(dest));
  assert.match(await run("add guide.md"), /guide -> guide/);
  assert.equal(fs.existsSync(dest), insensitive);
  assert.equal(fs.readFileSync(path.join(dir, "guide.md"), "utf8"), "changed");
  assert.match(await run("unset GUIDE"), /unmapped: guide/);
  assert.ok(!fs.existsSync(path.join(dir, "guide.md")));
  assert.equal(Object.keys(read().mappings).length, 0);
});

test("local imports reject invalid names, prefixes, extensions, UTF-8 and oversized or empty files", async (t) => {
  const { dir, file } = fixture(t);
  const project = path.join(dir, "project");
  fs.mkdirSync(project);
  const { run } = await plugin(project);
  const source = path.join(project, "model.md");
  for (const bytes of [" \n", Buffer.from([255]), Buffer.alloc(65537, 65)]) {
    fs.writeFileSync(source, bytes);
    assert.match(await run("add model.md"), /Error/);
  }
  for (const input of ["bad..name.md", "-prefix model.md", "guide.txt"]) {
    assert.match(await run(`add ${input}`), /invalid|extension/);
  }
  assert.ok(!fs.existsSync(file));
  fs.writeFileSync(source, "é".repeat(32768));
  assert.match(await run("add model.md"), /model -> model/);
  assert.equal(fs.statSync(path.join(dir, "model.md")).size, 65536);
});

test("Manage ocrun profiles uses native dialogs for local and indexed remote actions offline", async (t) => {
  const { dir, save, read, file } = fixture(t);
  const project = path.join(dir, "project");
  fs.mkdirSync(project);
  fs.writeFileSync(path.join(project, "Guide.md"), "guide");
  save({ enabled: true, remote: { repo: "a/b", mappings: { auto: "auto.md" },
    pins: { other: "nested/pinned.md" }, files: { "cached.md": { localName: "cache" } } } });
  let commands, requests = 0;
  globalThis.fetch = async () => { requests++; throw new Error("unexpected request"); };
  const toasts = [], menus = [], answers = [];
  const ui = {
    slot({ append, render }) { if (append === "app") render(); },
    model: { current: () => ({ providerID: "P", modelID: "X" }) },
    toast: { show: (msg) => toasts.push(msg) },
    dialog: {
      async select({ options }) {
        menus.push(options);
        const title = answers.shift();
        if (title == null) return;
        const option = options.find(o => o.title === title);
        assert.ok(option, `missing ${title}`);
        return option.value;
      },
      async prompt() { return answers.shift(); },
    },
  };
  tui.default.setup({ ui, location: { directory: project },
    keymap: { layer(fn) { commands = fn().commands; } } });
  assert.ok(commands.some(c => c.palette && c.title === "Toggle ocrun profiles"));
  const manage = commands.find(c => c.palette && c.title === "Manage ocrun profiles");
  async function run(...steps) {
    answers.push(...steps);
    await manage.run();
    const toast = toasts.pop();
    assert.equal(toast?.variant, "success", toast?.message);
    assert.equal(answers.length, 0);
  }
  const current = "Current model: p/x";
  await run(current, "Add local .md file...", '"Guide.md"');
  assert.equal(read().mappings["p/x"], "Guide");
  assert.deepEqual(menus[1].filter(o => o.category === "Remote").map(o => o.title),
    ["auto.md", "cached.md", "nested/pinned.md"]);
  await run("Custom model prefix...", "Test", "Guide.md");
  assert.ok(menus.at(-1).some(o => o.category === "Local" && o.title === "Guide.md"));
  assert.equal(read().mappings.test, "Guide");
  await run(current, "Remove local mapping");
  assert.ok(fs.existsSync(path.join(dir, "Guide.md")));
  await run(current, "cached.md");
  assert.equal(read().remote.pins["p/x"], "cached.md");
  await run(current, "Unpin remote mapping");
  assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")).remote.pins, { other: "nested/pinned.md" });
  await run("test", "Remove local mapping");
  assert.ok(!fs.existsSync(path.join(dir, "Guide.md")));
  const before = fs.readFileSync(file, "utf8");
  answers.push("Custom model prefix...");
  await manage.run();
  assert.equal(toasts.length, 0);
  assert.equal(fs.readFileSync(file, "utf8"), before);
  const corrupt = '{"mappings":{"x":"../unsafe"}}';
  answers.push(current, "Add local .md file...");
  ui.dialog.prompt = async () => {
    fs.writeFileSync(file, corrupt);
    return "Guide.md";
  };
  await manage.run();
  assert.equal(toasts.pop().variant, "error");
  assert.equal(fs.readFileSync(file, "utf8"), corrupt);
  assert.ok(!fs.existsSync(path.join(dir, "Guide.md")));
  ui.dialog = undefined;
  await manage.run();
  assert.match(toasts.pop().message, /dialog.select or dialog.prompt/);
  assert.equal(requests, 0);
});

test("repo set accepts flags in either order and positional arguments, rejecting malformed options before sync", async (t) => {
  const { read, file } = fixture(t);
  const { run } = await plugin();
  const requests = [];
  globalThis.fetch = async (url) => {
    requests.push(url);
    return new Response('{"x":"x.md"}');
  };
  for (const [args, ref, manifest] of [
    ["", "main", "manifest.json"],
    ["v1 index.json", "v1", "index.json"],
    ["--ref feature/A", "feature/A", "manifest.json"],
    ["--manifest sub/index.json", "main", "sub/index.json"],
    ["--ref v2 --manifest x.json", "v2", "x.json"],
    ["--manifest y.json --ref v3", "v3", "y.json"],
  ]) {
    assert.match(await run(`repo set a/b ${args}`), /repo saved/);
    assert.equal(read().remote.ref, ref);
    assert.equal(read().remote.manifestPath, manifest);
    assert.equal(requests.pop(), `https://raw.githubusercontent.com/a/b/${ref}/${manifest}`);
  }
  const before = fs.readFileSync(file, "utf8");
  for (const args of ["", "--ref", "--manifest", "--ref --manifest x", "--bad x",
    "--ref x --ref y", "--manifest a --manifest b", "main --ref x", "a b c"]) {
    assert.match(await run(args ? `repo set a/b ${args}` : "repo set"), /Usage: .*--ref .*--manifest/);
  }
  assert.match(await run("repo set a/b --manifest ../bad"), /invalid manifest/);
  assert.equal(fs.readFileSync(file, "utf8"), before);
  assert.deepEqual(requests, []);
});

test("missing models share one bounded toast, drain once and accept legacy notices", async (t) => {
  const { dir, save } = fixture(t);
  save({ enabled: true });
  const { inject } = await plugin();
  const file = path.join(dir, ".last-notice.json");
  const since = Date.now() - 5000;
  for (const id of ["a", "b", "c", "d", "e", "f", "f"]) await inject(id, "s");
  await inject("f", "another");
  assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")).map(n => n.model),
    ["p/b", "p/c", "p/d", "p/e", "p/f"]);
  assert.match(tui.consumeNotices(dir, since), /Missing profiles: p\/b, p\/c, p\/d, p\/e, p\/f\n/);
  await inject("b", "s");
  assert.equal(tui.consumeNotices(dir, since), null);
  assert.ok(!fs.existsSync(file));
  const legacy = { id: "old", message: "legacy notice", ts: Date.now() };
  fs.writeFileSync(file, JSON.stringify(legacy));
  assert.equal(tui.consumeNotices(dir, since), legacy.message);
  fs.writeFileSync(file, JSON.stringify(legacy));
  await inject("g", "s");
  assert.match(tui.consumeNotices(dir, since), /^legacy notice\nNo profile found locally for p\/g/);
  assert.equal(tui.consumeNotices(dir, since), null);
});

test("server commands and TUI toggles distinguish missing, malformed, and unreadable state", async (t) => {
  const { dir, file } = fixture(t);
  const { command } = await plugin();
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

test("state lock waits briefly for contention, reclaims stale directories and respects a new owner", (t) => {
  const { dir, file } = fixture(t);
  const lock = path.join(dir, ".state.lock");
  fs.mkdirSync(lock);
  const start = performance.now();
  assert.throws(() => tui.toggleStateAtomic(dir), /busy/);
  const elapsed = performance.now() - start;
  assert.ok(elapsed >= 200 && elapsed < 1000, `${elapsed} ms`);
  assert.ok(!fs.existsSync(file));
  const old = new Date(Date.now() - 16_000);
  fs.utimesSync(lock, old, old);
  assert.equal(tui.toggleStateAtomic(dir), true);
  assert.ok(!fs.existsSync(lock));
  withStateLock(dir, () => {
    fs.rmdirSync(lock);
    fs.mkdirSync(lock);
  });
  assert.ok(fs.existsSync(lock));
  // Simulate another process releasing a fresh lock during the first retry.
  const wait = t.mock.method(Atomics, "wait", () => fs.rmdirSync(lock));
  assert.equal(tui.toggleStateAtomic(dir), false);
  assert.equal(wait.mock.callCount(), 1);
});

test("cached models refresh independently of the index and coalesce only identical files", async (t) => {
  const { dir, save, read } = fixture(t);
  const { inject } = await plugin();
  const files = {};
  fs.mkdirSync(path.join(dir, "remote"));
  for (const id of ["x", "y", "z"]) {
    const localName = server.remoteLocalName(`${id}.md`);
    fs.writeFileSync(path.join(dir, "remote", `${localName}.md`), id);
    files[`${id}.md`] = { localName, sizeBytes: 1, etag: id, updatedMs: id === "z" ? Date.now() : 1 };
  }
  const mappings = { x: "x.md", y: "y.md", z: "z.md" };
  save({ enabled: true, remote: { repo: "a/b", mappings, files, lastSyncMs: Date.now() } });
  const calls = [];
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  globalThis.fetch = async (url) => {
    calls.push(path.basename(url));
    await pending;
    return new Response(null, { status: 304 });
  };
  assert.deepEqual(await Promise.all(["x", "x", "y", "z"].map(inject)), [["x"], ["x"], ["y"], ["z"]]);
  assert.deepEqual(calls, ["x.md", "y.md"]);
  release();
  await new Promise(setImmediate);
  assert.ok(read().remote.files["x.md"].updatedMs > 1);
  assert.ok(read().remote.files["y.md"].updatedMs > 1);
  await inject("x");
  assert.equal(calls.length, 2);

  // An expired index is shared, and a fresh file needs no revalidation.
  save({ enabled: true, remote: { ...read().remote, lastSyncMs: 1 } });
  globalThis.fetch = async (url) => {
    calls.push(path.basename(url));
    return new Response(JSON.stringify(mappings));
  };
  await Promise.all(["x", "y"].map(inject));
  await new Promise(setImmediate);
  assert.deepEqual(calls.slice(2), ["manifest.json"]);
});

test("the four-second context deadline prevents both tree fallback and file requests", async (t) => {
  const { save } = fixture(t);
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  for (const status of [404, 200]) {
    const { inject } = await plugin();
    const mappings = { x: "x.md" };
    save({ enabled: true, remote: { repo: "a/b", mappings } });
    const calls = [];
    globalThis.fetch = async (url) => {
      calls.push(path.basename(url));
      now += 4000;
      return new Response(JSON.stringify(mappings), { status });
    };
    assert.deepEqual(await inject("x"), []);
    assert.deepEqual(calls, ["manifest.json"]);
  }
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
