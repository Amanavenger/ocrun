import fs from "node:fs";
import path from "node:path";

// Same short critical section as Rust's locked_state. Never await inside it.
export function withStateLock<T>(dir: string, edit: () => T): T {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const lock = path.join(dir, ".state.lock");
  const deadline = performance.now() + 250;
  const wait = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    try {
      fs.mkdirSync(lock, { mode: 0o700 });
      break;
    } catch (err: any) {
      if (err?.code !== "EEXIST") throw err;
    }
    if (performance.now() >= deadline) throw new Error("profile state busy; retry shortly");
    try {
      const old = fs.lstatSync(lock, { bigint: true });
      if (old.isDirectory() && Date.now() - Number(old.mtimeMs) > 15_000) {
        const current = fs.lstatSync(lock, { bigint: true });
        if (old.dev === current.dev && old.ino === current.ino && old.mtimeNs === current.mtimeNs) {
          fs.rmdirSync(lock); // Never recursively remove unexpected contents.
          continue;
        }
      }
    } catch (err: any) {
      if (err?.code === "ENOENT") continue;
      throw err;
    }
    Atomics.wait(wait, 0, 0, 5);
  }
  let fd: number;
  try {
    fd = fs.openSync(lock, "r");
  } catch (err) {
    fs.rmdirSync(lock);
    throw err;
  }
  try {
    return edit();
  } finally {
    try {
      const held = fs.fstatSync(fd, { bigint: true });
      const current = fs.lstatSync(lock, { bigint: true, throwIfNoEntry: false });
      if (current?.ino === held.ino && current.dev === held.dev) fs.rmdirSync(lock);
    } finally {
      fs.closeSync(fd);
    }
  }
}

type Notice = { id: string; message: string; ts: number; model?: string };

// Both callers hold the state lock. Older plugins wrote a single object.
export function readNotices(file: string): Notice[] {
  try {
    const raw = JSON.parse(fs.readFileSync(file, "utf8"));
    return (Array.isArray(raw) ? raw : [raw]).slice(-5).filter((n) =>
      typeof n?.id === "string" && n.id && typeof n.message === "string" && n.message &&
      (n.model === undefined || typeof n.model === "string"));
  } catch (err: any) {
    if (err?.code === "ENOENT" || err instanceof SyntaxError) return [];
    throw err;
  }
}

function record(value: unknown): value is Record<string, any> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function validMap(value: unknown): boolean {
  return value === undefined || (record(value) && Object.entries(value).every(
    ([key, v]) => key && !key.startsWith("-") && !/[\s\x00-\x1f\x7f]/.test(key) && typeof v === "string" && v,
  ));
}

export function readRawState(dir: string): Record<string, any> | null {
  let bytes: Buffer;
  try {
    bytes = fs.readFileSync(path.join(dir, "state.json"));
  } catch (err: any) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
  const state = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (!record(state) || (state.enabled !== undefined && typeof state.enabled !== "boolean") ||
      !validMap(state.mappings)) throw new Error("invalid profile state");
  const r = state.remote;
  if (r != null && (
    !record(r) || typeof r.repo !== "string" || !/^[\w.-]+\/[\w.-]+$/.test(r.repo) ||
    (r.ref !== undefined && (typeof r.ref !== "string" || !r.ref)) ||
    (r.manifestPath !== undefined && (typeof r.manifestPath !== "string" || !r.manifestPath)) ||
    (r.indexKind !== undefined && !["", "tree", "manifest"].includes(r.indexKind)) ||
    (r.indexEtag !== undefined && typeof r.indexEtag !== "string") ||
    (r.lastError !== undefined && typeof r.lastError !== "string") ||
    (r.lastSyncMs !== undefined && !Number.isSafeInteger(r.lastSyncMs)) ||
    !validMap(r.mappings) || !validMap(r.pins) ||
    (r.files !== undefined && (!record(r.files) || !Object.values(r.files).every(
      (f) => record(f) && typeof f.localName === "string" &&
        (f.etag === undefined || typeof f.etag === "string") &&
        (f.updatedMs === undefined || Number.isSafeInteger(f.updatedMs)) &&
        (f.sizeBytes === undefined || (Number.isSafeInteger(f.sizeBytes) && f.sizeBytes >= 0)),
    )))
  )) throw new Error("invalid remote profile state");
  return state;
}
