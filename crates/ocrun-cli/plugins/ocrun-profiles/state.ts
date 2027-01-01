import crypto from "node:crypto";
import os from "node:os";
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

export function normalizePrefix(prefix: string): string {
  if (!prefix || prefix.startsWith("-") || /[\p{White_Space}\p{Cc}]/u.test(prefix)) {
    throw new Error("invalid model prefix");
  }
  return prefix.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

function normalizeMap(value: unknown, local = false): Record<string, string> {
  if (!record(value)) throw new Error("invalid profile state");
  const out: Record<string, string> = Object.create(null);
  for (const [key, v] of Object.entries(value)) {
    const prefix = normalizePrefix(key);
    if (Object.hasOwn(out, prefix) || !(local ? isValidProfileName(v) : isValidRepoRelPath(v, true))) {
      throw new Error("invalid profile state");
    }
    out[prefix] = v;
  }
  return out;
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
  if (!record(state) || (state.enabled !== undefined && typeof state.enabled !== "boolean")) {
    throw new Error("invalid profile state");
  }
  if (state.mappings !== undefined) state.mappings = normalizeMap(state.mappings, true);
  const r = state.remote;
  if (r != null && (
    !record(r) || !isValidRepo(r.repo) ||
    (r.ref !== undefined && !isValidRef(r.ref)) ||
    (r.manifestPath !== undefined && !isValidRepoRelPath(r.manifestPath, false)) ||
    (r.indexKind !== undefined && !["", "tree", "manifest"].includes(r.indexKind)) ||
    (r.indexEtag !== undefined && typeof r.indexEtag !== "string") ||
    (r.lastError !== undefined && typeof r.lastError !== "string") ||
    (r.lastSyncMs !== undefined && !Number.isSafeInteger(r.lastSyncMs)) ||
    (r.files !== undefined && (!record(r.files) || !Object.entries(r.files).every(
      ([rel, f]) => isValidRepoRelPath(rel, true) && record(f) && isValidProfileName(f.localName) &&
        (f.etag === undefined || typeof f.etag === "string") &&
        (f.updatedMs === undefined || Number.isSafeInteger(f.updatedMs)) &&
        (f.sizeBytes === undefined || (Number.isSafeInteger(f.sizeBytes) && f.sizeBytes >= 0)),
    )))
  )) throw new Error("invalid remote profile state");
  if (r?.mappings !== undefined) r.mappings = normalizeMap(r.mappings);
  if (r?.pins !== undefined) r.pins = normalizeMap(r.pins);
  return state;
}

export const MAX_PROFILE_BYTES = 64 * 1024;

const NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,47}$/;
const REPO_SEG_RE = /^[A-Za-z0-9_.-]+$/;

export function isValidProfileName(name: unknown): name is string {
  if (typeof name !== "string") return false;
  if (!NAME_RE.test(name)) return false;
  if (name.startsWith(".") || name.endsWith(".") || name.includes("..")) return false;
  return true;
}

export function isValidRepo(repo: unknown): repo is string {
  if (typeof repo !== "string") return false;
  const parts = repo.split("/");
  if (parts.length !== 2) return false;
  return parts.every(
    (seg) =>
      seg.length > 0 &&
      !seg.startsWith(".") &&
      !seg.startsWith("-") &&
      !seg.includes("..") &&
      REPO_SEG_RE.test(seg),
  );
}

export function isValidRef(ref: unknown): ref is string {
  if (typeof ref !== "string" || ref.length === 0) return false;
  if (ref.startsWith("-") || ref.startsWith("/") || ref.endsWith("/")) return false;
  if (ref.includes("..") || ref.includes("?") || ref.includes("#") || ref.includes("\\")) {
    return false;
  }
  return !/[\p{White_Space}\p{Cc}]/u.test(ref);
}

export function isValidRepoRelPath(rel: unknown, requireMd: boolean): rel is string {
  if (typeof rel !== "string" || rel.length === 0) return false;
  if (rel.startsWith("/") || rel.startsWith("-") || rel.includes("\\")) return false;
  if (rel.includes("?") || rel.includes("#")) return false;
  if (/\p{Cc}/u.test(rel)) return false;
  const segs = rel.split("/");
  for (const seg of segs) {
    if (seg.length === 0 || seg === "." || seg === ".." || seg.startsWith(".")) return false;
  }
  if (requireMd && !rel.toLowerCase().endsWith(".md")) return false;
  return true;
}

export function writeFileAtomic(targetDir: string, targetName: string, body: string | Buffer): void {
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(targetDir, 0o700);
  } catch {}
  const target = path.join(targetDir, targetName);
  const tmp = path.join(
    targetDir,
    `.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString("hex")}`,
  );
  fs.writeFileSync(tmp, body, { encoding: "utf8", mode: 0o600, flag: "wx" });
  try {
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, target);
    fs.chmodSync(target, 0o600);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

export function editProfiles(dir: string, edit: (state: Record<string, any>) => string): string {
  return withStateLock(dir, () => {
    const state: Record<string, any> = readRawState(dir) ?? { enabled: false };
    const mappings: Record<string, string> = state.mappings ??= Object.create(null);
    const before = new Set(Object.values(mappings));
    const message = edit(state);
    writeFileAtomic(dir, "state.json", JSON.stringify(state, null, 2) + "\n");
    const remaining = new Set(Object.values(mappings));
    for (const name of before) {
      if (remaining.has(name) || [...remaining].some((other) => sameProfile(dir, name, other))) continue;
      try {
        fs.unlinkSync(path.join(dir, `${name}.md`));
      } catch (err: any) {
        if (err.code !== "ENOENT") throw err;
      }
    }
    return message;
  });
}

// Match Rust's same_profile: case variants can be distinct files on the same volume.
function sameProfile(dir: string, a: string, b: string): boolean {
  if (a === b) return true;
  if (a.toLowerCase() !== b.toLowerCase()) return false;
  const stat = (name: string) =>
    fs.statSync(path.join(dir, `${name}.md`), { bigint: true, throwIfNoEntry: false });
  const x = stat(a), y = stat(b);
  return !!x && !!y && x.dev === y.dev && x.ino === y.ino;
}

function profileBytes(source: string): Buffer {
  const stat = fs.statSync(source);
  if (!stat.isFile()) throw new Error("profile must be a regular file");
  if (stat.size > MAX_PROFILE_BYTES) throw new Error("profile exceeds 64 KiB");
  const bytes = fs.readFileSync(source);
  if (bytes.length > MAX_PROFILE_BYTES) throw new Error("profile exceeds 64 KiB");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  if (!/\P{White_Space}/u.test(text)) throw new Error("profile is empty or whitespace-only");
  return bytes;
}

export function importLocalProfile(dir: string, cwd: string, raw: string, model?: string): string {
  const file = raw.trim().replace(/^(['"])(.*)\1$/s, "$2");
  if (!file || file.startsWith("-") || /\p{Cc}/u.test(file)) throw new Error("invalid profile file path");
  const source = file.startsWith("~/") ? path.join(os.homedir(), file.slice(2)) : path.resolve(cwd, file);
  if (path.extname(source).toLowerCase() !== ".md") throw new Error("profile must have a .md extension");
  const name = path.basename(source).slice(0, -3);
  if (!isValidProfileName(name)) throw new Error(`invalid profile name: ${name}`);
  const prefix = normalizePrefix(model ?? name);
  const target = `${name}.md`;
  const dest = path.join(dir, target);
  const existing = source === path.resolve(dest);
  const external = existing ? undefined : profileBytes(source);
  return editProfiles(dir, (state) => {
    if (existing && !fs.lstatSync(source).isFile()) throw new Error("expected a regular local profile");
    const bytes = external ?? profileBytes(source);
    const mappings: Record<string, string> = state.mappings;
    for (const [key, mapped] of Object.entries(mappings)) {
      if (key === prefix || !sameProfile(dir, name, mapped)) continue;
      try {
        if (!fs.readFileSync(dest).equals(bytes)) {
          throw new Error(`profile '${target}' is already used by prefix '${key}' with different contents; rename the source file and retry`);
        }
      } catch (err: any) {
        if (err.code !== "ENOENT") throw err;
      }
      break;
    }
    writeFileAtomic(dir, target, bytes);
    mappings[prefix] = name;
    return `profile mapped: ${prefix} -> ${name}`;
  });
}

export function removeLocalProfile(dir: string, model: string): string {
  const prefix = normalizePrefix(model);
  return editProfiles(dir, ({ mappings }) => {
    if (!Object.hasOwn(mappings, prefix)) throw new Error(`no profile mapping found for prefix '${prefix}'`);
    delete mappings[prefix];
    return `profile unmapped: ${prefix}`;
  });
}
