import { Plugin } from "@opencode/plugin";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readNotices, readRawState, withStateLock } from "./state.ts";

const MAX_PROFILE_BYTES = 64 * 1024;
const MAX_INDEX_BYTES = 512 * 1024;
const GITHUB_API_BASE = "https://api.github.com";
const GITHUB_RAW_BASE = "https://raw.githubusercontent.com";
const SYNC_COOLDOWN_MS = 10 * 60_000;
const INDEX_ERROR_BACKOFF_MS = 60_000;
const CONTEXT_FETCH_TIMEOUT_MS = 4_000;
const MANUAL_SYNC_TIMEOUT_MS = 10_000;
const NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,47}$/;
const REPO_SEG_RE = /^[A-Za-z0-9_.-]+$/;
const EXCLUDED_TREE_MD = new Set([
  "readme.md",
  "agents.md",
  "changelog.md",
  "contributing.md",
  "license.md",
]);
const LAST_NOTICE_FILE = ".last-notice.json";

function resolveProfilesDir(): string {
  const fromEnv = process.env.OCRUN_PROFILES_DIR;
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, "../../../../../profiles");
}

function isValidProfileName(name: unknown): name is string {
  if (typeof name !== "string") return false;
  if (!NAME_RE.test(name)) return false;
  if (name.startsWith(".") || name.endsWith(".") || name.includes("..")) return false;
  return true;
}

function isValidRepo(repo: unknown): repo is string {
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

function isValidRef(ref: unknown): ref is string {
  if (typeof ref !== "string" || ref.length === 0) return false;
  if (ref.startsWith("-") || ref.startsWith("/") || ref.endsWith("/")) return false;
  if (ref.includes("..") || ref.includes("?") || ref.includes("#") || ref.includes("\\")) {
    return false;
  }
  return !/[\s\x00-\x1f\x7f]/.test(ref);
}

function isValidRepoRelPath(rel: unknown, requireMd: boolean): rel is string {
  if (typeof rel !== "string" || rel.length === 0) return false;
  if (rel.startsWith("/") || rel.startsWith("-") || rel.includes("\\")) return false;
  if (rel.includes("?") || rel.includes("#")) return false;
  if (/[\x00-\x1f\x7f]/.test(rel)) return false;
  const segs = rel.split("/");
  for (const seg of segs) {
    if (seg.length === 0 || seg === "." || seg === ".." || seg.startsWith(".")) return false;
  }
  if (requireMd && !rel.toLowerCase().endsWith(".md")) return false;
  return true;
}

function encodePathSegments(relPath: string): string {
  return relPath
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

function assertAllowedGitHubUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.origin !== GITHUB_API_BASE && parsed.origin !== GITHUB_RAW_BASE) {
    throw new Error(`disallowed remote origin: ${parsed.origin}`);
  }
  return parsed.toString();
}

function remoteLocalName(repoRelPath: string): string {
  return crypto.createHash("sha256").update(repoRelPath, "utf8").digest("hex").slice(0, 32);
}

function normalizeTreeStem(relPath: string): string {
  const base = path.posix.basename(relPath);
  const stem = base.replace(/\.md$/i, "").toLowerCase();
  return stem.replace(/[\s_-]+/g, "-").replace(/^-+|-+$/g, "");
}

function stripTrailingDate(stem: string): string {
  return stem.replace(/^(....+)-(?:\d{4}|\d{6,8})$/, "$1");
}

function compactKey(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}

type RemoteCachedFile = {
  localName: string;
  etag: string;
  sizeBytes: number;
  updatedMs: number;
};

type RemoteProfileConfig = {
  repo: string;
  ref: string;
  manifestPath: string;
  indexEtag: string;
  indexKind: string;
  lastSyncMs: number;
  lastError: string;
  mappings: Record<string, string>;
  pins: Record<string, string>;
  files: Record<string, RemoteCachedFile>;
};

type ProfileState = {
  enabled: boolean;
  mappings: Record<string, string>;
  remote?: RemoteProfileConfig;
};

type StateReadResult = {
  state: ProfileState | null;
  error: string | null;
};

type HookDiagnostics = {
  hookCalls: number;
  lastModel: string | null;
  lastOutcome: string;
  lastError: string | null;
};

function sanitizePrefixPathMap(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (
        typeof k === "string" &&
        k.length > 0 &&
        !k.startsWith("-") &&
        !/[\s\x00-\x1f\x7f]/.test(k) &&
        isValidRepoRelPath(v, true)
      ) {
        out[k.toLowerCase()] = v;
      }
    }
  }
  return out;
}

function normalizeGitHubRepo(raw: string): string | null {
  if (!raw || raw.startsWith("-") || /[\s\x00-\x1f\x7f]/.test(raw)) return null;
  let slug = raw;
  if (raw.startsWith("https://")) {
    const rest = raw.slice("https://".length);
    const slash = rest.indexOf("/");
    if (slash < 0) return null;
    const host = rest.slice(0, slash);
    const repoPath = rest.slice(slash + 1);
    if (host.toLowerCase() !== "github.com") return null;
    if (repoPath.includes("?") || repoPath.includes("#")) return null;
    const trimmed = repoPath.replace(/\/+$/, "");
    slug = trimmed.endsWith(".git") ? trimmed.slice(0, -4) : trimmed;
  } else if (raw.includes("://") || raw.includes("?") || raw.includes("#")) {
    return null;
  }
  return isValidRepo(slug) ? slug : null;
}

function sanitizeRemote(raw: unknown): RemoteProfileConfig | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  if (!isValidRepo(obj.repo)) return undefined;
  const ref = isValidRef(obj.ref) ? obj.ref : "main";
  const manifestPath = isValidRepoRelPath(obj.manifestPath, false)
    ? obj.manifestPath
    : "manifest.json";
  const mappings = sanitizePrefixPathMap(obj.mappings);
  const pins = sanitizePrefixPathMap(obj.pins);
  const files: Record<string, RemoteCachedFile> = {};
  if (obj.files && typeof obj.files === "object" && !Array.isArray(obj.files)) {
    for (const [rel, entry] of Object.entries(obj.files as Record<string, unknown>)) {
      if (!isValidRepoRelPath(rel, true) || !entry || typeof entry !== "object") continue;
      const rec = entry as Record<string, unknown>;
      if (!isValidProfileName(rec.localName)) continue;
      files[rel] = {
        localName: rec.localName,
        etag: typeof rec.etag === "string" ? rec.etag : "",
        sizeBytes: typeof rec.sizeBytes === "number" && rec.sizeBytes >= 0 ? rec.sizeBytes : 0,
        updatedMs: typeof rec.updatedMs === "number" && rec.updatedMs >= 0 ? rec.updatedMs : 0,
      };
    }
  }
  return {
    repo: obj.repo,
    ref,
    manifestPath,
    indexEtag: typeof obj.indexEtag === "string" ? obj.indexEtag : "",
    indexKind: obj.indexKind === "manifest" || obj.indexKind === "tree" ? obj.indexKind : "",
    lastSyncMs: typeof obj.lastSyncMs === "number" && obj.lastSyncMs >= 0 ? obj.lastSyncMs : 0,
    lastError: typeof obj.lastError === "string" ? obj.lastError : "",
    mappings,
    pins,
    files,
  };
}

function removeRemoteDir(profilesDir: string): void {
  try {
    fs.rmSync(path.join(profilesDir, "remote"), { recursive: true, force: true });
  } catch {}
}

function referencedRemotePaths(remote: RemoteProfileConfig): Set<string> {
  return new Set([...Object.values(remote.mappings), ...Object.values(remote.pins)]);
}

function readState(profilesDir: string): StateReadResult {
  try {
    const parsed = readRawState(profilesDir);
    if (!parsed) return { state: null, error: null };
    const enabled = parsed.enabled === true;
    const mappings: Record<string, string> = {};
    if (parsed.mappings && typeof parsed.mappings === "object" && !Array.isArray(parsed.mappings)) {
      for (const [k, v] of Object.entries(parsed.mappings)) {
        if (typeof k === "string" && k.length > 0 && isValidProfileName(v)) {
          mappings[k.toLowerCase()] = v;
        }
      }
    }
    const remote = sanitizeRemote(parsed.remote);
    if (Object.keys(mappings).length !== Object.keys(parsed.mappings ?? {}).length ||
        (parsed.remote != null && (!remote ||
          remote.ref !== (parsed.remote.ref ?? "main") ||
          remote.manifestPath !== (parsed.remote.manifestPath ?? "manifest.json") ||
          Object.keys(remote.mappings).length !== Object.keys(parsed.remote.mappings ?? {}).length ||
          Object.keys(remote.pins).length !== Object.keys(parsed.remote.pins ?? {}).length ||
          Object.keys(remote.files).length !== Object.keys(parsed.remote.files ?? {}).length))) {
      throw new Error("invalid profile state");
    }
    const state: ProfileState = remote ? { enabled, mappings, remote } : { enabled, mappings };
    return { state, error: null };
  } catch (err: any) {
    return { state: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function writeFileAtomic(targetDir: string, targetName: string, body: string): void {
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

function writeStateAtomic(profilesDir: string, state: ProfileState): void {
  writeFileAtomic(profilesDir, "state.json", JSON.stringify(state, null, 2) + "\n");
}

function matchPrefixMap(
  providerId: string,
  modelId: string,
  mappings: Record<string, string>,
): string | null {
  const full = `${providerId}/${modelId}`.toLowerCase();
  const bare = modelId.toLowerCase();
  let bestQualifiedPrefix = "";
  let bestQualifiedTarget: string | null = null;
  let bestBarePrefix = "";
  let bestBareTarget: string | null = null;
  for (const [prefix, target] of Object.entries(mappings)) {
    if (prefix.includes("/")) {
      if (full.startsWith(prefix) && prefix.length > bestQualifiedPrefix.length) {
        bestQualifiedPrefix = prefix;
        bestQualifiedTarget = target;
      }
    } else if (bare.startsWith(prefix) && prefix.length > bestBarePrefix.length) {
      bestBarePrefix = prefix;
      bestBareTarget = target;
    }
  }
  return bestQualifiedTarget ?? bestBareTarget;
}

function matchRemoteProfile(
  providerId: string,
  modelId: string,
  remote: RemoteProfileConfig,
): string | null {
  const pinned = matchPrefixMap(providerId, modelId, remote.pins);
  if (pinned) return pinned;
  const direct = matchPrefixMap(providerId, modelId, remote.mappings);
  if (direct) return direct;
  if (remote.indexKind !== "tree") return null;
  const modelCompact = compactKey(modelId);
  if (modelCompact.length < 4) return null;
  let bestLen = 0;
  let bestPrefix = "";
  let bestTarget: string | null = null;
  for (const [prefix, relPath] of Object.entries(remote.mappings)) {
    if (prefix.includes("/")) continue;
    const prefixCompact = compactKey(stripTrailingDate(prefix));
    if (prefixCompact.length < 4 || !modelCompact.startsWith(prefixCompact)) continue;
    if (
      prefixCompact.length > bestLen ||
      (prefixCompact.length === bestLen && prefix < bestPrefix)
    ) {
      bestLen = prefixCompact.length;
      bestPrefix = prefix;
      bestTarget = relPath;
    }
  }
  return bestTarget;
}

function readProfileTextFromDir(
  dir: string,
  name: string,
): { text: string | null; error: string | null } {
  if (!isValidProfileName(name)) {
    return { text: null, error: `invalid profile name: ${name}` };
  }
  try {
    const resolvedDir = fs.realpathSync(dir);
    const filePath = path.join(resolvedDir, `${name}.md`);
    const resolvedFile = fs.realpathSync(filePath);
    if (!resolvedFile.startsWith(resolvedDir + path.sep)) {
      return { text: null, error: `profile path escapes directory: ${name}` };
    }
    const stat = fs.statSync(resolvedFile);
    if (!stat.isFile()) {
      return { text: null, error: `profile is not a regular file: ${name}` };
    }
    if (stat.size > MAX_PROFILE_BYTES) {
      return { text: null, error: `profile exceeds ${MAX_PROFILE_BYTES} bytes: ${name}` };
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(resolvedFile));
    if (text.trim().length === 0) {
      return { text: null, error: `profile is empty or whitespace-only: ${name}` };
    }
    return { text, error: null };
  } catch (err) {
    return { text: null, error: err instanceof Error ? err.message : String(err) };
  }
}

async function readBoundedText(res: Response, limitBytes: number): Promise<string> {
  const rawLen = res.headers.get("content-length");
  if (rawLen !== null) {
    const parsedLen = Number.parseInt(rawLen, 10);
    if (Number.isFinite(parsedLen) && parsedLen > limitBytes) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`response exceeds ${limitBytes} bytes`);
    }
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limitBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`response exceeds ${limitBytes} bytes`);
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(merged);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > limitBytes) {
    throw new Error(`response exceeds ${limitBytes} bytes`);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(buf);
}

function pruneOrphanRemoteFiles(profilesDir: string, files: Record<string, RemoteCachedFile>): void {
  const remoteDir = path.join(profilesDir, "remote");
  const keep = new Set(Object.values(files).map((entry) => `${entry.localName}.md`));
  try {
    for (const entry of fs.readdirSync(remoteDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.toLowerCase().endsWith(".md")) continue;
      if (keep.has(entry.name)) continue;
      try {
        fs.unlinkSync(path.join(remoteDir, entry.name));
      } catch {}
    }
  } catch {}
}

function parseManifestMappings(rawJson: string): Record<string, string> {
  const parsed = JSON.parse(rawJson);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("manifest JSON must be an object");
  }
  const source = "mappings" in parsed ? parsed.mappings : parsed;
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    throw new Error("manifest mappings must be an object");
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(source)) {
    if (
      typeof k === "string" &&
      k.length > 0 &&
      !k.startsWith("-") &&
      !/[\s\x00-\x1f\x7f]/.test(k) &&
      isValidRepoRelPath(v, true)
    ) {
      out[k.toLowerCase()] = v;
    } else {
      throw new Error("invalid manifest mapping");
    }
  }
  return out;
}

function parseTreeMappings(rawJson: string): Record<string, string> {
  const parsed = JSON.parse(rawJson);
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.tree)) {
    throw new Error("Git Trees response missing tree array");
  }
  if (parsed.truncated === true) throw new Error("refusing truncated Git Trees response");
  const paths: string[] = [];
  for (const entry of parsed.tree) {
    if (!entry || entry.type !== "blob" || typeof entry.path !== "string") continue;
    if (!isValidRepoRelPath(entry.path, true)) continue;
    const base = path.posix.basename(entry.path).toLowerCase();
    if (EXCLUDED_TREE_MD.has(base)) continue;
    paths.push(entry.path);
  }
  paths.sort();
  const out: Record<string, string> = {};
  for (const relPath of paths) {
    const stem = normalizeTreeStem(relPath);
    if (!stem) continue;
    if (!(stem in out)) {
      out[stem] = relPath;
    }
  }
  return out;
}

function sameSource(a: RemoteProfileConfig | undefined, b: RemoteProfileConfig): a is RemoteProfileConfig {
  return !!a && a.repo === b.repo && a.ref === b.ref && a.manifestPath === b.manifestPath;
}

function editState(profilesDir: string, edit: (state: ProfileState) => void): ProfileState {
  return withStateLock(profilesDir, () => {
    const { state, error } = readState(profilesDir);
    if (error) throw new Error(error);
    const current: ProfileState = state ?? { enabled: false, mappings: {} };
    const before = current.remote;
    const mappings = before?.mappings;
    edit(current);
    writeStateAtomic(profilesDir, current);
    if (before && !sameSource(current.remote, before)) removeRemoteDir(profilesDir);
    else if (current.remote && mappings !== current.remote.mappings) {
      pruneOrphanRemoteFiles(profilesDir, current.remote.files);
    }
    return current;
  });
}

function updateRemoteState(
  profilesDir: string,
  expected: RemoteProfileConfig,
  mutator: (remote: RemoteProfileConfig) => void,
): void {
  editState(profilesDir, (state) => {
    if (!sameSource(state.remote, expected) || state.remote.indexKind !== expected.indexKind ||
        state.remote.indexEtag !== expected.indexEtag) throw new Error("profile repository or index changed during sync");
    mutator(state.remote);
  });
}

function requestSignal(deadlineMs: number): AbortSignal {
  const remaining = deadlineMs - Date.now();
  if (remaining <= 0) throw new Error("profile fetch deadline exceeded");
  return AbortSignal.timeout(remaining);
}

async function refreshRemoteIndex(
  profilesDir: string,
  remote: RemoteProfileConfig,
  deadlineMs: number,
): Promise<{ ok: boolean; status: string; error: string | null }> {
  const manifestUrl = assertAllowedGitHubUrl(
    `${GITHUB_RAW_BASE}/${remote.repo}/${encodePathSegments(remote.ref)}/${encodePathSegments(remote.manifestPath)}`,
  );
  const manifestHeaders: Record<string, string> = { "User-Agent": "ocrun" };
  if (remote.indexKind === "manifest" && remote.indexEtag) {
    manifestHeaders["If-None-Match"] = remote.indexEtag;
  }
  let res: Response;
  try {
    res = await fetch(manifestUrl, {
      headers: manifestHeaders,
      signal: requestSignal(deadlineMs),
    });
    if (res.url) {
      assertAllowedGitHubUrl(res.url);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastError = msg;
    });
    return { ok: false, status: "error", error: msg };
  }
  if (res.status === 304 && manifestHeaders["If-None-Match"]) {
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastSyncMs = Date.now();
      r.lastError = "";
    });
    return { ok: true, status: "unchanged", error: null };
  }
  if (res.status === 200) {
    try {
      const body = await readBoundedText(res, MAX_INDEX_BYTES);
      const mappings = parseManifestMappings(body);
      const etag = res.headers.get("etag") ?? "";
      updateRemoteState(profilesDir, remote, (r) => {
        r.indexKind = "manifest";
        r.indexEtag = etag;
        r.mappings = mappings;
        const referenced = referencedRemotePaths(r);
        for (const key of Object.keys(r.files)) {
          if (!referenced.has(key)) delete r.files[key];
        }
        r.lastSyncMs = Date.now();
        r.lastError = "";
      });
      return { ok: true, status: "updated", error: null };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      updateRemoteState(profilesDir, remote, (r) => {
        r.lastError = msg;
      });
      return { ok: false, status: "error", error: msg };
    }
  }
  if (res.status !== 404) {
    const msg = `manifest fetch failed with HTTP ${res.status}`;
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastError = msg;
    });
    return { ok: false, status: "error", error: msg };
  }
  const treeUrl = assertAllowedGitHubUrl(
    `${GITHUB_API_BASE}/repos/${remote.repo}/git/trees/${encodePathSegments(remote.ref)}?recursive=1`,
  );
  const treeHeaders: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "ocrun",
  };
  if (remote.indexKind === "tree" && remote.indexEtag) {
    treeHeaders["If-None-Match"] = remote.indexEtag;
  }
  let treeRes: Response;
  try {
    treeRes = await fetch(treeUrl, {
      headers: treeHeaders,
      signal: requestSignal(deadlineMs),
    });
    if (treeRes.url) {
      assertAllowedGitHubUrl(treeRes.url);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastError = msg;
    });
    return { ok: false, status: "error", error: msg };
  }
  if (treeRes.status === 304 && treeHeaders["If-None-Match"]) {
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastSyncMs = Date.now();
      r.lastError = "";
    });
    return { ok: true, status: "unchanged", error: null };
  }
  if (treeRes.status === 200) {
    try {
      const body = await readBoundedText(treeRes, MAX_INDEX_BYTES);
      const mappings = parseTreeMappings(body);
      const etag = treeRes.headers.get("etag") ?? "";
      updateRemoteState(profilesDir, remote, (r) => {
        r.indexKind = "tree";
        r.indexEtag = etag;
        r.mappings = mappings;
        const referenced = referencedRemotePaths(r);
        for (const key of Object.keys(r.files)) {
          if (!referenced.has(key)) delete r.files[key];
        }
        r.lastSyncMs = Date.now();
        r.lastError = "";
      });
      return { ok: true, status: "updated", error: null };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      updateRemoteState(profilesDir, remote, (r) => {
        r.lastError = msg;
      });
      return { ok: false, status: "error", error: msg };
    }
  }
  const msg = `tree index fetch failed with HTTP ${treeRes.status}`;
  updateRemoteState(profilesDir, remote, (r) => {
    r.lastError = msg;
  });
  return { ok: false, status: "error", error: msg };
}

function cachedText(dir: string, rel: string, entry?: RemoteCachedFile): string | null {
  if (!entry || entry.localName !== remoteLocalName(rel)) return null;
  try {
    if (!fs.lstatSync(path.join(dir, `${entry.localName}.md`)).isFile()) return null;
    const { text } = readProfileTextFromDir(dir, entry.localName);
    return text && Buffer.byteLength(text) === entry.sizeBytes ? text : null;
  } catch {
    return null;
  }
}

async function fetchRemoteFile(
  profilesDir: string,
  remote: RemoteProfileConfig,
  relPath: string,
  deadlineMs: number,
  skipConditional = false,
  retried = false,
): Promise<{ status: "updated" | "unchanged" | "failed"; text: string | null; error: string | null }> {
  if (!isValidRepoRelPath(relPath, true)) {
    return { status: "failed", text: null, error: `invalid remote path: ${relPath}` };
  }
  const remoteDir = path.join(profilesDir, "remote");
  const localName = remoteLocalName(relPath);
  const existing = remote.files[relPath];
  const hasLocal = cachedText(remoteDir, relPath, existing) !== null;
  const url = assertAllowedGitHubUrl(
    `${GITHUB_RAW_BASE}/${remote.repo}/${encodePathSegments(remote.ref)}/${encodePathSegments(relPath)}`,
  );
  const headers: Record<string, string> = { "User-Agent": "ocrun" };
  if (!skipConditional && hasLocal && existing.etag) {
    headers["If-None-Match"] = existing.etag;
  }
  let res: Response;
  try {
    res = await fetch(url, {
      headers,
      signal: requestSignal(deadlineMs),
    });
    if (res.url) {
      assertAllowedGitHubUrl(res.url);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastError = msg;
    });
    return { status: "failed", text: null, error: msg };
  }
  if (res.status === 304) {
    const current = readState(profilesDir).state?.remote;
    if (!sameSource(current, remote) || !referencedRemotePaths(current).has(relPath)) {
      return { status: "failed", text: null, error: "profile reference changed during fetch" };
    }
    const entry = current.files[relPath];
    const text = headers["If-None-Match"] && entry?.etag === existing.etag
      ? cachedText(remoteDir, relPath, entry) : null;
    if (text) {
      updateRemoteState(profilesDir, remote, (r) => {
        if (!referencedRemotePaths(r).has(relPath) ||
            JSON.stringify(r.files[relPath]) !== JSON.stringify(existing)) {
          throw new Error("profile reference or cache changed during sync");
        }
        r.files[relPath].updatedMs = Date.now();
        r.lastError = "";
      });
      return { status: "unchanged", text, error: null };
    }
    if (!retried && Date.now() < deadlineMs) {
      return fetchRemoteFile(profilesDir, current, relPath, deadlineMs, true, true);
    }
  }
  if (res.status !== 200) {
    const msg = `remote file fetch failed (${relPath}): HTTP ${res.status}`;
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastError = msg;
    });
    return { status: "failed", text: null, error: msg };
  }
  try {
    const text = await readBoundedText(res, MAX_PROFILE_BYTES);
    if (text.trim().length === 0) {
      throw new Error(`remote profile is empty or whitespace-only: ${relPath}`);
    }
    const sizeBytes = Buffer.byteLength(text, "utf8");
    const etag = res.headers.get("etag") ?? "";
    const now = Date.now();
    updateRemoteState(profilesDir, remote, (r) => {
      if (!referencedRemotePaths(r).has(relPath) ||
          JSON.stringify(r.files[relPath]) !== JSON.stringify(existing)) {
        throw new Error("profile reference or cache changed during sync");
      }
      writeFileAtomic(remoteDir, `${localName}.md`, text);
      r.files[relPath] = { localName, etag, sizeBytes, updatedMs: now };
      r.lastError = "";
    });
    return { status: "updated", text, error: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, remote, (r) => {
      r.lastError = msg;
    });
    return { status: "failed", text: null, error: msg };
  }
}

type SyncCounts = {
  repo: string;
  ref: string;
  updated: number;
  unchanged: number;
  failed: number;
  error: string | null;
};

async function runFullSync(profilesDir: string, timeoutMs: number): Promise<SyncCounts> {
  const { state, error } = readState(profilesDir);
  if (!state || !state.remote) {
    return {
      repo: "",
      ref: "",
      updated: 0,
      unchanged: 0,
      failed: 0,
      error: error ?? "no remote profile repo configured",
    };
  }
  const deadlineMs = Date.now() + timeoutMs;
  const idx = await refreshRemoteIndex(profilesDir, state.remote, deadlineMs);
  if (!idx.ok) {
    return {
      repo: state.remote.repo,
      ref: state.remote.ref,
      updated: 0,
      unchanged: 0,
      failed: 1,
      error: idx.error,
    };
  }
  const refreshed = readState(profilesDir).state?.remote;
  if (!sameSource(refreshed, state.remote)) {
    return {
      repo: state.remote.repo,
      ref: state.remote.ref,
      updated: 0,
      unchanged: 0,
      failed: 1,
      error: "profile repository changed during sync",
    };
  }
  const uniquePaths = Array.from(referencedRemotePaths(refreshed)).sort();
  let updated = 0;
  let unchanged = 0;
  let failed = 0;
  let lastError: string | null = null;
  for (const relPath of uniquePaths) {
    const fileRes = await fetchRemoteFile(profilesDir, refreshed, relPath, Date.now() + timeoutMs);
    if (fileRes.status === "updated") updated += 1;
    else if (fileRes.status === "unchanged") unchanged += 1;
    else {
      failed += 1;
      lastError = fileRes.error;
    }
  }
  return { repo: refreshed.repo, ref: refreshed.ref, updated, unchanged, failed, error: lastError };
}

function formatStatus(
  state: ProfileState | null,
  diag?: HookDiagnostics,
  stateError?: string | null,
): string {
  let summary: string;
  if (!state) {
    summary = "ocprofile: disabled (no profiles configured)";
  } else {
    const count = Object.keys(state.mappings).length;
    const label = state.enabled ? "on" : "off";
    if (count === 0) {
      summary = `ocprofile: ${label} (0 mappings)`;
    } else {
      const pairs = Object.entries(state.mappings)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([prefix, name]) => `${prefix} -> ${name}`)
        .join(", ");
      summary = `ocprofile: ${label} (${count} mapping${count === 1 ? "" : "s"}: ${pairs})`;
    }
    if (state.remote) {
      summary += ` | remote: ${state.remote.repo}@${state.remote.ref} (${Object.keys(state.remote.files).length} cached, ${Object.keys(state.remote.mappings).length} mapped)`;
    }
  }
  if (!diag) return summary;
  const errText = stateError ?? diag.lastError ?? (state?.remote?.lastError || null);
  const parts = [
    summary,
    `hook calls: ${diag.hookCalls}`,
    `last model: ${diag.lastModel ?? "none"}`,
    `last outcome: ${diag.lastOutcome}`,
  ];
  if (errText) {
    parts.push(`last error: ${errText}`);
  }
  return parts.join(" | ");
}

export default Plugin.define({
  id: "ocrun.profiles",
  async setup(ctx) {
    const diag: HookDiagnostics = {
      hookCalls: 0,
      lastModel: null,
      lastOutcome: "never called",
      lastError: null,
    };
    const notifiedMissing = new Set<string>();
    let backgroundIndex: Promise<unknown> | null = null;
    const activeFiles = new Set<string>();
    let lastFailedIndexAttemptMs = 0;

    const canAttemptIndexRefresh = (nowMs: number) =>
      lastFailedIndexAttemptMs === 0 || nowMs - lastFailedIndexAttemptMs >= INDEX_ERROR_BACKOFF_MS;

    const refreshIndexTracked = async (
      profilesDir: string,
      remote: RemoteProfileConfig,
      deadlineMs: number,
    ) => {
      const idx = await refreshRemoteIndex(profilesDir, remote, deadlineMs)
        .catch((err) => ({ ok: false, status: "error", error: String(err) }));
      lastFailedIndexAttemptMs = idx.ok ? 0 : Date.now();
      return idx;
    };

    const triggerBackgroundSync = (
      profilesDir: string,
      model?: { providerID: string; id: string },
    ) => {
      void (async () => {
        const current = readState(profilesDir).state?.remote;
        if (!current) return;
        const now = Date.now();
        if (now - current.lastSyncMs >= SYNC_COOLDOWN_MS && canAttemptIndexRefresh(now)) {
          backgroundIndex ??= refreshIndexTracked(profilesDir, current, now + MANUAL_SYNC_TIMEOUT_MS)
            .finally(() => { backgroundIndex = null; });
          await backgroundIndex;
        }
        const state = readState(profilesDir).state;
        if (!state?.enabled || !sameSource(state.remote, current)) return;
        const refreshed = state.remote;
        const referenced = referencedRemotePaths(refreshed);
        const targets = model
          ? [matchRemoteProfile(model.providerID, model.id, refreshed)]
          : Object.keys(refreshed.files).sort();
        for (const relPath of targets) {
          if (!relPath || !referenced.has(relPath) || activeFiles.has(relPath)) continue;
          const cached = refreshed.files[relPath];
          if (cached && Date.now() - cached.updatedMs < SYNC_COOLDOWN_MS) continue;
          activeFiles.add(relPath);
          try {
            await fetchRemoteFile(profilesDir, refreshed, relPath, Date.now() + MANUAL_SYNC_TIMEOUT_MS);
          } finally {
            activeFiles.delete(relPath);
          }
        }
      })().catch(() => {});
    };

    const emitMissingNotice = (
      profilesDir: string,
      sessionID: string | undefined,
      providerID: string,
      modelID: string,
      repo: string | null,
    ) => {
      if (!sessionID) return;
      const key = `${sessionID}::${providerID.toLowerCase()}/${modelID.toLowerCase()}`;
      if (notifiedMissing.has(key)) return;
      const model = `${providerID}/${modelID}`;
      const message = repo
        ? `No profile found locally or in ${repo} for ${providerID}/${modelID}. Add one with: ocrun profile set ${modelID} <path-to-md>`
        : `No profile found locally for ${providerID}/${modelID}. Add one with: ocrun profile set ${modelID} <path-to-md>`;
      try {
        withStateLock(profilesDir, () => {
          const pending = readNotices(path.join(profilesDir, LAST_NOTICE_FILE))
            .filter((n) => n.model?.toLowerCase() !== model.toLowerCase() && n.message !== message);
          pending.push({ id: crypto.randomUUID(), model, message, ts: Date.now() });
          writeFileAtomic(profilesDir, LAST_NOTICE_FILE, JSON.stringify(pending.slice(-5)) + "\n");
        });
        notifiedMissing.add(key);
      } catch {}
    };

    const formatRepoSummary = (remote: RemoteProfileConfig | undefined): string => {
      if (!remote) return "ocprofile repo: none configured";
      const pinEntries = Object.entries(remote.pins).sort(([a], [b]) => a.localeCompare(b));
      const base = `ocprofile repo: ${remote.repo}@${remote.ref} (manifest: ${remote.manifestPath}, index: ${remote.indexKind || "none"}, ${Object.keys(remote.files).length} cached, ${Object.keys(remote.mappings).length} mapped, ${pinEntries.length} pinned)`;
      const parts = [base];
      if (pinEntries.length > 0) {
        parts.push(`pins: ${pinEntries.map(([p, rel]) => `${p} -> ${rel}`).join(", ")}`);
      }
      if (remote.lastError) {
        parts.push(`last error: ${remote.lastError}`);
      }
      return parts.join(" | ");
    };

    await ctx.session.hook("context", async (event) => {
      diag.hookCalls += 1;
      const model = event.model;
      const hasModel =
        Boolean(model) && typeof model.providerID === "string" && typeof model.id === "string";
      diag.lastModel = hasModel ? `${model.providerID}/${model.id}` : null;

      const profilesDir = resolveProfilesDir();
      const { state, error: stateError } = readState(profilesDir);
      if (!state || !state.enabled) {
        diag.lastOutcome = "skipped (off)";
        diag.lastError = stateError;
        return;
      }
      if (!hasModel) {
        diag.lastOutcome = "no match";
        diag.lastError = "event.model missing providerID/id";
        return;
      }

      // 1. Manual local mappings always take precedence.
      const localName = matchPrefixMap(model.providerID, model.id, state.mappings);
      if (localName) {
        const { text, error } = readProfileTextFromDir(profilesDir, localName);
        if (!text) {
          diag.lastOutcome = `read error (${localName})`;
          diag.lastError = error;
          return;
        }
        event.system.push({ type: "text", text });
        diag.lastOutcome = `matched ${localName}`;
        diag.lastError = null;
        return;
      }

      // 2. Remote repository fallback (only when configured).
      if (!state.remote) {
        diag.lastOutcome = `missing: no profile for ${model.providerID}/${model.id}`;
        diag.lastError = null;
        emitMissingNotice(profilesDir, event.sessionID, model.providerID, model.id, null);
        return;
      }

      const remoteDir = path.join(profilesDir, "remote");
      const now = Date.now();
      let matchedRel = matchRemoteProfile(model.providerID, model.id, state.remote);
      let brokenCachedRel: string | null = null;
      if (matchedRel) {
        const cached = state.remote.files[matchedRel];
        if (cached) {
          const text = cachedText(remoteDir, matchedRel, cached);
          if (text) {
            event.system.push({ type: "text", text });
            diag.lastOutcome = `matched remote ${matchedRel}`;
            diag.lastError = null;
            if (
              now - cached.updatedMs >= SYNC_COOLDOWN_MS ||
              (now - state.remote.lastSyncMs >= SYNC_COOLDOWN_MS && canAttemptIndexRefresh(now))
            ) {
              triggerBackgroundSync(profilesDir, {
                providerID: model.providerID,
                id: model.id,
              });
            }
            return;
          }
          brokenCachedRel = matchedRel;
        }
      }

      // Case B: bounded single fetch (4s total deadline) when uncached or index is empty/stale.
      const deadlineMs = Date.now() + CONTEXT_FETCH_TIMEOUT_MS;
      let currentRemote = state.remote;
      if (
        (Object.keys(currentRemote.mappings).length === 0 ||
          now - currentRemote.lastSyncMs >= SYNC_COOLDOWN_MS) &&
        canAttemptIndexRefresh(now)
      ) {
        await refreshIndexTracked(profilesDir, currentRemote, deadlineMs);
        const refreshed = readState(profilesDir).state;
        if (!refreshed?.enabled || !sameSource(refreshed.remote, currentRemote)) return;
        currentRemote = refreshed.remote;
        matchedRel = matchRemoteProfile(model.providerID, model.id, currentRemote);
      }

      if (matchedRel) {
        const fetched = await fetchRemoteFile(
          profilesDir,
          currentRemote,
          matchedRel,
          deadlineMs,
          matchedRel === brokenCachedRel,
        ).catch((err) => ({ text: null, error: String(err) }));
        const latest = readState(profilesDir).state;
        if (!latest?.enabled || !sameSource(latest.remote, currentRemote) ||
            matchPrefixMap(model.providerID, model.id, latest.mappings) ||
            matchRemoteProfile(model.providerID, model.id, latest.remote) !== matchedRel) return;
        if (fetched.text) {
          event.system.push({ type: "text", text: fetched.text });
          diag.lastOutcome = `matched remote ${matchedRel}`;
          diag.lastError = null;
          return;
        }
        diag.lastOutcome = `missing: no profile for ${model.providerID}/${model.id}`;
        diag.lastError = fetched.error;
        emitMissingNotice(
          profilesDir,
          event.sessionID,
          model.providerID,
          model.id,
          currentRemote.repo,
        );
        return;
      }

      // Case C: no match locally or remotely.
      diag.lastOutcome = `missing: no profile for ${model.providerID}/${model.id}`;
      diag.lastError = null;
      emitMissingNotice(
        profilesDir,
        event.sessionID,
        model.providerID,
        model.id,
        currentRemote.repo,
      );
    });

    await ctx.command.transform((editor) => {
      const commandMessage = async (rawArg: string): Promise<string> => {
        const profilesDir = resolveProfilesDir();
        const arg = rawArg.toLowerCase();
        let message: string;
        try {
          if (arg === "on" || arg === "off" || arg === "toggle") {
            const next = editState(profilesDir, (current) => {
              current.enabled = arg === "toggle" ? !current.enabled : arg === "on";
            });
            if (next.enabled && next.remote) {
              triggerBackgroundSync(profilesDir);
            }
            message = formatStatus(next, diag);
          } else if (arg === "sync") {
            const res = await runFullSync(profilesDir, MANUAL_SYNC_TIMEOUT_MS);
            lastFailedIndexAttemptMs = res.error ? Date.now() : 0;
            if (!res.repo) {
              message = `ocprofile sync: ${res.error ?? "no remote profile repo configured"}`;
            } else {
              message = `ocprofile sync (${res.repo}@${res.ref}): ${res.updated} updated, ${res.unchanged} unchanged, ${res.failed} failed`;
              if (res.error) message += ` | error: ${res.error}`;
            }
          } else if (arg === "repo show") {
            message = formatRepoSummary(readState(profilesDir).state?.remote);
          } else if (arg === "repo clear") {
            let hadRemote = false;
            editState(profilesDir, (current) => {
              hadRemote = !!current.remote;
              delete current.remote;
            });
            message = hadRemote ? "ocprofile repo cleared" : "ocprofile repo: none configured";
          } else if (arg === "repo set" || /^repo\s+set\s+/i.test(rawArg)) {
            const usage = "Usage: /ocprofile repo set <repo> [--ref <ref>] [--manifest <path>] or /ocprofile repo set <repo> [ref] [manifest]";
            const [, , source, ...args] = rawArg.split(/\s+/);
            if (!source || source.startsWith("-")) return usage;
            const repo = normalizeGitHubRepo(source);
            let ref, manifestPath;
            if (args.some((arg) => arg.startsWith("-"))) {
              const flags = new Map<string, string>();
              for (let i = 0; i < args.length; i += 2) {
                const flag = args[i], value = args[i + 1];
                if (flag !== "--ref" && flag !== "--manifest") return usage;
                if (!value || value.startsWith("-") || flags.has(flag)) return usage;
                flags.set(flag, value);
              }
              ref = flags.get("--ref");
              manifestPath = flags.get("--manifest");
            } else {
              if (args.length > 2) return usage;
              [ref, manifestPath] = args;
            }
            ref ??= "main";
            manifestPath ??= "manifest.json";
            if (!repo) {
              message = "ocprofile repo set: invalid repository (expected owner/repo or https://github.com/owner/repo)";
            } else if (!isValidRef(ref)) {
              message = "ocprofile repo set: invalid git ref";
            } else if (!isValidRepoRelPath(manifestPath, false)) {
              message = "ocprofile repo set: invalid manifest path";
            } else {
              const nextRemote = editState(profilesDir, (current) => {
                if (current.remote?.repo === repo && current.remote.ref === ref &&
                    current.remote.manifestPath === manifestPath) return;
                current.remote = {
                  repo,
                  ref,
                  manifestPath,
                  indexEtag: "",
                  indexKind: "",
                  lastSyncMs: 0,
                  lastError: "",
                  mappings: {},
                  pins: {},
                  files: {},
                };
              }).remote!;
              const idx = await refreshIndexTracked(
                profilesDir,
                nextRemote,
                Date.now() + MANUAL_SYNC_TIMEOUT_MS,
              );
              const refreshed = readState(profilesDir).state?.remote ?? nextRemote;
              message = idx.ok
                ? `ocprofile repo saved: ${refreshed.repo}@${refreshed.ref} (index ${idx.status}: ${Object.keys(refreshed.mappings).length} mapped)`
                : `ocprofile repo saved: ${refreshed.repo}@${refreshed.ref} (index sync failed: ${idx.error ?? "unknown error"})`;
            }
          } else if (/^repo\s+pin\s+/i.test(rawArg)) {
            const rest = rawArg.replace(/^repo\s+pin\s+/i, "").trim();
            const match = rest.match(/^(\S+)\s+(.+)$/);
            const current = readState(profilesDir).state;
            if (!current || !current.remote) {
              message = "ocprofile repo pin: no remote profile repo configured";
            } else if (!match) {
              message = "Usage: /ocprofile repo pin <model-prefix> <repo-rel-path>";
            } else {
              const rawPrefix = match[1];
              const relPath = match[2].trim();
              if (
                rawPrefix.startsWith("-") ||
                /[\s\x00-\x1f\x7f]/.test(rawPrefix)
              ) {
                message = "ocprofile repo pin: invalid model prefix";
              } else if (!isValidRepoRelPath(relPath, true)) {
                message = "ocprofile repo pin: invalid remote .md path";
              } else {
                const prefix = rawPrefix.toLowerCase();
                updateRemoteState(profilesDir, current.remote, (remote) => {
                  remote.pins[prefix] = relPath;
                });
                message = `ocprofile repo pinned: ${prefix} -> ${relPath}`;
              }
            }
          } else if (/^repo\s+unpin\s+/i.test(rawArg)) {
            const rawPrefix = rawArg.replace(/^repo\s+unpin\s+/i, "").trim();
            const current = readState(profilesDir).state;
            if (!current || !current.remote) {
              message = "ocprofile repo unpin: no remote profile repo configured";
            } else if (!rawPrefix || rawPrefix.startsWith("-") || /[\s\x00-\x1f\x7f]/.test(rawPrefix)) {
              message = "ocprofile repo unpin: invalid model prefix";
            } else {
              const prefix = rawPrefix.toLowerCase();
              if (!(prefix in current.remote.pins)) {
                message = `ocprofile repo unpin: no pin found for '${prefix}'`;
              } else {
                updateRemoteState(profilesDir, current.remote, (remote) => {
                  delete remote.pins[prefix];
                });
                message = `ocprofile repo unpinned: ${prefix}`;
              }
            }
          } else if (arg === "" || arg === "status") {
            const { state, error } = readState(profilesDir);
            message = formatStatus(state, diag, error);
          } else {
            message =
              "Usage: /ocprofile [on|off|toggle|sync|status|repo set|pin|unpin|show|clear]";
          }
          return message;
        } catch (err) {
          return `ocprofile: ${String(err)}`;
        }
      };
      editor.add({
        name: "ocprofile",
        description:
          "Manage ocrun per-model instruction profiles [on|off|toggle|sync|status|repo set|pin|unpin|show|clear]",
        execute: async (input) => {
          const message = await commandMessage((input.prompt?.text ?? "").trim());
          await ctx.session.synthetic({
            sessionID: input.sessionID,
            delivery: input.delivery,
            text: message,
            description: message,
            resume: false,
            metadata: { source: "ocrun.profiles" },
          });
        },
      });
    });
  },
});
