use crate::*;
use net_trust::{agent_config_for, build_agent, with_external_buffers};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_PROFILE_BYTES: usize = 64 * 1024;
const MAX_INDEX_BYTES: usize = 512 * 1024;
const GITHUB_API_BASE: &str = "https://api.github.com";
const GITHUB_RAW_BASE: &str = "https://raw.githubusercontent.com";
const DEFAULT_REMOTE_REF: &str = "main";
const DEFAULT_REMOTE_MANIFEST: &str = "manifest.json";
const PROFILES_DIR_NAME: &str = "profiles";
const PROFILES_REMOTE_DIR_NAME: &str = "remote";
const PROFILE_PLUGIN_REL_PATH: &str = "opencode/plugins/ocrun-profiles/index.ts";
const PROFILE_TUI_PLUGIN_REL_PATH: &str = "opencode/plugins/ocrun-profiles/tui.tsx";
const SYNC_TIMEOUT_SECS: u64 = 10;
const EXCLUDED_TREE_MD: &[&str] = &[
    "readme.md",
    "agents.md",
    "changelog.md",
    "contributing.md",
    "license.md",
];
static PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) const PROFILE_PLUGIN_SOURCE: &str = r##"import { Plugin } from "@opencode/plugin";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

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
    const raw = fs.readFileSync(path.join(profilesDir, "state.json"), "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") {
      return { state: null, error: "state.json is not an object" };
    }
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
    const state: ProfileState = remote ? { enabled, mappings, remote } : { enabled, mappings };
    return { state, error: null };
  } catch (err: any) {
    if (err && err.code === "ENOENT") {
      return { state: null, error: null };
    }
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
    const text = fs.readFileSync(resolvedFile, "utf8");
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
  const source =
    parsed.mappings && typeof parsed.mappings === "object" && !Array.isArray(parsed.mappings)
      ? (parsed.mappings as Record<string, unknown>)
      : (parsed as Record<string, unknown>);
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
    }
  }
  return out;
}

function parseTreeMappings(rawJson: string): Record<string, string> {
  const parsed = JSON.parse(rawJson);
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.tree)) {
    throw new Error("Git Trees response missing tree array");
  }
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

function updateRemoteState(
  profilesDir: string,
  mutator: (remote: RemoteProfileConfig) => void,
): RemoteProfileConfig | undefined {
  const { state } = readState(profilesDir);
  if (!state || !state.remote) return undefined;
  mutator(state.remote);
  writeStateAtomic(profilesDir, state);
  return state.remote;
}

async function refreshRemoteIndex(
  profilesDir: string,
  remote: RemoteProfileConfig,
  deadlineMs: number,
): Promise<{ ok: boolean; status: string; error: string | null }> {
  const remaining = () => Math.max(250, deadlineMs - Date.now());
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
      signal: AbortSignal.timeout(remaining()),
    });
    if (res.url) {
      assertAllowedGitHubUrl(res.url);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, (r) => {
      r.lastError = msg;
    });
    return { ok: false, status: "error", error: msg };
  }
  if (res.status === 304) {
    updateRemoteState(profilesDir, (r) => {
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
      const updatedRemote = updateRemoteState(profilesDir, (r) => {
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
      if (updatedRemote) pruneOrphanRemoteFiles(profilesDir, updatedRemote.files);
      return { ok: true, status: "updated", error: null };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      updateRemoteState(profilesDir, (r) => {
        r.lastError = msg;
      });
      return { ok: false, status: "error", error: msg };
    }
  }
  if (res.status !== 404) {
    const msg = `manifest fetch failed with HTTP ${res.status}`;
    updateRemoteState(profilesDir, (r) => {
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
      signal: AbortSignal.timeout(remaining()),
    });
    if (treeRes.url) {
      assertAllowedGitHubUrl(treeRes.url);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, (r) => {
      r.lastError = msg;
    });
    return { ok: false, status: "error", error: msg };
  }
  if (treeRes.status === 304) {
    updateRemoteState(profilesDir, (r) => {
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
      const updatedRemote = updateRemoteState(profilesDir, (r) => {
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
      if (updatedRemote) pruneOrphanRemoteFiles(profilesDir, updatedRemote.files);
      return { ok: true, status: "updated", error: null };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      updateRemoteState(profilesDir, (r) => {
        r.lastError = msg;
      });
      return { ok: false, status: "error", error: msg };
    }
  }
  const msg = `tree index fetch failed with HTTP ${treeRes.status}`;
  updateRemoteState(profilesDir, (r) => {
    r.lastError = msg;
  });
  return { ok: false, status: "error", error: msg };
}

async function fetchRemoteFile(
  profilesDir: string,
  remote: RemoteProfileConfig,
  relPath: string,
  deadlineMs: number,
  skipConditional = false,
): Promise<{ status: "updated" | "unchanged" | "failed"; text: string | null; error: string | null }> {
  if (!isValidRepoRelPath(relPath, true)) {
    return { status: "failed", text: null, error: `invalid remote path: ${relPath}` };
  }
  const remoteDir = path.join(profilesDir, "remote");
  const localName = remoteLocalName(relPath);
  const existing = remote.files[relPath];
  const hasLocal =
    existing &&
    isValidProfileName(existing.localName) &&
    fs.existsSync(path.join(remoteDir, `${existing.localName}.md`));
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
      signal: AbortSignal.timeout(Math.max(250, deadlineMs - Date.now())),
    });
    if (res.url) {
      assertAllowedGitHubUrl(res.url);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, (r) => {
      r.lastError = msg;
    });
    return { status: "failed", text: null, error: msg };
  }
  if (res.status === 304) {
    return { status: "unchanged", text: null, error: null };
  }
  if (res.status !== 200) {
    const msg = `remote file fetch failed (${relPath}): HTTP ${res.status}`;
    updateRemoteState(profilesDir, (r) => {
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
    writeFileAtomic(remoteDir, `${localName}.md`, text);
    const etag = res.headers.get("etag") ?? "";
    const now = Date.now();
    updateRemoteState(profilesDir, (r) => {
      r.files[relPath] = { localName, etag, sizeBytes, updatedMs: now };
      r.lastError = "";
    });
    return { status: "updated", text, error: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateRemoteState(profilesDir, (r) => {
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
  const { state } = readState(profilesDir);
  if (!state || !state.remote) {
    return {
      repo: "",
      ref: "",
      updated: 0,
      unchanged: 0,
      failed: 0,
      error: "no remote profile repo configured",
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
  if (!refreshed) {
    return {
      repo: state.remote.repo,
      ref: state.remote.ref,
      updated: 0,
      unchanged: 0,
      failed: 0,
      error: null,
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
  const finalRemote = readState(profilesDir).state?.remote;
  if (finalRemote) {
    pruneOrphanRemoteFiles(profilesDir, finalRemote.files);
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
    let activeSync: Promise<unknown> | null = null;
    let lastFailedIndexAttemptMs = 0;

    const canAttemptIndexRefresh = (nowMs: number) =>
      lastFailedIndexAttemptMs === 0 || nowMs - lastFailedIndexAttemptMs >= INDEX_ERROR_BACKOFF_MS;

    const refreshIndexTracked = async (
      profilesDir: string,
      remote: RemoteProfileConfig,
      deadlineMs: number,
    ) => {
      const idx = await refreshRemoteIndex(profilesDir, remote, deadlineMs);
      lastFailedIndexAttemptMs = idx.ok ? 0 : Date.now();
      return idx;
    };

    const triggerBackgroundSync = (
      profilesDir: string,
      model?: { providerID: string; id: string },
    ) => {
      if (activeSync) return;
      if (!canAttemptIndexRefresh(Date.now())) return;
      activeSync = (async () => {
        const current = readState(profilesDir).state?.remote;
        if (!current) return;
        const idx = await refreshIndexTracked(
          profilesDir,
          current,
          Date.now() + MANUAL_SYNC_TIMEOUT_MS,
        );
        if (!idx.ok) return;
        const refreshed = readState(profilesDir).state?.remote;
        if (!refreshed) return;
        if (model) {
          const resolvedRel = matchRemoteProfile(model.providerID, model.id, refreshed);
          if (resolvedRel) {
            await fetchRemoteFile(
              profilesDir,
              refreshed,
              resolvedRel,
              Date.now() + MANUAL_SYNC_TIMEOUT_MS,
            );
          }
          return;
        }
        const referenced = referencedRemotePaths(refreshed);
        const cachedTargets = Object.keys(refreshed.files)
          .filter((rel) => referenced.has(rel))
          .sort();
        for (const relPath of cachedTargets) {
          await fetchRemoteFile(
            profilesDir,
            refreshed,
            relPath,
            Date.now() + MANUAL_SYNC_TIMEOUT_MS,
          );
        }
      })()
        .catch(() => {})
        .finally(() => {
          activeSync = null;
        });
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
      notifiedMissing.add(key);
      const message = repo
        ? `No profile found locally or in ${repo} for ${providerID}/${modelID}. Add one with: ocrun profile set ${modelID} <path-to-md>`
        : `No profile found locally for ${providerID}/${modelID}. Add one with: ocrun profile set ${modelID} <path-to-md>`;
      try {
        writeFileAtomic(
          profilesDir,
          LAST_NOTICE_FILE,
          JSON.stringify({ id: crypto.randomUUID(), message, ts: Date.now() }) + "\n",
        );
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
          const { text } = readProfileTextFromDir(remoteDir, cached.localName);
          if (text) {
            event.system.push({ type: "text", text });
            diag.lastOutcome = `matched remote ${matchedRel}`;
            diag.lastError = null;
            if (
              now - state.remote.lastSyncMs >= SYNC_COOLDOWN_MS &&
              canAttemptIndexRefresh(now)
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
        currentRemote = readState(profilesDir).state?.remote ?? currentRemote;
        matchedRel = matchRemoteProfile(model.providerID, model.id, currentRemote);
      }

      if (matchedRel) {
        const fetched = await fetchRemoteFile(
          profilesDir,
          currentRemote,
          matchedRel,
          deadlineMs,
          matchedRel === brokenCachedRel,
        );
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
      editor.add({
        name: "ocprofile",
        description:
          "Manage ocrun per-model instruction profiles [on|off|toggle|sync|status|repo set|pin|unpin|show|clear]",
        execute: async (input) => {
          const profilesDir = resolveProfilesDir();
          const rawArg = (input.prompt?.text ?? "").trim();
          const arg = rawArg.toLowerCase();
          let message: string;
          if (arg === "on" || arg === "off" || arg === "toggle") {
            const { state: existing } = readState(profilesDir);
            const current = existing ?? { enabled: false, mappings: {} };
            const nextEnabled = arg === "toggle" ? !current.enabled : arg === "on";
            const next: ProfileState = current.remote
              ? { enabled: nextEnabled, mappings: current.mappings, remote: current.remote }
              : { enabled: nextEnabled, mappings: current.mappings };
            writeStateAtomic(profilesDir, next);
            if (
              nextEnabled &&
              next.remote &&
              Date.now() - next.remote.lastSyncMs >= SYNC_COOLDOWN_MS
            ) {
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
            const current = readState(profilesDir).state ?? { enabled: false, mappings: {} };
            const hadRemote = Boolean(current.remote);
            writeStateAtomic(profilesDir, {
              enabled: current.enabled,
              mappings: current.mappings,
            });
            removeRemoteDir(profilesDir);
            message = hadRemote ? "ocprofile repo cleared" : "ocprofile repo: none configured";
          } else if (/^repo\s+set\s+/i.test(rawArg)) {
            const rest = rawArg.replace(/^repo\s+set\s+/i, "").trim();
            const parts = rest.split(/\s+/);
            const repo = normalizeGitHubRepo(parts[0] ?? "");
            const ref = parts[1] ?? "main";
            const manifestPath = parts[2] ?? "manifest.json";
            if (!repo) {
              message = "ocprofile repo set: invalid repository (expected owner/repo or https://github.com/owner/repo)";
            } else if (!isValidRef(ref)) {
              message = "ocprofile repo set: invalid git ref";
            } else if (!isValidRepoRelPath(manifestPath, false)) {
              message = "ocprofile repo set: invalid manifest path";
            } else if (parts.length > 3) {
              message = "Usage: /ocprofile repo set <owner/repo-or-github-url> [ref] [manifest]";
            } else {
              const current = readState(profilesDir).state ?? { enabled: false, mappings: {} };
              const sameRepo =
                current.remote &&
                current.remote.repo === repo &&
                current.remote.ref === ref &&
                current.remote.manifestPath === manifestPath;
              const nextRemote: RemoteProfileConfig = sameRepo
                ? current.remote!
                : {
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
              if (!sameRepo) removeRemoteDir(profilesDir);
              writeStateAtomic(profilesDir, {
                enabled: current.enabled,
                mappings: current.mappings,
                remote: nextRemote,
              });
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
                current.remote.pins[prefix] = relPath;
                writeStateAtomic(profilesDir, current);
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
                delete current.remote.pins[prefix];
                writeStateAtomic(profilesDir, current);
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
"##;

pub(crate) const PROFILE_TUI_PLUGIN_SOURCE: &str = r##"/** @jsxImportSource @opentui/solid */
import { Plugin } from "@opencode/plugin/tui";
import { createSignal, onCleanup } from "solid-js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

function resolveProfilesDir(): string {
  const fromEnv = process.env.OCRUN_PROFILES_DIR;
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, "../../../../../profiles");
}

function readRawState(profilesDir: string): Record<string, any> {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(profilesDir, "state.json"), "utf8"));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {}
  return { enabled: false, mappings: {} };
}

function readEnabled(profilesDir: string): boolean {
  return readRawState(profilesDir).enabled === true;
}

function readLastNotice(profilesDir: string): { id: string; message: string; ts: number } | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(profilesDir, ".last-notice.json"), "utf8"));
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.id === "string" &&
      parsed.id.length > 0 &&
      typeof parsed.message === "string" &&
      parsed.message.length > 0
    ) {
      return {
        id: parsed.id,
        message: parsed.message,
        ts: typeof parsed.ts === "number" ? parsed.ts : 0,
      };
    }
  } catch {}
  return null;
}

function writeFileAtomic(targetDir: string, targetName: string, body: string): void {
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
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

function toggleStateAtomic(profilesDir: string): boolean {
  const current = readRawState(profilesDir);
  const next = { ...current, enabled: current.enabled !== true };
  if (!next.mappings || typeof next.mappings !== "object" || Array.isArray(next.mappings)) {
    next.mappings = {};
  }
  writeFileAtomic(profilesDir, "state.json", JSON.stringify(next, null, 2) + "\n");
  return next.enabled;
}

export default Plugin.define({
  id: "ocrun.profiles.tui",
  setup(ctx) {
    const profilesDir = resolveProfilesDir();
    const [enabled, setEnabled] = createSignal(readEnabled(profilesDir));
    const initialNotice = readLastNotice(profilesDir);
    let lastShownNoticeId: string | null =
      initialNotice && initialNotice.ts < Date.now() - 5_000 ? initialNotice.id : null;
    const refresh = () => {
      setEnabled(readEnabled(profilesDir));
      const notice = readLastNotice(profilesDir);
      if (notice && notice.id !== lastShownNoticeId) {
        lastShownNoticeId = notice.id;
        ctx.ui.toast.show({
          title: "ocrun profiles",
          message: notice.message,
          variant: "warning",
        });
      }
    };
    const timer = setInterval(refresh, 1000);
    onCleanup(() => clearInterval(timer));

    const Badge = () => (
      <box flexShrink={0} paddingLeft={1}>
        <text
          fg={
            enabled()
              ? (ctx.theme.text.feedback?.success?.base ?? ctx.theme.text.base)
              : ctx.theme.text.muted
          }
        >
          {enabled() ? "Profiles: ON" : "Profiles: OFF"}
        </text>
      </box>
    );

    // Mount only in prompt.footer.status; opencode v2.7.0 mounts both home.footer.status and
    // prompt.footer.status simultaneously on the empty home screen.
    ctx.ui.slot({ append: "prompt.footer.status", render: Badge });
    ctx.ui.slot({
      append: "app",
      render() {
        return ctx.keymap.layer(() => ({
          mode: "global",
          commands: [
            {
              id: "ocrun.profiles.toggle",
              title: "Toggle ocrun profiles",
              description: "Toggle per-model instruction profiles on or off",
              group: "Session",
              palette: true,
              run() {
                const next = toggleStateAtomic(profilesDir);
                setEnabled(next);
                ctx.ui.toast.show({
                  title: "ocrun profiles",
                  message: next ? "Profiles: ON" : "Profiles: OFF",
                  variant: "info",
                });
              },
            },
          ],
        }));
      },
    });
  },
});
"##;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ProfileState {
    pub(crate) enabled: bool,
    pub(crate) mappings: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) remote: Option<RemoteProfileConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct RemoteProfileConfig {
    pub(crate) repo: String,
    #[serde(rename = "ref")]
    pub(crate) git_ref: String,
    pub(crate) manifest_path: String,
    pub(crate) index_etag: String,
    pub(crate) index_kind: String,
    pub(crate) last_sync_ms: i64,
    pub(crate) last_error: String,
    pub(crate) mappings: BTreeMap<String, String>,
    pub(crate) pins: BTreeMap<String, String>,
    pub(crate) files: BTreeMap<String, RemoteCachedFile>,
}

impl Default for RemoteProfileConfig {
    fn default() -> Self {
        Self {
            repo: String::new(),
            git_ref: DEFAULT_REMOTE_REF.to_owned(),
            manifest_path: DEFAULT_REMOTE_MANIFEST.to_owned(),
            index_etag: String::new(),
            index_kind: String::new(),
            last_sync_ms: 0,
            last_error: String::new(),
            mappings: BTreeMap::new(),
            pins: BTreeMap::new(),
            files: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct RemoteCachedFile {
    pub(crate) local_name: String,
    pub(crate) etag: String,
    pub(crate) size_bytes: usize,
    pub(crate) updated_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteSyncReport {
    pub(crate) repo: String,
    pub(crate) git_ref: String,
    pub(crate) updated: usize,
    pub(crate) unchanged: usize,
    pub(crate) failed: usize,
    pub(crate) mappings: usize,
    pub(crate) cached: usize,
    pub(crate) last_error: String,
}

#[derive(Clone, Debug)]
pub(crate) struct RemoteEndpoints {
    pub(crate) api_base: String,
    pub(crate) raw_base: String,
}

fn github_endpoints() -> RemoteEndpoints {
    RemoteEndpoints {
        api_base: GITHUB_API_BASE.to_owned(),
        raw_base: GITHUB_RAW_BASE.to_owned(),
    }
}

pub(crate) fn profiles_dir(base: &Path) -> PathBuf {
    base.join(PROFILES_DIR_NAME)
}

pub(crate) fn profiles_remote_dir(base: &Path) -> PathBuf {
    profiles_dir(base).join(PROFILES_REMOTE_DIR_NAME)
}

pub(crate) fn profiles_state_path(base: &Path) -> PathBuf {
    profiles_dir(base).join("state.json")
}

pub(crate) fn profile_file_path(base: &Path, name: &str) -> PathBuf {
    profiles_dir(base).join(format!("{name}.md"))
}

pub(crate) fn remote_profile_file_path(base: &Path, local_name: &str) -> PathBuf {
    profiles_remote_dir(base).join(format!("{local_name}.md"))
}

pub(crate) fn profile_plugin_path(base: &Path) -> PathBuf {
    engine_dir(base, "config").join(PROFILE_PLUGIN_REL_PATH)
}

pub(crate) fn profile_tui_plugin_path(base: &Path) -> PathBuf {
    engine_dir(base, "config").join(PROFILE_TUI_PLUGIN_REL_PATH)
}

/// Validates a profile name (file stem without `.md`). Allows only ASCII letters, digits, `.`,
/// `_`, and `-`, up to 48 chars; rejects empty, leading `-`, leading/trailing `.`, `..`, path
/// separators, whitespace, and control characters.
pub(crate) fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("profile name cannot be empty".into());
    }
    if name.len() > 48 {
        return Err("profile name cannot exceed 48 characters".into());
    }
    if name.starts_with('-') {
        return Err("profile name cannot start with '-'".into());
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err("profile name cannot start/end with '.' or contain '..'".into());
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("profile name cannot contain whitespace or control characters".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(
            "profile name may only contain ASCII letters, digits, '.', '_', and '-'".into(),
        );
    }
    Ok(())
}

/// Validates and lowercases a model ID prefix string. Rejects empty values, leading `-`,
/// whitespace, and control characters.
pub(crate) fn validate_model_prefix(prefix: &str) -> Result<String, String> {
    if prefix.is_empty() {
        return Err("model prefix cannot be empty".into());
    }
    if prefix.starts_with('-') {
        return Err("model prefix cannot start with '-'".into());
    }
    if prefix.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("model prefix cannot contain whitespace or control characters".into());
    }
    Ok(prefix.to_ascii_lowercase())
}

fn validate_profile_source_path(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("profile file path cannot be empty".into());
    }
    if raw.starts_with('-') {
        return Err("profile file path cannot start with '-'".into());
    }
    if raw
        .chars()
        .any(|c| matches!(c, '\n' | '\r') || c.is_control())
    {
        return Err("profile file path cannot contain newlines or control characters".into());
    }
    Ok(())
}

/// Accepts `"owner/repo"` or `"https://github.com/owner/repo[.git]"` and normalizes to
/// `"owner/repo"`, rejecting all other hosts, schemes, traversal, and invalid characters.
pub(crate) fn normalize_github_repo(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("repository cannot be empty".into());
    }
    if raw.starts_with('-') {
        return Err("repository cannot start with '-'".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("repository cannot contain whitespace or control characters".into());
    }
    let slug = if let Some(rest) = raw.strip_prefix("https://") {
        let Some((host, path)) = rest.split_once('/') else {
            return Err("GitHub URL must include owner/repo".into());
        };
        if !host.eq_ignore_ascii_case("github.com") {
            return Err(format!(
                "only github.com repositories are allowed (got '{host}')"
            ));
        }
        if path.contains('?') || path.contains('#') {
            return Err("repository URL cannot contain query strings or fragments".into());
        }
        let trimmed = path.trim_end_matches('/');
        trimmed.strip_suffix(".git").unwrap_or(trimmed)
    } else if raw.contains("://") {
        return Err("only https://github.com URLs or owner/repo values are allowed".into());
    } else {
        if raw.contains('?') || raw.contains('#') {
            return Err("repository cannot contain query strings or fragments".into());
        }
        raw
    };
    let mut parts = slug.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("repository must be in 'owner/repo' format".into());
    };
    for seg in [owner, repo] {
        if seg.is_empty()
            || seg.starts_with('-')
            || seg.starts_with('.')
            || seg.contains("..")
            || !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!("invalid repository segment '{seg}'"));
        }
    }
    Ok(format!("{owner}/{repo}"))
}

pub(crate) fn validate_git_ref(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("git ref cannot be empty".into());
    }
    if raw.starts_with('-') || raw.starts_with('/') || raw.ends_with('/') {
        return Err("git ref cannot start with '-' or start/end with '/'".into());
    }
    if raw.contains("..") || raw.contains('?') || raw.contains('#') || raw.contains('\\') {
        return Err("git ref cannot contain '..', '?', '#', or '\\'".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("git ref cannot contain whitespace or control characters".into());
    }
    Ok(raw.to_owned())
}

pub(crate) fn validate_repo_rel_path(raw: &str, require_md: bool) -> Result<String, String> {
    if raw.is_empty() {
        return Err("repository path cannot be empty".into());
    }
    if raw.starts_with('/') || raw.starts_with('-') || raw.contains('\\') {
        return Err("repository path cannot start with '/' or '-', or contain '\\'".into());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("repository path cannot contain '?' or '#'".into());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("repository path cannot contain control characters".into());
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(format!("invalid repository path segment '{seg}'"));
        }
    }
    if require_md && !raw.to_ascii_lowercase().ends_with(".md") {
        return Err("remote profile path must end with .md".into());
    }
    Ok(raw.to_owned())
}

fn encode_path_segments(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(|seg| {
            let mut encoded = String::with_capacity(seg.len());
            for byte in seg.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    encoded.push(byte as char);
                } else {
                    encoded.push_str(&format!("%{byte:02X}"));
                }
            }
            encoded
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_tree_stem(rel_path: &str) -> String {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = if base.len() >= 3 && base[base.len() - 3..].eq_ignore_ascii_case(".md") {
        &base[..base.len() - 3]
    } else {
        base
    };
    let mut out = String::with_capacity(stem.len());
    let mut prev_dash = false;
    for ch in stem.chars().flat_map(char::to_lowercase) {
        if ch.is_whitespace() || ch == '_' || ch == '-' {
            if !out.is_empty() && !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch);
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_owned()
}

#[cfg(test)]
fn strip_trailing_date(stem: &str) -> &str {
    let Some((head, tail)) = stem.rsplit_once('-') else {
        return stem;
    };
    if head.chars().count() >= 4
        && (tail.len() == 4 || (6..=8).contains(&tail.len()))
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        head
    } else {
        stem
    }
}

#[cfg(test)]
fn compact_model_key(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_excluded_tree_md(rel_path: &str) -> bool {
    let base = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    EXCLUDED_TREE_MD.contains(&base.as_str())
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest matching Node `crypto.createHash("sha256")`.
pub(crate) fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

pub(crate) fn remote_local_name(repo_rel_path: &str) -> String {
    sha256_hex(repo_rel_path.as_bytes())[..32].to_owned()
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn write_private_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_owned())?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("could not create directory {}: {e}", parent.display()))?;
    set_private_dir(parent);
    let (tmp_name, mut file) = {
        let mut opened = None;
        for _ in 0..64 {
            let seq = PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".ocrun-profile-{}-{seq}.tmp", std::process::id()));
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&candidate) {
                Ok(file) => {
                    opened = Some((candidate, file));
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("could not create temporary file: {err}")),
            }
        }
        opened.ok_or_else(|| "could not allocate unique temporary file".to_owned())?
    };
    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_name);
        return Err(format!("could not write temporary file: {err}"));
    }
    drop(file);
    set_private(&tmp_name);
    if let Err(err) = fs::rename(&tmp_name, target) {
        let _ = fs::remove_file(&tmp_name);
        return Err(format!("could not install {}: {err}", target.display()));
    }
    set_private(target);
    Ok(())
}

fn remove_unreferenced_profile(
    base: &Path,
    name: &str,
    mappings: &BTreeMap<String, String>,
) -> Result<(), String> {
    if validate_profile_name(name).is_err() || mappings.values().any(|mapped| mapped == name) {
        return Ok(());
    }
    match fs::remove_file(profile_file_path(base, name)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "could not remove unreferenced profile '{name}': {err}"
        )),
    }
}

fn prune_orphan_remote_files(base: &Path, files: &BTreeMap<String, RemoteCachedFile>) {
    let remote_dir = profiles_remote_dir(base);
    let keep: BTreeSet<String> = files
        .values()
        .map(|entry| format!("{}.md", entry.local_name))
        .collect();
    let Ok(entries) = fs::read_dir(&remote_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_md = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
        if !is_md {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !keep.contains(name) {
            let _ = fs::remove_file(path);
        }
    }
}

fn remove_remote_dir(base: &Path) -> Result<(), String> {
    let dir = profiles_remote_dir(base);
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("could not remove remote profiles directory: {err}")),
    }
}

pub(crate) fn load_profile_state(base: &Path) -> ProfileState {
    let Ok(bytes) = fs::read(profiles_state_path(base)) else {
        return ProfileState::default();
    };
    let Ok(mut state) = serde_json::from_slice::<ProfileState>(&bytes) else {
        return ProfileState::default();
    };
    let mut cleaned = BTreeMap::new();
    for (prefix, name) in state.mappings {
        if let Ok(valid_prefix) = validate_model_prefix(&prefix)
            && validate_profile_name(&name).is_ok()
        {
            cleaned.insert(valid_prefix, name);
        }
    }
    state.mappings = cleaned;
    if let Some(mut remote) = state.remote.take()
        && let Ok(repo) = normalize_github_repo(&remote.repo)
    {
        remote.repo = repo;
        if validate_git_ref(&remote.git_ref).is_err() {
            remote.git_ref = DEFAULT_REMOTE_REF.to_owned();
        }
        if validate_repo_rel_path(&remote.manifest_path, false).is_err() {
            remote.manifest_path = DEFAULT_REMOTE_MANIFEST.to_owned();
        }
        if remote.index_kind != "manifest" && remote.index_kind != "tree" {
            remote.index_kind.clear();
        }
        remote.mappings = remote
            .mappings
            .into_iter()
            .filter_map(|(prefix, rel)| {
                let prefix = validate_model_prefix(&prefix).ok()?;
                let rel = validate_repo_rel_path(&rel, true).ok()?;
                Some((prefix, rel))
            })
            .collect();
        remote.pins = remote
            .pins
            .into_iter()
            .filter_map(|(prefix, rel)| {
                let prefix = validate_model_prefix(&prefix).ok()?;
                let rel = validate_repo_rel_path(&rel, true).ok()?;
                Some((prefix, rel))
            })
            .collect();
        remote.files.retain(|rel, entry| {
            validate_repo_rel_path(rel, true).is_ok()
                && validate_profile_name(&entry.local_name).is_ok()
        });
        state.remote = Some(remote);
    }
    state
}

pub(crate) fn save_profile_state(base: &Path, state: &ProfileState) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write_private_file_atomic(&profiles_state_path(base), &bytes)
}

pub(crate) fn set_profiles_enabled(base: &Path, enabled: bool) -> Result<ProfileState, String> {
    let mut state = load_profile_state(base);
    state.enabled = enabled;
    save_profile_state(base, &state)?;
    Ok(state)
}

pub(crate) fn set_profile_mapping(
    base: &Path,
    raw_prefix: &str,
    raw_path: &str,
) -> Result<(String, String, usize), String> {
    let prefix = validate_model_prefix(raw_prefix)?;
    validate_profile_source_path(raw_path)?;
    let source = Path::new(raw_path);
    if !source.is_file() {
        return Err(format!("profile file not found: {raw_path}"));
    }
    if !source
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        return Err("profile file must have a .md extension".into());
    }
    let name = source.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    validate_profile_name(name)?;
    let meta =
        fs::metadata(source).map_err(|e| format!("could not inspect profile '{name}': {e}"))?;
    if meta.len() > MAX_PROFILE_BYTES as u64 {
        return Err(format!(
            "profile '{name}' exceeds maximum size of {} bytes (got {} bytes)",
            MAX_PROFILE_BYTES,
            meta.len()
        ));
    }
    let bytes = fs::read(source).map_err(|e| format!("could not read profile '{name}': {e}"))?;
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err(format!(
            "profile '{name}' exceeds maximum size of {} bytes (got {} bytes)",
            MAX_PROFILE_BYTES,
            bytes.len()
        ));
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("profile '{name}' must be valid UTF-8"))?;
    if text.trim().is_empty() {
        return Err(format!(
            "profile '{name}' cannot be empty or whitespace-only"
        ));
    }
    let dest = profile_file_path(base, name);
    write_private_file_atomic(&dest, &bytes)?;
    let mut state = load_profile_state(base);
    let previous = state.mappings.insert(prefix.clone(), name.to_owned());
    save_profile_state(base, &state)?;
    if let Some(old_name) = previous
        && old_name != name
    {
        remove_unreferenced_profile(base, &old_name, &state.mappings)?;
    }
    Ok((prefix, name.to_owned(), bytes.len()))
}

pub(crate) fn unset_profile_mapping(base: &Path, raw_prefix: &str) -> Result<String, String> {
    let prefix = validate_model_prefix(raw_prefix)?;
    let mut state = load_profile_state(base);
    let Some(removed_name) = state.mappings.remove(&prefix) else {
        return Err(format!("no profile mapping found for prefix '{prefix}'"));
    };
    save_profile_state(base, &state)?;
    remove_unreferenced_profile(base, &removed_name, &state.mappings)?;
    Ok(prefix)
}

pub(crate) fn clear_profiles(base: &Path) -> Result<usize, String> {
    let dir = profiles_dir(base);
    let mut removed = 0usize;
    if dir.is_dir() {
        for entry in fs::read_dir(&dir)
            .map_err(|e| format!("could not read profiles directory: {e}"))?
            .flatten()
        {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && validate_profile_name(stem).is_ok()
            {
                fs::remove_file(&path)
                    .map_err(|e| format!("could not remove profile '{stem}': {e}"))?;
                removed += 1;
            }
        }
    }
    let state = ProfileState::default();
    save_profile_state(base, &state)?;
    remove_remote_dir(base)?;
    Ok(removed)
}

pub(crate) fn set_profile_repo(
    base: &Path,
    raw_repo: &str,
    raw_ref: &str,
    raw_manifest: &str,
) -> Result<RemoteProfileConfig, String> {
    let repo = normalize_github_repo(raw_repo)?;
    let git_ref = validate_git_ref(raw_ref)?;
    let manifest_path = validate_repo_rel_path(raw_manifest, false)?;
    let mut state = load_profile_state(base);
    let unchanged = state.remote.as_ref().is_some_and(|existing| {
        existing.repo == repo
            && existing.git_ref == git_ref
            && existing.manifest_path == manifest_path
    });
    let next_remote = if unchanged {
        state.remote.clone().unwrap()
    } else {
        remove_remote_dir(base)?;
        RemoteProfileConfig {
            repo,
            git_ref,
            manifest_path,
            ..RemoteProfileConfig::default()
        }
    };
    state.remote = Some(next_remote.clone());
    save_profile_state(base, &state)?;
    Ok(next_remote)
}

pub(crate) fn clear_profile_repo(base: &Path) -> Result<bool, String> {
    let mut state = load_profile_state(base);
    let had_remote = state.remote.take().is_some();
    save_profile_state(base, &state)?;
    remove_remote_dir(base)?;
    Ok(had_remote)
}

pub(crate) fn pin_remote_profile(
    base: &Path,
    raw_prefix: &str,
    raw_repo_path: &str,
) -> Result<(String, String), String> {
    let prefix = validate_model_prefix(raw_prefix)?;
    let rel_path = validate_repo_rel_path(raw_repo_path, true)?;
    let mut state = load_profile_state(base);
    let Some(remote) = state.remote.as_mut() else {
        return Err(
            "no remote profile repo configured (use 'ocrun profile repo set <owner/repo>')".into(),
        );
    };
    remote.pins.insert(prefix.clone(), rel_path.clone());
    save_profile_state(base, &state)?;
    Ok((prefix, rel_path))
}

pub(crate) fn unpin_remote_profile(base: &Path, raw_prefix: &str) -> Result<String, String> {
    let prefix = validate_model_prefix(raw_prefix)?;
    let mut state = load_profile_state(base);
    let Some(remote) = state.remote.as_mut() else {
        return Err(
            "no remote profile repo configured (use 'ocrun profile repo set <owner/repo>')".into(),
        );
    };
    if remote.pins.remove(&prefix).is_none() {
        return Err(format!("no remote pin found for prefix '{prefix}'"));
    }
    save_profile_state(base, &state)?;
    Ok(prefix)
}

fn assert_allowed_github_url(url: &str) -> Result<(), String> {
    if url.starts_with(&format!("{GITHUB_API_BASE}/"))
        || url.starts_with(&format!("{GITHUB_RAW_BASE}/"))
    {
        Ok(())
    } else {
        Err(format!("disallowed remote URL host: {url}"))
    }
}

fn http_get_conditional(
    url: &str,
    etag: Option<&str>,
    accept: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, String, Vec<u8>), String> {
    let config = with_external_buffers(agent_config_for(url))
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build();
    let agent = build_agent(config);
    let mut req = agent.get(url).header("User-Agent", "ocrun");
    if let Some(accept) = accept {
        req = req.header("Accept", accept);
    }
    if let Some(etag) = etag.filter(|s| !s.is_empty()) {
        req = req.header("If-None-Match", etag);
    }
    let mut response = req
        .call()
        .map_err(|err| format!("HTTP request failed: {err}"))?;
    let status = response.status().as_u16();
    let next_etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut bytes = Vec::new();
    if status == 200 {
        response
            .body_mut()
            .as_reader()
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("could not read HTTP response: {err}"))?;
        if bytes.len() > max_bytes {
            return Err(format!(
                "response exceeds maximum size of {max_bytes} bytes"
            ));
        }
    }
    Ok((status, next_etag, bytes))
}

fn parse_manifest_json(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| format!("invalid manifest JSON: {err}"))?;
    let root = value
        .as_object()
        .ok_or_else(|| "manifest JSON must be an object".to_owned())?;
    let source = root
        .get("mappings")
        .and_then(serde_json::Value::as_object)
        .unwrap_or(root);
    let mut out = BTreeMap::new();
    for (raw_prefix, raw_path) in source {
        let Some(rel) = raw_path.as_str() else {
            continue;
        };
        let prefix = validate_model_prefix(raw_prefix)?;
        let rel = validate_repo_rel_path(rel, true)?;
        out.insert(prefix, rel);
    }
    Ok(out)
}

fn parse_tree_json(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| format!("invalid Git Trees JSON: {err}"))?;
    let entries = value
        .get("tree")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "Git Trees response missing tree array".to_owned())?;
    let mut paths = Vec::new();
    for entry in entries {
        if entry.get("type").and_then(serde_json::Value::as_str) != Some("blob") {
            continue;
        }
        let Some(rel) = entry.get("path").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if validate_repo_rel_path(rel, true).is_err() || is_excluded_tree_md(rel) {
            continue;
        }
        paths.push(rel.to_owned());
    }
    paths.sort();
    let mut out = BTreeMap::new();
    for rel in paths {
        let stem = normalize_tree_stem(&rel);
        if stem.is_empty() {
            continue;
        }
        out.entry(stem).or_insert(rel);
    }
    Ok(out)
}

pub(crate) fn sync_remote_profiles(base: &Path) -> Result<RemoteSyncReport, String> {
    sync_remote_profiles_with_endpoints(
        base,
        &github_endpoints(),
        Duration::from_secs(SYNC_TIMEOUT_SECS),
        true,
    )
}

pub(crate) fn sync_remote_profiles_with_endpoints(
    base: &Path,
    endpoints: &RemoteEndpoints,
    timeout: Duration,
    enforce_github_hosts: bool,
) -> Result<RemoteSyncReport, String> {
    let mut state = load_profile_state(base);
    let Some(mut remote) = state.remote.clone() else {
        return Err(
            "no remote profile repo configured (use 'ocrun profile repo set <owner/repo>')".into(),
        );
    };

    let manifest_url = format!(
        "{}/{}/{}/{}",
        endpoints.raw_base.trim_end_matches('/'),
        remote.repo,
        encode_path_segments(&remote.git_ref),
        encode_path_segments(&remote.manifest_path)
    );
    if enforce_github_hosts {
        assert_allowed_github_url(&manifest_url)?;
    }
    let manifest_etag = (remote.index_kind == "manifest" && !remote.index_etag.is_empty())
        .then_some(remote.index_etag.as_str());
    let index_res =
        http_get_conditional(&manifest_url, manifest_etag, None, timeout, MAX_INDEX_BYTES);
    let (status, etag, body) = match index_res {
        Ok(res) => res,
        Err(err) => {
            remote.last_error = err.clone();
            state.remote = Some(remote);
            let _ = save_profile_state(base, &state);
            return Err(err);
        }
    };

    let mut index_error: Option<String> = None;
    match status {
        304 => {
            remote.last_sync_ms = unix_now_ms();
            remote.last_error.clear();
        }
        200 => match parse_manifest_json(&body) {
            Ok(mappings) => {
                remote.index_kind = "manifest".into();
                remote.index_etag = etag;
                remote.mappings = mappings;
                remote.last_sync_ms = unix_now_ms();
                remote.last_error.clear();
            }
            Err(err) => index_error = Some(err),
        },
        404 => {
            let tree_url = format!(
                "{}/repos/{}/git/trees/{}?recursive=1",
                endpoints.api_base.trim_end_matches('/'),
                remote.repo,
                encode_path_segments(&remote.git_ref)
            );
            if enforce_github_hosts {
                assert_allowed_github_url(&tree_url)?;
            }
            let tree_etag = (remote.index_kind == "tree" && !remote.index_etag.is_empty())
                .then_some(remote.index_etag.as_str());
            match http_get_conditional(
                &tree_url,
                tree_etag,
                Some("application/vnd.github+json"),
                timeout,
                MAX_INDEX_BYTES,
            ) {
                Ok((304, _, _)) => {
                    remote.last_sync_ms = unix_now_ms();
                    remote.last_error.clear();
                }
                Ok((200, next_etag, tree_body)) => match parse_tree_json(&tree_body) {
                    Ok(mappings) => {
                        remote.index_kind = "tree".into();
                        remote.index_etag = next_etag;
                        remote.mappings = mappings;
                        remote.last_sync_ms = unix_now_ms();
                        remote.last_error.clear();
                    }
                    Err(err) => index_error = Some(err),
                },
                Ok((code, _, _)) => {
                    index_error = Some(format!("tree index fetch failed with HTTP {code}"));
                }
                Err(err) => index_error = Some(err),
            }
        }
        code => index_error = Some(format!("manifest fetch failed with HTTP {code}")),
    }

    if let Some(err) = index_error {
        remote.last_error = err.clone();
        state.remote = Some(remote);
        save_profile_state(base, &state)?;
        return Err(err);
    }

    let unique_paths: BTreeSet<String> = remote
        .mappings
        .values()
        .chain(remote.pins.values())
        .cloned()
        .collect();
    remote.files.retain(|rel, _| unique_paths.contains(rel));
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut failed = 0usize;
    let mut last_file_error = String::new();

    for rel_path in unique_paths {
        let local_name = remote_local_name(&rel_path);
        let file_url = format!(
            "{}/{}/{}/{}",
            endpoints.raw_base.trim_end_matches('/'),
            remote.repo,
            encode_path_segments(&remote.git_ref),
            encode_path_segments(&rel_path)
        );
        if enforce_github_hosts {
            assert_allowed_github_url(&file_url)?;
        }
        let cached_etag = remote
            .files
            .get(&rel_path)
            .filter(|entry| {
                !entry.etag.is_empty()
                    && remote_profile_file_path(base, &entry.local_name).is_file()
            })
            .map(|entry| entry.etag.as_str());
        match http_get_conditional(&file_url, cached_etag, None, timeout, MAX_PROFILE_BYTES) {
            Ok((304, _, _)) => {
                unchanged += 1;
            }
            Ok((200, next_etag, file_bytes)) => {
                let valid = std::str::from_utf8(&file_bytes)
                    .map_err(|_| format!("remote profile '{rel_path}' is not valid UTF-8"))
                    .and_then(|text| {
                        if text.trim().is_empty() {
                            Err(format!(
                                "remote profile '{rel_path}' is empty or whitespace-only"
                            ))
                        } else {
                            Ok(())
                        }
                    });
                match valid {
                    Ok(()) => {
                        let dest = remote_profile_file_path(base, &local_name);
                        write_private_file_atomic(&dest, &file_bytes)?;
                        remote.files.insert(
                            rel_path,
                            RemoteCachedFile {
                                local_name,
                                etag: next_etag,
                                size_bytes: file_bytes.len(),
                                updated_ms: unix_now_ms(),
                            },
                        );
                        updated += 1;
                    }
                    Err(err) => {
                        failed += 1;
                        last_file_error = err;
                    }
                }
            }
            Ok((code, _, _)) => {
                failed += 1;
                last_file_error = format!("remote file fetch failed ({rel_path}): HTTP {code}");
            }
            Err(err) => {
                failed += 1;
                last_file_error = err;
            }
        }
    }

    remote.last_error = last_file_error.clone();
    prune_orphan_remote_files(base, &remote.files);
    let report = RemoteSyncReport {
        repo: remote.repo.clone(),
        git_ref: remote.git_ref.clone(),
        updated,
        unchanged,
        failed,
        mappings: remote.mappings.len(),
        cached: remote.files.len(),
        last_error: last_file_error,
    };
    state.remote = Some(remote);
    save_profile_state(base, &state)?;
    Ok(report)
}

/// Matches a profile using dual-tier longest-prefix resolution:
/// - Prefixes containing `/` match against `<provider_id>/<model_id>` (lowercased).
/// - Prefixes without `/` match against bare `<model_id>` (lowercased).
/// - Any provider-qualified match takes precedence over any bare model-ID match.
#[cfg(test)]
pub(crate) fn match_profile_prefix<'a>(
    provider_id: &str,
    model_id: &str,
    mappings: &'a BTreeMap<String, String>,
) -> Option<(&'a str, &'a str)> {
    let full = format!("{provider_id}/{model_id}").to_ascii_lowercase();
    let bare = model_id.to_ascii_lowercase();
    let qualified = mappings
        .iter()
        .filter(|(prefix, _)| prefix.contains('/') && full.starts_with(prefix.as_str()))
        .max_by_key(|(prefix, _)| prefix.len())
        .map(|(prefix, name)| (prefix.as_str(), name.as_str()));
    qualified.or_else(|| {
        mappings
            .iter()
            .filter(|(prefix, _)| !prefix.contains('/') && bare.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())
            .map(|(prefix, name)| (prefix.as_str(), name.as_str()))
    })
}

#[cfg(test)]
pub(crate) fn match_remote_profile<'a>(
    provider_id: &str,
    model_id: &str,
    remote: &'a RemoteProfileConfig,
) -> Option<(&'a str, &'a str)> {
    if let Some(pinned) = match_profile_prefix(provider_id, model_id, &remote.pins) {
        return Some(pinned);
    }
    if let Some(direct) = match_profile_prefix(provider_id, model_id, &remote.mappings) {
        return Some(direct);
    }
    if remote.index_kind != "tree" {
        return None;
    }
    let model_compact = compact_model_key(model_id);
    if model_compact.len() < 4 {
        return None;
    }
    let mut best: Option<(usize, &str, &str)> = None;
    for (prefix, rel) in &remote.mappings {
        if prefix.contains('/') {
            continue;
        }
        let compact = compact_model_key(strip_trailing_date(prefix));
        if compact.len() < 4 || !model_compact.starts_with(&compact) {
            continue;
        }
        let replace = match best {
            None => true,
            Some((len, prev_prefix, _)) => {
                compact.len() > len || (compact.len() == len && prefix.as_str() < prev_prefix)
            }
        };
        if replace {
            best = Some((compact.len(), prefix.as_str(), rel.as_str()));
        }
    }
    best.map(|(_, prefix, rel)| (prefix, rel))
}

fn sync_file_if_changed(target: &Path, desired: &[u8]) -> Result<bool, String> {
    if let Ok(existing) = fs::read(target)
        && existing == desired
    {
        return Ok(false);
    }
    write_private_file_atomic(target, desired)?;
    Ok(true)
}

/// Writes the managed OpenCode v2 server and TUI plugin files only when their contents differ from
/// disk so `ocrun run` never triggers unnecessary plugin reloads. Returns `true` if any file was
/// written.
pub(crate) fn sync_profile_plugin(base: &Path) -> Result<bool, String> {
    let server_written =
        sync_file_if_changed(&profile_plugin_path(base), PROFILE_PLUGIN_SOURCE.as_bytes())?;
    let tui_written = sync_file_if_changed(
        &profile_tui_plugin_path(base),
        PROFILE_TUI_PLUGIN_SOURCE.as_bytes(),
    )?;
    Ok(server_written || tui_written)
}

pub(crate) fn format_profiles_summary(base: &Path) -> String {
    let state = load_profile_state(base);
    let mut out = format!("enabled: {}\n", if state.enabled { "on" } else { "off" });
    if state.mappings.is_empty() {
        out.push_str("mappings: none\n");
    } else {
        for (prefix, name) in &state.mappings {
            let size_note = match fs::metadata(profile_file_path(base, name)) {
                Ok(meta) if meta.is_file() => format!("{} bytes", meta.len()),
                _ => "missing".into(),
            };
            out.push_str(&format!("{prefix} -> {name} ({size_note})\n"));
        }
    }
    if let Some(remote) = &state.remote {
        let pin_suffix = if remote.pins.is_empty() {
            String::new()
        } else {
            format!(", {} pinned", remote.pins.len())
        };
        out.push_str(&format!(
            "remote: {}@{} ({} cached, {} mapped{pin_suffix})\n",
            remote.repo,
            remote.git_ref,
            remote.files.len(),
            remote.mappings.len()
        ));
        if !remote.last_error.is_empty() {
            out.push_str(&format!("remote error: {}\n", remote.last_error));
        }
    }
    out
}

pub(crate) fn format_profile_repo_summary(base: &Path) -> String {
    let state = load_profile_state(base);
    let Some(remote) = state.remote else {
        return "repo: none configured\n".to_owned();
    };
    let mut out = format!(
        "repo: {}@{}\nmanifest: {}\nindex: {}\ncached: {} files, {} mapped, {} pinned\n",
        remote.repo,
        remote.git_ref,
        remote.manifest_path,
        if remote.index_kind.is_empty() {
            "none"
        } else {
            &remote.index_kind
        },
        remote.files.len(),
        remote.mappings.len(),
        remote.pins.len(),
    );
    if remote.last_sync_ms > 0 {
        out.push_str(&format!("last sync: {}\n", local_time(remote.last_sync_ms)));
    }
    if !remote.last_error.is_empty() {
        out.push_str(&format!("last error: {}\n", remote.last_error));
    }
    for (prefix, rel) in &remote.pins {
        let size_note = match remote.files.get(rel) {
            Some(entry) if remote_profile_file_path(base, &entry.local_name).is_file() => {
                format!("{} bytes", entry.size_bytes)
            }
            _ => "not cached".into(),
        };
        out.push_str(&format!("pin: {prefix} -> {rel} ({size_note})\n"));
    }
    for (prefix, rel) in &remote.mappings {
        let size_note = match remote.files.get(rel) {
            Some(entry) if remote_profile_file_path(base, &entry.local_name).is_file() => {
                format!("{} bytes", entry.size_bytes)
            }
            _ => "not cached".into(),
        };
        out.push_str(&format!("{prefix} -> {rel} ({size_note})\n"));
    }
    out
}
