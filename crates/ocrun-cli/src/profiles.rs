use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const MAX_PROFILE_BYTES: usize = 64 * 1024;
const PROFILES_DIR_NAME: &str = "profiles";
const PROFILE_PLUGIN_REL_PATH: &str = "opencode/plugins/ocrun-profiles/index.ts";
const PROFILE_TUI_PLUGIN_REL_PATH: &str = "opencode/plugins/ocrun-profiles/tui.tsx";
static PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) const PROFILE_PLUGIN_SOURCE: &str = r#"import { Plugin } from "@opencode/plugin";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MAX_PROFILE_BYTES = 64 * 1024;
const NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,47}$/;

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

type ProfileState = {
  enabled: boolean;
  mappings: Record<string, string>;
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
    return { state: { enabled, mappings }, error: null };
  } catch (err: any) {
    if (err && err.code === "ENOENT") {
      return { state: null, error: null };
    }
    return { state: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function writeStateAtomic(profilesDir: string, state: ProfileState): void {
  fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
  const target = path.join(profilesDir, "state.json");
  const tmp = path.join(
    profilesDir,
    `.state.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString("hex")}.tmp`,
  );
  const body = JSON.stringify(state, null, 2) + "\n";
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

function matchProfile(
  providerId: string,
  modelId: string,
  mappings: Record<string, string>,
): string | null {
  const full = `${providerId}/${modelId}`.toLowerCase();
  const bare = modelId.toLowerCase();
  let bestQualifiedPrefix = "";
  let bestQualifiedName: string | null = null;
  let bestBarePrefix = "";
  let bestBareName: string | null = null;
  for (const [prefix, name] of Object.entries(mappings)) {
    if (prefix.includes("/")) {
      if (full.startsWith(prefix) && prefix.length > bestQualifiedPrefix.length) {
        bestQualifiedPrefix = prefix;
        bestQualifiedName = name;
      }
    } else if (bare.startsWith(prefix) && prefix.length > bestBarePrefix.length) {
      bestBarePrefix = prefix;
      bestBareName = name;
    }
  }
  return bestQualifiedName ?? bestBareName;
}

function readProfileText(
  profilesDir: string,
  name: string,
): { text: string | null; error: string | null } {
  if (!isValidProfileName(name)) {
    return { text: null, error: `invalid profile name: ${name}` };
  }
  try {
    const resolvedDir = fs.realpathSync(profilesDir);
    const filePath = path.join(resolvedDir, `${name}.md`);
    const resolvedFile = fs.realpathSync(filePath);
    if (!resolvedFile.startsWith(resolvedDir + path.sep)) {
      return { text: null, error: `profile path escapes profiles dir: ${name}` };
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
  }
  if (!diag) return summary;
  const errText = stateError ?? diag.lastError;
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

    await ctx.session.hook("context", (event) => {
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
      const profileName = matchProfile(model.providerID, model.id, state.mappings);
      if (!profileName) {
        diag.lastOutcome = "no match";
        diag.lastError = null;
        return;
      }
      const { text, error } = readProfileText(profilesDir, profileName);
      if (!text) {
        diag.lastOutcome = `read error (${profileName})`;
        diag.lastError = error;
        return;
      }
      event.system.push({ type: "text", text });
      diag.lastOutcome = `matched ${profileName}`;
      diag.lastError = null;
    });

    await ctx.command.transform((editor) => {
      editor.add({
        name: "ocprofile",
        description:
          "Toggle or inspect ocrun per-model instruction profiles [on|off|toggle|status]",
        execute: async (input) => {
          const profilesDir = resolveProfilesDir();
          const arg = (input.prompt?.text ?? "").trim().toLowerCase();
          let message: string;
          if (arg === "on" || arg === "off" || arg === "toggle") {
            const { state: existing } = readState(profilesDir);
            const current = existing ?? { enabled: false, mappings: {} };
            const next: ProfileState = {
              enabled: arg === "toggle" ? !current.enabled : arg === "on",
              mappings: current.mappings,
            };
            writeStateAtomic(profilesDir, next);
            message = formatStatus(next, diag);
          } else if (arg === "" || arg === "status") {
            const { state, error } = readState(profilesDir);
            message = formatStatus(state, diag, error);
          } else {
            message = "Usage: /ocprofile [on|off|toggle|status]";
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
"#;

pub(crate) const PROFILE_TUI_PLUGIN_SOURCE: &str = r#"/** @jsxImportSource @opentui/solid */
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

function readEnabled(profilesDir: string): boolean {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(profilesDir, "state.json"), "utf8"));
    return parsed?.enabled === true;
  } catch {
    return false;
  }
}

function toggleStateAtomic(profilesDir: string): boolean {
  const target = path.join(profilesDir, "state.json");
  let current: { enabled: boolean; mappings: Record<string, string> } = {
    enabled: false,
    mappings: {},
  };
  try {
    const parsed = JSON.parse(fs.readFileSync(target, "utf8"));
    if (parsed && typeof parsed === "object") {
      const mappings: Record<string, string> = {};
      if (parsed.mappings && typeof parsed.mappings === "object" && !Array.isArray(parsed.mappings)) {
        for (const [k, v] of Object.entries(parsed.mappings)) {
          if (typeof k === "string" && typeof v === "string") {
            mappings[k] = v;
          }
        }
      }
      current = { enabled: parsed.enabled === true, mappings };
    }
  } catch {}
  const next = { enabled: !current.enabled, mappings: current.mappings };
  fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
  const tmp = path.join(
    profilesDir,
    `.state.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString("hex")}.tmp`,
  );
  const body = JSON.stringify(next, null, 2) + "\n";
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
  return next.enabled;
}

export default Plugin.define({
  id: "ocrun.profiles.tui",
  setup(ctx) {
    const profilesDir = resolveProfilesDir();
    const [enabled, setEnabled] = createSignal(readEnabled(profilesDir));
    const refresh = () => setEnabled(readEnabled(profilesDir));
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

    ctx.ui.slot({ append: "home.footer.status", render: Badge });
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
"#;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ProfileState {
    pub(crate) enabled: bool,
    pub(crate) mappings: BTreeMap<String, String>,
}

pub(crate) fn profiles_dir(base: &Path) -> PathBuf {
    base.join(PROFILES_DIR_NAME)
}

pub(crate) fn profiles_state_path(base: &Path) -> PathBuf {
    profiles_dir(base).join("state.json")
}

pub(crate) fn profile_file_path(base: &Path, name: &str) -> PathBuf {
    profiles_dir(base).join(format!("{name}.md"))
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
    Ok(removed)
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
        return out;
    }
    for (prefix, name) in &state.mappings {
        let size_note = match fs::metadata(profile_file_path(base, name)) {
            Ok(meta) if meta.is_file() => format!("{} bytes", meta.len()),
            _ => "missing".into(),
        };
        out.push_str(&format!("{prefix} -> {name} ({size_note})\n"));
    }
    out
}
