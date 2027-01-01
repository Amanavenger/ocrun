use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(crate) const MAX_PROFILE_BYTES: usize = 64 * 1024;
const DEFAULT_REMOTE_REF: &str = "main";
const DEFAULT_REMOTE_MANIFEST: &str = "manifest.json";
const PROFILES_DIR_NAME: &str = "profiles";
const PROFILES_REMOTE_DIR_NAME: &str = "remote";
const PROFILE_PLUGIN_REL_PATH: &str = "opencode/plugins/ocrun-profiles/index.ts";
const PROFILE_TUI_PLUGIN_REL_PATH: &str = "opencode/plugins/ocrun-profiles/tui.tsx";
static PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) const PROFILE_PLUGIN_SOURCE: &str =
    include_str!("../../plugins/ocrun-profiles/index.ts");
pub(crate) const PROFILE_TUI_PLUGIN_SOURCE: &str =
    include_str!("../../plugins/ocrun-profiles/tui.tsx");

mod remote;
pub(crate) use remote::*;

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

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.is_dir() == b.is_dir() && a.created().ok() == b.created().ok()
    }
}

// Only treat case variants as aliases if this filesystem resolves both names
// to the same file. On case-sensitive volumes both names can be in use.
fn same_profile(base: &Path, a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if !a.eq_ignore_ascii_case(b) {
        return false;
    }
    let metadata = |name| fs::metadata(profile_file_path(base, name));
    matches!((metadata(a), metadata(b)), (Ok(x), Ok(y)) if same_file(&x, &y))
}

fn remove_unreferenced_profile(
    base: &Path,
    name: &str,
    mappings: &BTreeMap<String, String>,
) -> Result<(), String> {
    if validate_profile_name(name).is_err()
        || mappings
            .values()
            .any(|mapped| same_profile(base, name, mapped))
    {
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

fn remove_remote_dir(base: &Path) -> Result<(), String> {
    let dir = profiles_remote_dir(base);
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("could not remove remote profiles directory: {err}")),
    }
}

// Shared with the server and TUI plugins. Never hold this across network I/O.
struct ProfileLock(PathBuf, fs::File);

impl Drop for ProfileLock {
    fn drop(&mut self) {
        // A paused owner must not release its successor's lock.
        if !matches!((self.1.metadata(), fs::symlink_metadata(&self.0)),
            (Ok(held), Ok(current)) if same_file(&held, &current))
        {
            return;
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn locked_state(base: &Path) -> Result<(ProfileLock, ProfileState), String> {
    let dir = profiles_dir(base);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    set_private_dir(&dir);
    let path = dir.join(".state.lock");
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match fs::create_dir(&path) {
            Ok(()) => {
                let handle = fs::File::open(&path).map_err(|e| {
                    let _ = fs::remove_dir(&path);
                    format!("could not open profile lock: {e}")
                })?;
                let lock = ProfileLock(path, handle);
                return Ok((lock, read_profile_state(base)?));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if Instant::now() >= deadline {
                    return Err(format!("profile state busy: {}", path.display()));
                }
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && meta.is_dir()
                    && let Ok(modified) = meta.modified()
                    && modified
                        .elapsed()
                        .is_ok_and(|age| age > Duration::from_secs(15))
                    && let Ok(current) = fs::symlink_metadata(&path)
                    && current.modified().ok() == Some(modified)
                    && same_file(&meta, &current)
                    && fs::remove_dir(&path).is_ok()
                {
                    continue;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("could not lock profile state: {e}")),
        }
    }
}

#[cfg(unix)]
#[test]
fn profile_lock_retries_and_reclaims_only_stale_directories() {
    let base = std::env::temp_dir().join(format!("ocrun-lock-{}", std::process::id()));
    let path = profiles_dir(&base).join(".state.lock");
    let (held, _) = locked_state(&base).unwrap();
    let start = Instant::now();
    assert!(
        set_profiles_enabled(&base, true)
            .unwrap_err()
            .contains("busy")
    );
    assert!((Duration::from_millis(200)..Duration::from_secs(1)).contains(&start.elapsed()));
    assert!(!profiles_state_path(&base).exists());
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        drop(held);
    });
    set_profiles_enabled(&base, true).unwrap();
    release.join().unwrap();

    let (abandoned, _) = locked_state(&base).unwrap();
    abandoned
        .1
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(16))
        .unwrap();
    let (successor, state) = locked_state(&base).unwrap();
    assert!(state.enabled);
    drop(abandoned);
    assert!(path.is_dir());
    drop(successor);
    assert!(!path.exists());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn profile_import_protects_shared_names_and_case_only_replacements() {
    let base = std::env::temp_dir().join(format!("ocrun-names-{}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let source = base.join("Guide.md");
    let alias = base.join("guide.md");
    let import = |prefix, file: &Path| set_profile_mapping(&base, prefix, file.to_str().unwrap());
    fs::write(&source, "first").unwrap();
    import("one", &source).unwrap();
    import("two", &source).unwrap();
    let before = load_profile_state(&base);
    fs::write(&source, "other").unwrap();
    for prefix in ["one", "three"] {
        assert!(
            import(prefix, &source)
                .unwrap_err()
                .contains("rename the source file")
        );
    }
    assert_eq!(load_profile_state(&base), before);
    assert_eq!(
        fs::read(profile_file_path(&base, "Guide")).unwrap(),
        b"first"
    );
    let insensitive = alias.exists();
    fs::write(&alias, "other").unwrap();
    if insensitive {
        assert!(import("three", &alias).is_err());
    }
    unset_profile_mapping(&base, "two").unwrap();
    import("one", &alias).unwrap();
    assert_eq!(load_profile_state(&base).mappings["one"], "guide");
    assert_eq!(
        fs::read(profile_file_path(&base, "guide")).unwrap(),
        b"other"
    );
    assert_eq!(profile_file_path(&base, "Guide").exists(), insensitive);
    fs::remove_dir_all(base).unwrap();
}

fn read_profile_state(base: &Path) -> Result<ProfileState, String> {
    let bytes = match fs::read(profiles_state_path(base)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ProfileState::default()),
        Err(e) => return Err(format!("could not read profile state: {e}")),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid profile state: {e}"))?;
    if !value.is_object()
        || value
            .get("remote")
            .is_some_and(|v| !v.is_null() && !v.is_object())
    {
        return Err("invalid profile state".into());
    }
    let mut state: ProfileState =
        serde_json::from_value(value).map_err(|e| format!("invalid profile state: {e}"))?;
    for (prefix, name) in &state.mappings {
        validate_model_prefix(prefix)?;
        validate_profile_name(name)?;
    }
    if let Some(remote) = state.remote.as_mut() {
        remote.repo = normalize_github_repo(&remote.repo)?;
        validate_git_ref(&remote.git_ref)?;
        validate_repo_rel_path(&remote.manifest_path, false)?;
        if !matches!(remote.index_kind.as_str(), "" | "manifest" | "tree") {
            return Err("invalid profile index kind".into());
        }
        for (prefix, rel) in remote.mappings.iter().chain(&remote.pins) {
            validate_model_prefix(prefix)?;
            validate_repo_rel_path(rel, true)?;
        }
        for (rel, entry) in &remote.files {
            validate_repo_rel_path(rel, true)?;
            validate_profile_name(&entry.local_name)?;
        }
    }
    Ok(state)
}

pub(crate) fn load_profile_state(base: &Path) -> ProfileState {
    read_profile_state(base).unwrap_or_default()
}

pub(crate) fn save_profile_state(base: &Path, state: &ProfileState) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write_private_file_atomic(&profiles_state_path(base), &bytes)
}

pub(crate) fn set_profiles_enabled(base: &Path, enabled: bool) -> Result<ProfileState, String> {
    let (_lock, mut state) = locked_state(base)?;
    state.enabled = enabled;
    save_profile_state(base, &state)?;
    Ok(state)
}

pub(crate) fn add_profile_mapping(
    base: &Path,
    path: &str,
    prefix: Option<&str>,
) -> Result<(String, String, usize), String> {
    let stem = Path::new(path).file_stem().and_then(|s| s.to_str());
    set_profile_mapping(base, prefix.or(stem).unwrap_or_default(), path)
}

#[test]
fn profile_add_infers_or_overrides_prefix_and_rejects_invalid_stems() {
    let base = std::env::temp_dir().join(format!("ocrun-add-{}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let add = |file: &str, prefix: Option<&str>| {
        let source = base.join(file);
        fs::write(&source, "guide").unwrap();
        let args = ["ocrun", "profile", "add", source.to_str().unwrap()];
        let cli = Cli::try_parse_from(args.into_iter().chain(prefix)).unwrap();
        let Some(Commands::Profile {
            command: ProfileCommand::Add { path, model_prefix },
        }) = cli.command
        else {
            panic!("expected profile add")
        };
        add_profile_mapping(&base, &path, model_prefix.as_deref())
    };
    assert_eq!(add("Guide.md", None).unwrap().0, "guide");
    assert_eq!(add("Guide.md", Some("P/X")).unwrap().0, "p/x");
    assert!(add("bad..stem.md", None).is_err());
    let state = load_profile_state(&base);
    assert_eq!(state.mappings.len(), 2);
    assert_eq!(state.mappings["guide"], "Guide");
    assert_eq!(state.mappings["p/x"], "Guide");
    fs::remove_dir_all(base).unwrap();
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
    let (_lock, mut state) = locked_state(base)?;
    if let Some((other, _)) = state
        .mappings
        .iter()
        .find(|(key, mapped)| **key != prefix && same_profile(base, name, mapped))
    {
        match fs::read(&dest) {
            Ok(existing) if existing != bytes => {
                return Err(format!(
                    "profile '{name}.md' is already used by prefix '{other}' with different contents; rename the source file and retry"
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("could not compare profile '{name}': {e}"));
            }
            _ => {}
        }
    }
    write_private_file_atomic(&dest, &bytes)?;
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
    let (_lock, mut state) = locked_state(base)?;
    let Some(removed_name) = state.mappings.remove(&prefix) else {
        return Err(format!("no profile mapping found for prefix '{prefix}'"));
    };
    save_profile_state(base, &state)?;
    remove_unreferenced_profile(base, &removed_name, &state.mappings)?;
    Ok(prefix)
}

pub(crate) fn clear_profiles(base: &Path) -> Result<usize, String> {
    let (_lock, _) = locked_state(base)?;
    save_profile_state(base, &ProfileState::default())?;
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
    remove_remote_dir(base)?;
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
    let shared_written = sync_file_if_changed(
        &profile_plugin_path(base).with_file_name("state.ts"),
        include_bytes!("../../plugins/ocrun-profiles/state.ts"),
    )?;
    let server_written =
        sync_file_if_changed(&profile_plugin_path(base), PROFILE_PLUGIN_SOURCE.as_bytes())?;
    let tui_written = sync_file_if_changed(
        &profile_tui_plugin_path(base),
        PROFILE_TUI_PLUGIN_SOURCE.as_bytes(),
    )?;
    Ok(shared_written || server_written || tui_written)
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
