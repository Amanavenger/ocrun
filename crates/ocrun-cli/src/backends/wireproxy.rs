#![allow(unused_imports)]
use crate::*;
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{Ledger, bucket_key, candidate_key, now_ms};
use ocrun_egress::proxy::ProxySpec;
use std::collections::HashSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const WIREPROXY_READY_TIMEOUT: Duration = Duration::from_secs(15);
const WIREPROXY_DIR_NAME: &str = "wireproxy";
static WIREPROXY_RUNTIME_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn resolve_wireproxy() -> Result<PathBuf, String> {
    if let Some(bin) = std::env::var_os("OCRUN_WIREPROXY_BIN") {
        let path = PathBuf::from(bin);
        if path.is_file() {
            return Ok(path);
        }
        return Err("OCRUN_WIREPROXY_BIN does not point to a file".into());
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("wireproxy");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    for candidate in [
        home.join(".local/bin/wireproxy"),
        PathBuf::from("/usr/local/bin/wireproxy"),
    ] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("wireproxy was not found; set OCRUN_WIREPROXY_BIN or add wireproxy to PATH".into())
}

pub(crate) fn wireproxy_dir(base: &Path) -> PathBuf {
    base.join(WIREPROXY_DIR_NAME)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WireproxyProfile {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) endpoint: Option<String>,
}

impl WireproxyProfile {
    pub(crate) fn candidate_id(&self) -> String {
        candidate_key(&format!("wireproxy://{}", self.name))
    }

    pub(crate) fn redacted(&self) -> String {
        match self.endpoint.as_deref() {
            Some(endpoint) => format!("{} ({endpoint})", self.name),
            None => self.name.clone(),
        }
    }
}

/// Validates a wireproxy profile name (config file stem). Only ASCII alphanumeric characters,
/// `-`, `_`, and `.` are permitted; leading `-`, leading/trailing `.`, `..`, path separators,
/// whitespace, and control characters are rejected.
pub(crate) fn validate_wireproxy_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("wireproxy profile name cannot be empty".into());
    }
    if name.len() > 48 {
        return Err("wireproxy profile name cannot exceed 48 characters".into());
    }
    if name.starts_with('-') {
        return Err("wireproxy profile name cannot start with '-'".into());
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err("wireproxy profile name cannot start/end with '.' or contain '..'".into());
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "wireproxy profile name cannot contain whitespace or control characters".into(),
        );
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(
            "wireproxy profile name may only contain ASCII letters, digits, '.', '_', and '-'"
                .into(),
        );
    }
    Ok(())
}

fn validate_wireproxy_path_str(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("wireproxy config path cannot be empty".into());
    }
    if raw.starts_with('-') {
        return Err("wireproxy config path cannot start with '-'".into());
    }
    if raw
        .chars()
        .any(|c| matches!(c, '\n' | '\r') || c.is_control())
    {
        return Err("wireproxy config path cannot contain newlines or control characters".into());
    }
    Ok(())
}

fn validate_ini_path(path: &Path) -> Result<String, String> {
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("could not resolve WireGuard config path: {e}"))?;
    let path_str = canonical
        .to_str()
        .ok_or_else(|| "WireGuard config path must be valid UTF-8".to_owned())?;
    if path_str.is_empty()
        || path_str
            .chars()
            .any(|c| matches!(c, '\n' | '\r') || c.is_control())
    {
        return Err("WireGuard config path cannot contain newlines or control characters".into());
    }
    Ok(path_str.to_owned())
}

/// Extracts only the first `[Peer]` `Endpoint` host:port without ever storing or exposing keys.
pub(crate) fn extract_wireproxy_endpoint(text: &str) -> Option<String> {
    let mut in_peer = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_peer = section.eq_ignore_ascii_case("peer");
            continue;
        }
        if !in_peer {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("endpoint") {
            continue;
        }
        let endpoint = value.trim();
        if !endpoint.is_empty()
            && endpoint
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
        {
            return Some(endpoint.to_owned());
        }
    }
    None
}

fn sanitize_wireguard_validation_error(err: String) -> String {
    if err.contains("PrivateKey") && err.contains('=')
        || err.contains("PresharedKey") && err.contains('=')
    {
        return "WireGuard config failed validation (redacted)".into();
    }
    err
}

pub(crate) fn import_wireproxy_profiles(
    base: &Path,
    raw_paths: &[String],
) -> Result<Vec<WireproxyProfile>, String> {
    if raw_paths.is_empty() {
        return Err("at least one WireGuard .conf path is required".into());
    }
    let dir = wireproxy_dir(base);
    let mut staged: Vec<(String, String, Option<String>)> = Vec::with_capacity(raw_paths.len());
    let mut seen_names = HashSet::new();
    for raw in raw_paths {
        validate_wireproxy_path_str(raw)?;
        let path = Path::new(raw);
        if !path.is_file() {
            return Err(format!("WireGuard config file not found: {raw}"));
        }
        if !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
        {
            return Err("wireproxy config must be a .conf file".into());
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        validate_wireproxy_profile_name(stem)?;
        if !seen_names.insert(stem.to_owned()) {
            return Err(format!("duplicate wireproxy profile name '{stem}'"));
        }
        let dest = dir.join(format!("{stem}.conf"));
        if dest.exists() {
            return Err(format!(
                "wireproxy profile '{stem}' already exists; run `ocrun wireproxy remove {stem}` first"
            ));
        }
        let content = fs::read_to_string(path)
            .map_err(|e| format!("could not read WireGuard config '{stem}': {e}"))?;
        let canonical = fs::canonicalize(path)
            .map_err(|e| format!("could not open WireGuard config '{stem}': {e}"))?;
        ocrun_egress::wireguard::validate_config(&canonical, &content)
            .map_err(sanitize_wireguard_validation_error)?;
        let endpoint = extract_wireproxy_endpoint(&content);
        staged.push((stem.to_owned(), content, endpoint));
    }

    fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create wireproxy config directory: {e}"))?;
    set_private_dir(&dir);
    let mut imported = Vec::with_capacity(staged.len());
    for (name, content, endpoint) in staged {
        let dest = dir.join(format!("{name}.conf"));
        atomic_write(&dest, content.into_bytes())?;
        imported.push(WireproxyProfile {
            name,
            path: dest,
            endpoint,
        });
    }
    Ok(imported)
}

pub(crate) fn list_wireproxy_profiles(base: &Path) -> Result<Vec<WireproxyProfile>, String> {
    let dir = wireproxy_dir(base);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut profiles = Vec::new();
    let entries = fs::read_dir(&dir)
        .map_err(|e| format!("could not read wireproxy config directory: {e}"))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
        {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_wireproxy_profile_name(stem).is_err() {
            continue;
        }
        let endpoint = fs::read_to_string(&path)
            .ok()
            .and_then(|text| extract_wireproxy_endpoint(&text));
        profiles.push(WireproxyProfile {
            name: stem.to_owned(),
            path,
            endpoint,
        });
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(profiles)
}

pub(crate) fn remove_wireproxy_profile(base: &Path, name: &str) -> Result<(), String> {
    validate_wireproxy_profile_name(name)?;
    let path = wireproxy_dir(base).join(format!("{name}.conf"));
    if !path.is_file() {
        return Err(format!("wireproxy profile '{name}' was not found"));
    }
    fs::remove_file(&path).map_err(|e| format!("could not remove wireproxy profile '{name}': {e}"))
}

pub(crate) fn clear_wireproxy_profiles(base: &Path) -> Result<usize, String> {
    let profiles = list_wireproxy_profiles(base)?;
    let mut removed = 0usize;
    for profile in profiles {
        fs::remove_file(&profile.path)
            .map_err(|e| format!("could not remove wireproxy profile '{}': {e}", profile.name))?;
        removed += 1;
    }
    Ok(removed)
}

pub(crate) fn wireproxy_active_profile(
    base: &Path,
    config: &Config,
) -> Result<WireproxyProfile, String> {
    let profiles = list_wireproxy_profiles(base)?;
    if profiles.is_empty() {
        return Err(
            "no wireproxy profiles are configured; use `ocrun wireproxy add <paths...>` first"
                .into(),
        );
    }
    if !config.wireproxy_active.is_empty()
        && let Some(found) = profiles.iter().find(|p| p.name == config.wireproxy_active)
    {
        return Ok(found.clone());
    }
    Ok(profiles[0].clone())
}

pub(crate) fn apply_wireproxy_add(
    base: &Path,
    config: &mut Config,
    paths: &[String],
) -> Result<Vec<WireproxyProfile>, String> {
    let imported = import_wireproxy_profiles(base, paths)?;
    let all_profiles = list_wireproxy_profiles(base)?;
    let keep_active = !config.wireproxy_active.is_empty()
        && all_profiles
            .iter()
            .any(|p| p.name == config.wireproxy_active);
    if !keep_active {
        config.wireproxy_active = imported[0].name.clone();
        config.wireproxy_port = 0;
    }
    Ok(imported)
}

pub(crate) fn render_wireproxy_ini(wg_conf_path: &Path, port: u16) -> Result<String, String> {
    let canonical = validate_ini_path(wg_conf_path)?;
    Ok(format!(
        "WGConfig = {canonical}\n\n[Socks5]\nBindAddress = 127.0.0.1:{port}\n"
    ))
}

fn random_runtime_suffix() -> String {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut buf = [0u8; 16];
        if let Ok(mut file) = fs::File::open("/dev/urandom")
            && file.read_exact(&mut buf).is_ok()
        {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let seq = WIREPROXY_RUNTIME_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", ocrun_egress::pool::new_session_token())
}

fn create_private_runtime_dir() -> Result<PathBuf, String> {
    let tmp_root = std::env::temp_dir();
    for _ in 0..16 {
        let candidate = tmp_root.join(format!("ocrun-wp-{}", random_runtime_suffix()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "could not create wireproxy runtime directory: {err}"
                ));
            }
        }
    }
    Err("could not allocate a unique wireproxy runtime directory".into())
}

pub(crate) fn write_wireproxy_wrapper(
    wg_conf_path: &Path,
    port: u16,
) -> Result<(PathBuf, PathBuf), String> {
    use std::io::Write;
    let ini = render_wireproxy_ini(wg_conf_path, port)?;
    let runtime_dir = create_private_runtime_dir()?;
    let wrapper_path = runtime_dir.join("wireproxy.conf");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = options
        .open(&wrapper_path)
        .and_then(|mut file| file.write_all(ini.as_bytes()));
    if let Err(err) = write_result {
        let _ = fs::remove_file(&wrapper_path);
        let _ = fs::remove_dir_all(&runtime_dir);
        return Err(format!("could not write wireproxy runtime config: {err}"));
    }
    Ok((runtime_dir, wrapper_path))
}

pub(crate) fn build_wireproxy_args(wrapper_path: &Path) -> Result<Vec<String>, String> {
    let path_str = wrapper_path
        .to_str()
        .ok_or_else(|| "wireproxy runtime config path must be valid UTF-8".to_owned())?;
    if path_str.is_empty()
        || path_str
            .chars()
            .any(|c| matches!(c, '\n' | '\r') || c.is_control())
    {
        return Err(
            "wireproxy runtime config path cannot contain newlines or control characters".into(),
        );
    }
    Ok(vec!["-s".into(), "-c".into(), path_str.to_owned()])
}

pub(crate) struct ManagedWireproxy {
    pub(crate) profile: WireproxyProfile,
    pub(crate) child: Child,
    pub(crate) port: u16,
    pub(crate) runtime_dir: PathBuf,
    pub(crate) wrapper_path: PathBuf,
}

impl ManagedWireproxy {
    pub(crate) fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for ManagedWireproxy {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.wrapper_path);
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

pub(crate) fn start_wireproxy(
    profile: &WireproxyProfile,
    port: u16,
) -> Result<ManagedWireproxy, String> {
    remaining_budget(Duration::MAX)?;
    let binary = resolve_wireproxy()?;
    let (runtime_dir, wrapper_path) = write_wireproxy_wrapper(&profile.path, port)?;
    let args =
        match remaining_budget(Duration::MAX).and_then(|_| build_wireproxy_args(&wrapper_path)) {
            Ok(args) => args,
            Err(err) => {
                let _ = fs::remove_file(&wrapper_path);
                let _ = fs::remove_dir_all(&runtime_dir);
                return Err(err);
            }
        };
    let child = match Command::new(binary)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = fs::remove_file(&wrapper_path);
            let _ = fs::remove_dir_all(&runtime_dir);
            return Err(format!(
                "could not start wireproxy for {}: {e}",
                profile.redacted()
            ));
        }
    };
    let mut process = ManagedWireproxy {
        profile: profile.clone(),
        child,
        port,
        runtime_dir,
        wrapper_path,
    };
    wait_for_tunnel(
        &mut process.child,
        port,
        &format!("wireproxy for {}", profile.redacted()),
        WIREPROXY_READY_TIMEOUT,
    )?;
    Ok(process)
}

pub(crate) fn wireproxy_single_profile_rotation_error(profile: &WireproxyProfile) -> String {
    format!(
        "wireproxy backend has only one profile ({}); single-profile wireproxy cannot rotate in place without additional profiles or a failover chain",
        profile.redacted()
    )
}

pub(crate) fn wireproxy_rotation_candidates<'a>(
    profiles: &'a [WireproxyProfile],
    active: &WireproxyProfile,
) -> Vec<&'a WireproxyProfile> {
    if profiles.len() <= 1 {
        return Vec::new();
    }
    let start = profiles
        .iter()
        .position(|p| p.name == active.name)
        .map_or(0, |idx| (idx + 1) % profiles.len());
    (0..profiles.len())
        .map(|offset| &profiles[(start + offset) % profiles.len()])
        .filter(|p| p.name != active.name)
        .collect()
}

pub(crate) fn rotate_wireproxy(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<bool, String> {
    if live.is_some() && managed.is_none() {
        return Err("live wireproxy rotation requires ownership of its managed process".into());
    }
    let profiles = list_wireproxy_profiles(base)?;
    if profiles.is_empty() {
        return Err(
            "no wireproxy profiles are configured; use `ocrun wireproxy add <paths...>` first"
                .into(),
        );
    }
    let active = wireproxy_active_profile(base, config)?;
    let (current_usage, current_trace) = run_probe(base, config, live)?;
    if current_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; wireproxy rotation stopped"
                .into(),
        );
    }
    let old_bucket = current_trace.as_ref().and_then(|info| bucket_key(&info.ip));
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    if let Some(bucket) = old_bucket.as_deref() {
        match current_usage {
            Usage::Works => ledger.mark_works(bucket, now_ms()),
            Usage::QuotaLimited => ledger.mark_quota(bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(bucket, now_ms()),
            Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(bucket, now_ms()),
        }
        ledger.save(&ledger_path)?;
    }
    if current_usage == Usage::Works && !force_rotation {
        return Ok(false);
    }
    if profiles.len() == 1 {
        return Err(wireproxy_single_profile_rotation_error(&active));
    }
    if force_rotation && old_bucket.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
    let candidates = wireproxy_rotation_candidates(&profiles, &active);
    let mut last_error = format!(
        "wireproxy rotation tried {} other profile(s) without finding a verified free-usage exit",
        candidates.len()
    );
    for profile in candidates {
        remaining_budget(PROBE_TIMEOUT)?;
        match try_wireproxy_candidate(
            base,
            config,
            profile,
            old_bucket.as_deref(),
            force_rotation,
            &mut ledger,
            &ledger_path,
            live,
            managed,
        ) {
            Ok(Some(new_port)) => {
                config.wireproxy_active = profile.name.clone();
                if let Some(port) = new_port {
                    config.wireproxy_port = port;
                }
                return Ok(true);
            }
            Ok(None) => continue,
            Err(error) if is_non_ip_refusal_error(&error) => return Err(error),
            Err(error) => {
                last_error = error;
            }
        }
    }
    Err(last_error)
}

pub(crate) fn activate_wireproxy_for_failover(
    base: &Path,
    config: &mut Config,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<(), String> {
    if live.is_some() && managed.is_none() {
        return Err("live wireproxy failover requires ownership of its managed process".into());
    }
    let profiles = list_wireproxy_profiles(base)?;
    if profiles.is_empty() {
        return Err(
            "no wireproxy profiles are configured; use `ocrun wireproxy add <paths...>` first"
                .into(),
        );
    }
    let active = wireproxy_active_profile(base, config)?;
    let mut ordered = vec![active.clone()];
    for candidate in wireproxy_rotation_candidates(&profiles, &active) {
        ordered.push(candidate.clone());
    }
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let mut last_error = format!(
        "wireproxy failover tried {} profile(s) without finding a verified free-usage exit",
        ordered.len()
    );
    for profile in &ordered {
        remaining_budget(PROBE_TIMEOUT)?;
        match try_wireproxy_candidate(
            base,
            config,
            profile,
            None,
            false,
            &mut ledger,
            &ledger_path,
            live,
            managed,
        ) {
            Ok(Some(new_port)) => {
                config.wireproxy_active = profile.name.clone();
                if let Some(port) = new_port {
                    config.wireproxy_port = port;
                }
                return Ok(());
            }
            Ok(None) => continue,
            Err(error) if is_non_ip_refusal_error(&error) => return Err(error),
            Err(error) => {
                last_error = error;
            }
        }
    }
    Err(last_error)
}

// Single-session accounts require stopping the previous child first. Preserve
// the actual running profile (which can differ from the configured primary).
pub(crate) fn replace_wireproxy<T>(
    single: bool,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
    attempt: impl FnOnce() -> Result<Option<T>, String>,
    restart: impl FnOnce(&WireproxyProfile, u16) -> Result<ManagedWireproxy, String>,
) -> Result<Option<T>, String> {
    let Some(owner) = managed.filter(|_| single) else {
        return attempt();
    };
    let (previous, stopped) = {
        let mut guard = owner
            .lock()
            .map_err(|_| "managed tunnel lock is poisoned")?;
        let previous = match &guard.active {
            Some(ManagedTunnel::Wireproxy(proc)) => Some((proc.profile.clone(), proc.port)),
            _ => None,
        };
        if previous.is_some()
            && let Some(gateway) = live
        {
            gateway.clear_upstream();
        }
        (previous, take_wireproxy_tunnels(&mut guard))
    };
    drop(stopped);
    let result = attempt();
    if !matches!(result, Ok(Some(_)))
        && let Some((profile, port)) = previous
    {
        let restored = restart(&profile, port).map_err(|e| {
            let reason = result
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("candidate rejected");
            format!(
                "{reason}; wireproxy route unavailable: could not restore {}: {e}",
                profile.name
            )
        })?;
        let mut guard = owner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active = Some(ManagedTunnel::Wireproxy(restored));
        if let Some(gateway) = live {
            gateway.set_upstream(socks_upstream(port));
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn try_wireproxy_candidate(
    base: &Path,
    config: &Config,
    profile: &WireproxyProfile,
    old_bucket: Option<&str>,
    force_rotation: bool,
    ledger: &mut Ledger,
    ledger_path: &Path,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<Option<Option<u16>>, String> {
    let key = profile.candidate_id();
    let now = now_ms();
    if ledger.candidate_cooling(&key, now) {
        return Ok(None);
    }
    replace_wireproxy(
        config.wireproxy_single_session,
        live,
        managed,
        || {
            check_wireproxy_candidate(
                base,
                config,
                profile,
                old_bucket,
                force_rotation,
                ledger,
                ledger_path,
                live,
                managed,
            )
        },
        start_wireproxy,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_wireproxy_candidate(
    base: &Path,
    config: &Config,
    profile: &WireproxyProfile,
    old_bucket: Option<&str>,
    force_rotation: bool,
    ledger: &mut Ledger,
    ledger_path: &Path,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<Option<Option<u16>>, String> {
    let key = profile.candidate_id();
    let now = now_ms();
    let port = free_loopback_port()?;
    let candidate = match start_wireproxy(profile, port) {
        Ok(process) => process,
        Err(error) => {
            ledger.mark_candidate_failure(&key, now);
            ledger.save(ledger_path)?;
            return Err(error);
        }
    };
    let upstream = socks_upstream(candidate.port);
    let (stable, probe_gateway) =
        match verify_stable_exit_with_upstream(&upstream, STABLE_TRACE_BUDGET) {
            Ok(stable) => stable,
            Err(error) => {
                cool_candidate_for_stability_error(ledger, &key, now, &error);
                ledger.save(ledger_path)?;
                return Err(format!(
                    "wireproxy profile {} failed trace: {error}",
                    profile.redacted()
                ));
            }
        };
    if (force_rotation && old_bucket == Some(stable.bucket.as_str()))
        || ledger.bucket_cooling_reason(&stable.bucket, now).is_some()
    {
        return Ok(None);
    }
    let usage = probe_candidate(base, config, &probe_gateway)?;
    match usage {
        Usage::Works => {
            ledger.mark_candidate_ok(&key);
            ledger.mark_works(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            let promoted_port = match (live, managed) {
                (Some(gateway), Some(owner)) => {
                    let (port, stopped) = {
                        let mut guard = owner
                            .lock()
                            .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
                        swap_live_wireproxy_route(
                            gateway,
                            &mut guard,
                            candidate,
                            config.wireproxy_single_session,
                        )
                    };
                    drop(stopped);
                    Some(port)
                }
                (None, Some(owner)) => {
                    let mut guard = owner
                        .lock()
                        .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
                    let port = candidate.port;
                    guard.active = Some(ManagedTunnel::Wireproxy(candidate));
                    Some(port)
                }
                (None, None) => {
                    drop(candidate);
                    None
                }
                (Some(_), None) => unreachable!("checked by caller"),
            };
            Ok(Some(promoted_port))
        }
        Usage::QuotaLimited => {
            ledger.mark_candidate_ok(&key);
            ledger.mark_quota(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            Err(format!(
                "wireproxy profile {} ({}) is QuotaLimited",
                profile.redacted(),
                stable.ip
            ))
        }
        Usage::IpBlocked => {
            ledger.mark_candidate_ok(&key);
            ledger.mark_ip_blocked(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            Err(format!(
                "wireproxy profile {} ({}) is IpBlocked",
                profile.redacted(),
                stable.ip
            ))
        }
        Usage::NonIpRefusal => Err(
            "the provider refused free usage for a non-IP reason; wireproxy rotation stopped"
                .into(),
        ),
        Usage::Unverified => {
            ledger.mark_candidate_failure(&key, now_ms());
            ledger.mark_seen(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            Err(format!(
                "wireproxy profile {} ({}) returned Unverified",
                profile.redacted(),
                stable.ip
            ))
        }
    }
}
