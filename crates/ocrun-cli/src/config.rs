#![allow(unused_imports)]
use crate::*;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{CANDIDATE_MAX_COOLDOWN_MS, Ledger, bucket_key, candidate_key, now_ms};
use ocrun_egress::pool::ProxyPool;
use ocrun_egress::proxy::ProxySpec;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
pub(crate) const DEFAULT_MODEL: &str = "opencode/deepseek-v4.1-flash-free";
pub(crate) const DEFAULT_MAX_ROTATIONS_PER_HOUR: u32 = 30;

fn default_max_rotations_per_hour() -> u32 {
    DEFAULT_MAX_ROTATIONS_PER_HOUR
}

pub(crate) const CTL_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const CTL_LONG_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RouteScope {
    #[default]
    #[serde(rename = "opencode")]
    #[value(name = "opencode")]
    OpencodeOnly,
    All,
}

impl std::fmt::Display for RouteScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OpencodeOnly => "opencode",
            Self::All => "all",
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Backend {
    Warp,
    Tor,
    Proxy,
    Wireguard,
    Wireproxy,
    Usque,
    Ssh,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Warp => "warp",
            Self::Tor => "tor",
            Self::Proxy => "proxy",
            Self::Wireguard => "wireguard",
            Self::Wireproxy => "wireproxy",
            Self::Usque => "usque",
            Self::Ssh => "ssh",
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FailoverTarget {
    Warp,
    Tor,
    Proxy,
    Wireguard,
    Wireproxy,
    Usque,
    Ssh,
    Direct,
}

impl FailoverTarget {
    pub(crate) fn from_backend(backend: Backend) -> Self {
        match backend {
            Backend::Warp => Self::Warp,
            Backend::Tor => Self::Tor,
            Backend::Proxy => Self::Proxy,
            Backend::Wireguard => Self::Wireguard,
            Backend::Wireproxy => Self::Wireproxy,
            Backend::Usque => Self::Usque,
            Backend::Ssh => Self::Ssh,
        }
    }

    pub(crate) fn as_backend(self) -> Option<Backend> {
        match self {
            Self::Warp => Some(Backend::Warp),
            Self::Tor => Some(Backend::Tor),
            Self::Proxy => Some(Backend::Proxy),
            Self::Wireguard => Some(Backend::Wireguard),
            Self::Wireproxy => Some(Backend::Wireproxy),
            Self::Usque => Some(Backend::Usque),
            Self::Ssh => Some(Backend::Ssh),
            Self::Direct => None,
        }
    }
}

impl std::fmt::Display for FailoverTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Warp => "warp",
            Self::Tor => "tor",
            Self::Proxy => "proxy",
            Self::Wireguard => "wireguard",
            Self::Wireproxy => "wireproxy",
            Self::Usque => "usque",
            Self::Ssh => "ssh",
            Self::Direct => "direct",
        })
    }
}

impl std::str::FromStr for FailoverTarget {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "warp" => Ok(Self::Warp),
            "tor" => Ok(Self::Tor),
            "proxy" => Ok(Self::Proxy),
            "wireguard" => Ok(Self::Wireguard),
            "wireproxy" => Ok(Self::Wireproxy),
            "usque" => Ok(Self::Usque),
            "ssh" => Ok(Self::Ssh),
            "direct" => Ok(Self::Direct),
            other => Err(format!(
                "unknown failover target '{other}'; expected one of: warp, tor, proxy, wireguard, wireproxy, usque, ssh, direct"
            )),
        }
    }
}

pub(crate) fn parse_failover_order(raw: &str) -> Result<Vec<FailoverTarget>, String> {
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err("failover order cannot contain empty entries".into());
        }
        let target: FailoverTarget = trimmed.parse()?;
        if seen.insert(target) {
            order.push(target);
        }
    }
    if order.is_empty() {
        return Err("failover order must list at least one target".into());
    }
    Ok(order)
}

pub(crate) fn format_failover_order(order: &[FailoverTarget]) -> String {
    order
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Config {
    pub(crate) backend: Backend,
    pub(crate) routing: bool,
    #[serde(default)]
    pub(crate) route_scope: RouteScope,
    pub(crate) proxy_pool: String,
    pub(crate) proxy_active: String,
    pub(crate) tor_port: u16,
    pub(crate) tor_socks_port: u16,
    pub(crate) tor_password: String,
    pub(crate) wireguard_conf: String,
    pub(crate) probe_model: String,
    pub(crate) warp_last_rotation_ms: i64,
    pub(crate) warp_trusted_flags: u8,
    pub(crate) warp_port: u16,
    pub(crate) usque_config: String,
    pub(crate) usque_port: u16,
    #[serde(default)]
    pub(crate) ssh_targets: Vec<String>,
    #[serde(default)]
    pub(crate) ssh_active: String,
    #[serde(default)]
    pub(crate) ssh_port: u16,
    #[serde(default)]
    pub(crate) wireproxy_active: String,
    #[serde(default)]
    pub(crate) wireproxy_port: u16,
    #[serde(default)]
    pub(crate) wireproxy_single_session: bool,
    #[serde(default)]
    pub(crate) failover_order: Vec<FailoverTarget>,
    #[serde(default)]
    pub(crate) auto_rotate: bool,
    #[serde(default = "default_max_rotations_per_hour")]
    pub(crate) max_rotations_per_hour: u32,
    #[serde(default)]
    pub(crate) direct_bypass: Vec<String>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            backend: Backend::Warp,
            routing: false,
            route_scope: RouteScope::default(),
            proxy_pool: String::new(),
            proxy_active: String::new(),
            tor_port: 9051,
            tor_socks_port: 9050,
            tor_password: String::new(),
            wireguard_conf: String::new(),
            probe_model: DEFAULT_MODEL.into(),
            warp_last_rotation_ms: 0,
            warp_trusted_flags: 0,
            warp_port: 40000,
            usque_config: String::new(),
            usque_port: 40000,
            ssh_targets: Vec::new(),
            ssh_active: String::new(),
            ssh_port: 0,
            wireproxy_active: String::new(),
            wireproxy_port: 0,
            wireproxy_single_session: false,
            failover_order: Vec::new(),
            auto_rotate: false,
            max_rotations_per_hour: DEFAULT_MAX_ROTATIONS_PER_HOUR,
            direct_bypass: Vec::new(),
        }
    }
}
pub(crate) fn base_dir() -> Result<PathBuf, String> {
    static ROOT: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = match std::env::var_os("OCRUN_HOME") {
            Some(path) => PathBuf::from(path),
            None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?)
                .join(".local/share/ocrun"),
        };
        std::path::absolute(root).map_err(|e| format!("could not resolve ocrun state root: {e}"))
    })
    .clone()
}
pub(crate) fn engine_dir(base: &Path, name: &str) -> PathBuf {
    base.join("engine").join(name)
}

pub(crate) fn config_path(base: &Path) -> PathBuf {
    base.join("egress.json")
}
pub(crate) fn load_config(base: &Path) -> Result<Config, String> {
    let p = config_path(base);
    let mut config: Config = match fs::read(&p) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("egress settings are invalid JSON: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(format!("could not read egress settings: {e}")),
    };
    if config.usque_config.is_empty() {
        config.usque_config = base
            .join("usque-config.json")
            .to_string_lossy()
            .into_owned();
    }
    Ok(config)
}
pub(crate) fn update_config<T>(
    base: &Path,
    edit: impl FnOnce(&mut Config) -> Result<T, String>,
) -> Result<T, String> {
    let _lock = ocrun_egress::storage::lock(&config_path(base))?;
    let mut config = load_config(base)?;
    let result = edit(&mut config)?;
    set_private_dir(base);
    atomic_write(
        &config_path(base),
        serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?,
    )?;
    Ok(result)
}
#[cfg(test)]
pub(crate) fn save_config(base: &Path, config: &Config) -> Result<(), String> {
    update_config(base, |saved| {
        *saved = config.clone();
        Ok(())
    })
}
pub(crate) fn atomic_write(path: &Path, bytes: Vec<u8>) -> Result<(), String> {
    ocrun_egress::storage::replace(path, &bytes)
}
#[cfg(unix)]
pub(crate) fn set_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
pub(crate) fn set_private(_: &Path) {}
#[cfg(unix)]
pub(crate) fn set_private_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
pub(crate) fn set_private_dir(_: &Path) {}
pub(crate) fn ensure_dirs(base: &Path) -> Result<(), String> {
    set_private_dir(base);
    for name in ["config", "data", "state", "cache"] {
        let path = engine_dir(base, name);
        fs::create_dir_all(&path)
            .map_err(|e| format!("could not create isolated engine directories: {e}"))?;
        set_private_dir(&path);
    }
    let backups = base.join("backups");
    fs::create_dir_all(&backups).map_err(|e| format!("could not create ocrun directories: {e}"))?;
    set_private_dir(&backups);
    set_private_dir(base);
    Ok(())
}
pub(crate) fn engine_env(cmd: &mut Command, base: &Path) -> Result<(), String> {
    ensure_isolated_service_port(base)?;
    cmd.env("OCRUN_HOME", base);
    cmd.env("XDG_CONFIG_HOME", engine_dir(base, "config"));
    cmd.env("XDG_DATA_HOME", engine_dir(base, "data"));
    cmd.env("XDG_STATE_HOME", engine_dir(base, "state"));
    cmd.env("XDG_CACHE_HOME", engine_dir(base, "cache"));
    cmd.env("OCRUN_PROFILES_DIR", profiles_dir(base));
    for key in [
        "OPENCODE_CONFIG",
        "OPENCODE_CONFIG_DIR",
        "OPENCODE_CONFIG_CONTENT",
        "OPENCODE_DB",
    ] {
        cmd.env_remove(key);
    }
    Ok(())
}
pub(crate) fn tor_control_port(socks_port: u16) -> u16 {
    match socks_port {
        9050 => 9051,
        9150 => 9151,
        port => port.saturating_add(1),
    }
}
pub(crate) fn warp_port(config: &Config) -> u16 {
    if config.warp_port == 0 {
        40000
    } else {
        config.warp_port
    }
}
pub(crate) fn default_usque_config_path() -> PathBuf {
    base_dir().unwrap_or_default().join("usque-config.json")
}
pub(crate) fn usque_config_path(config: &Config) -> PathBuf {
    if config.usque_config.is_empty() {
        default_usque_config_path()
    } else {
        PathBuf::from(&config.usque_config)
    }
}
pub(crate) fn usque_port(config: &Config) -> u16 {
    if config.usque_port == 0 {
        40000
    } else {
        config.usque_port
    }
}
