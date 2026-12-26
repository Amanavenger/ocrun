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

const DEFAULT_MODEL: &str = "opencode/deepseek-v4.1-flash-free";
const PROBE_PROMPT: &str = "Reply with exactly WC_OK and nothing else.";
const PROBE_TIMEOUT: Duration = Duration::from_secs(45);
const CTL_TIMEOUT: Duration = Duration::from_secs(8);
const CTL_LONG_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Backend {
    Warp,
    Tor,
    Proxy,
    Wireguard,
    Usque,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Warp => "warp",
            Self::Tor => "tor",
            Self::Proxy => "proxy",
            Self::Wireguard => "wireguard",
            Self::Usque => "usque",
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Config {
    backend: Backend,
    routing: bool,
    proxy_pool: String,
    proxy_active: String,
    tor_port: u16,
    tor_socks_port: u16,
    tor_password: String,
    wireguard_conf: String,
    probe_model: String,
    warp_last_rotation_ms: i64,
    warp_trusted_flags: u8,
    warp_port: u16,
    usque_config: String,
    usque_port: u16,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            backend: Backend::Warp,
            routing: false,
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
            usque_config: default_usque_config_path().to_string_lossy().into_owned(),
            usque_port: 40000,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "ocrun",
    version,
    about = "Isolated macOS wrapper for the system OpenCode v2 CLI"
)]
struct Cli {
    #[arg(long, global = true)]
    direct: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}
#[derive(Subcommand)]
enum Commands {
    Run(RunArgs),
    Rotate {
        #[arg(long, value_enum)]
        force_backend: Option<Backend>,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Probe,
    Backend {
        backend: Backend,
    },
    Routing {
        mode: RoutingMode,
    },
    Proxy {
        #[command(subcommand)]
        command: ProxyCommand,
    },
    Tor {
        #[arg(long, default_value_t = 9050)]
        port: u16,
        #[arg(long)]
        control_port: Option<u16>,
        #[arg(long, default_value = "")]
        password: String,
    },
    Wg {
        conf_path: PathBuf,
    },
    Repair,
    Ledger {
        #[arg(value_enum)]
        action: Option<LedgerAction>,
    },
    InitCommand,
    Purge {
        #[arg(long)]
        include_global: bool,
    },
}
#[derive(Args)]
struct RunArgs {
    #[arg(last = true, allow_hyphen_values = true)]
    args: Vec<String>,
}
#[derive(Subcommand)]
enum ProxyCommand {
    Set { url_or_file: String },
}
#[derive(Clone, Copy, ValueEnum)]
enum RoutingMode {
    On,
    Off,
}
#[derive(Clone, Copy, ValueEnum)]
enum LedgerAction {
    Clear,
}

fn base_dir() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("OCRUN_HOME") {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(".local/share/ocrun"))
}
fn engine_dir(base: &Path, name: &str) -> PathBuf {
    base.join("engine").join(name)
}
fn is_isolated_engine_comm(comm: &str) -> bool {
    Path::new(comm.trim())
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            ["opencode", "opencode-cli", "bun"]
                .iter()
                .any(|expected| name.eq_ignore_ascii_case(expected))
        })
}
fn isolated_service_pid(path: &Path) -> Option<i32> {
    let bytes = fs::read(path).ok()?;
    let service: Value = serde_json::from_slice(&bytes).ok()?;
    service
        .get("pid")
        .and_then(|value| value.as_i64().or_else(|| value.as_str()?.parse().ok()))
        .filter(|pid| *pid > 1 && *pid <= i32::MAX as i64)
        .map(|pid| pid as i32)
}
fn remove_service_file_for_pid(path: &Path, pid: i32) {
    if isolated_service_pid(path) == Some(pid) {
        let _ = fs::remove_file(path);
    }
}
#[cfg(unix)]
fn stop_isolated_engine(base: &Path) {
    let state_dir = engine_dir(base, "state").join("opencode");
    for service_path in [
        state_dir.join("service.json"),
        state_dir.join("service-local.json"),
    ] {
        let Some(pid) = isolated_service_pid(&service_path) else {
            continue;
        };
        let pid_text = pid.to_string();
        let is_engine_process =
            || process_name(&pid_text).is_some_and(|comm| is_isolated_engine_comm(&comm));
        if !is_engine_process() {
            remove_service_file_for_pid(&service_path, pid);
            continue;
        }
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && is_engine_process() {
            thread::sleep(Duration::from_millis(50));
        }
        if !is_engine_process() {
            remove_service_file_for_pid(&service_path, pid);
            continue;
        }
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        let kill_deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < kill_deadline && is_engine_process() {
            thread::sleep(Duration::from_millis(50));
        }
        if !is_engine_process() {
            remove_service_file_for_pid(&service_path, pid);
        }
    }
}
#[cfg(not(unix))]
fn stop_isolated_engine(_: &Path) {}

fn config_path(base: &Path) -> PathBuf {
    base.join("egress.json")
}
fn load_config(base: &Path) -> Result<Config, String> {
    let p = config_path(base);
    if !p.exists() {
        return Ok(Config::default());
    }
    let bytes = fs::read(&p).map_err(|e| format!("could not read egress settings: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("egress settings are invalid JSON: {e}"))
}
fn save_config(base: &Path, config: &Config) -> Result<(), String> {
    fs::create_dir_all(base).map_err(|e| format!("could not create ocrun data folder: {e}"))?;
    set_private_dir(base);
    atomic_write(
        &config_path(base),
        serde_json::to_vec_pretty(config).map_err(|e| e.to_string())?,
    )
}
fn atomic_write(path: &Path, bytes: Vec<u8>) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("could not write settings: {e}"))?;
    set_private(&tmp);
    fs::rename(&tmp, path).map_err(|e| format!("could not install settings: {e}"))?;
    set_private(path);
    Ok(())
}
#[cfg(unix)]
fn set_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn set_private(_: &Path) {}
#[cfg(unix)]
fn set_private_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn set_private_dir(_: &Path) {}
fn ensure_dirs(base: &Path) -> Result<(), String> {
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
fn engine_env(cmd: &mut Command, base: &Path) {
    cmd.env("XDG_CONFIG_HOME", engine_dir(base, "config"));
    cmd.env("XDG_DATA_HOME", engine_dir(base, "data"));
    cmd.env("XDG_STATE_HOME", engine_dir(base, "state"));
    cmd.env("XDG_CACHE_HOME", engine_dir(base, "cache"));
    for key in [
        "OPENCODE_CONFIG",
        "OPENCODE_CONFIG_DIR",
        "OPENCODE_CONFIG_CONTENT",
        "OPENCODE_DB",
    ] {
        cmd.env_remove(key);
    }
}
fn resolve_opencode() -> Result<PathBuf, String> {
    if let Some(bin) = std::env::var_os("OCRUN_OPENCODE_BIN") {
        let p = PathBuf::from(bin);
        if p.is_file() {
            return Ok(p);
        }
        return Err("OCRUN_OPENCODE_BIN does not point to a file".into());
    }
    if let Some(path) = std::env::var_os("PATH") {
        let dirs = std::env::split_paths(&path).collect::<Vec<_>>();
        for name in ["opencode", "opencode-cli"] {
            for dir in &dirs {
                let p = dir.join(name);
                if p.is_file() {
                    return Ok(p);
                }
            }
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    for p in [
        PathBuf::from("/opt/homebrew/bin/opencode"),
        home.join(".opencode/bin/opencode"),
    ] {
        if p.is_file() {
            return Ok(p);
        }
    }
    Err("OpenCode CLI was not found; set OCRUN_OPENCODE_BIN or add opencode to PATH".into())
}
fn tor_control_port(socks_port: u16) -> u16 {
    match socks_port {
        9050 => 9051,
        9150 => 9151,
        port => port.saturating_add(1),
    }
}
fn warp_port(config: &Config) -> u16 {
    if config.warp_port == 0 {
        40000
    } else {
        config.warp_port
    }
}
fn default_usque_config_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".local/share/ocrun/usque-config.json")
}
fn usque_config_path(config: &Config) -> PathBuf {
    if config.usque_config.is_empty() {
        default_usque_config_path()
    } else {
        PathBuf::from(&config.usque_config)
    }
}
fn usque_port(config: &Config) -> u16 {
    if config.usque_port == 0 {
        40000
    } else {
        config.usque_port
    }
}
fn resolve_usque() -> Result<PathBuf, String> {
    if let Some(bin) = std::env::var_os("OCRUN_USQUE_BIN") {
        let path = PathBuf::from(bin);
        if path.is_file() {
            return Ok(path);
        }
        return Err("OCRUN_USQUE_BIN does not point to a file".into());
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("usque");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    for candidate in [
        home.join(".cargo/bin/usque"),
        PathBuf::from("/opt/homebrew/bin/usque"),
    ] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("usque was not found; set OCRUN_USQUE_BIN or add usque to PATH".into())
}

struct ManagedUsque {
    child: Child,
    port: u16,
}
impl Drop for ManagedUsque {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}
fn free_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("could not allocate a loopback port: {e}"))?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|e| e.to_string())
}
fn register_usque(config_path: &Path) -> Result<(), String> {
    if config_path.exists() {
        return Ok(());
    }
    let parent = config_path
        .parent()
        .ok_or("usque config path has no parent directory")?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("could not create usque config directory: {e}"))?;
    set_private_dir(parent);
    let binary = resolve_usque()?;
    let output = match Command::new(binary)
        .arg("-c")
        .arg(config_path)
        .args(["register", "-a"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(err) => return Err(format!("could not run usque registration: {err}")),
    };
    if !output.status.success() {
        let _ = fs::remove_file(config_path);
        let details = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Err(format!("usque registration failed: {}", details.trim()));
    }
    if !config_path.is_file() {
        return Err("usque registration succeeded but did not create its config file".into());
    }
    set_private(config_path);
    Ok(())
}
fn usque_socks_ready(address: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(150)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
    if stream.write_all(&[5, 1, 0]).is_err() {
        return false;
    }
    let mut response = [0; 2];
    stream.read_exact(&mut response).is_ok() && response == [5, 0]
}
fn start_usque(config_path: &Path, port: u16) -> Result<ManagedUsque, String> {
    register_usque(config_path)?;
    let binary = resolve_usque()?;
    let child = Command::new(binary)
        .arg("-c")
        .arg(config_path)
        .args(["l4-socks", "-b", "127.0.0.1", "-p"])
        .arg(port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start usque SOCKS proxy: {e}"))?;
    let mut process = ManagedUsque { child, port };
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if usque_socks_ready(address) {
            return Ok(process);
        }
        if let Some(status) = process
            .child
            .try_wait()
            .map_err(|e| format!("could not check usque process: {e}"))?
        {
            return Err(format!(
                "usque SOCKS proxy exited before listening ({status})"
            ));
        }
        if Instant::now() >= deadline {
            return Err("usque SOCKS proxy did not listen within 10 seconds".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}
fn usque_upstream(port: u16) -> ProxySpec {
    ProxySpec::parse(&format!("socks5h://127.0.0.1:{port}")).expect("loopback SOCKS URL is valid")
}

fn proxy_for(config: &Config) -> Result<Option<ProxySpec>, String> {
    match config.backend {
        Backend::Proxy => {
            if config.proxy_active.is_empty() {
                return Err("No proxy is configured; use `ocrun proxy set` first".into());
            }
            Ok(Some(ProxySpec::parse(&config.proxy_active)?))
        }
        Backend::Tor => {
            if config.tor_port == 0 {
                return Err("Tor control port is not configured".into());
            }
            Ok(Some(ProxySpec::parse(&format!(
                "socks5h://127.0.0.1:{}",
                config.tor_socks_port
            ))?))
        }
        Backend::Warp => Ok(Some(warp_upstream(warp_port(config)))),
        Backend::Wireguard => Ok(None),
        Backend::Usque => Ok(Some(usque_upstream(usque_port(config)))),
    }
}
fn set_proxy_env(cmd: &mut Command, local: Option<String>) {
    for key in ["ALL_PROXY", "all_proxy"] {
        cmd.env_remove(key);
    }
    match local {
        Some(url) => {
            cmd.env("HTTP_PROXY", &url)
                .env("HTTPS_PROXY", &url)
                .env("http_proxy", &url)
                .env("https_proxy", &url)
                .env("NO_PROXY", "127.0.0.1,localhost,::1")
                .env("no_proxy", "127.0.0.1,localhost,::1");
        }
        None => {
            for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                cmd.env_remove(key);
            }
            cmd.env("NO_PROXY", "127.0.0.1,localhost,::1")
                .env("no_proxy", "127.0.0.1,localhost,::1");
        }
    }
}
fn new_gateway(config: &Config) -> Result<Option<Arc<Gateway>>, String> {
    new_gateway_with_upstream(config, None)
}
fn new_gateway_with_upstream(
    config: &Config,
    override_upstream: Option<ProxySpec>,
) -> Result<Option<Arc<Gateway>>, String> {
    let gateway = Arc::new(Gateway::start()?);
    if config.routing {
        if let Some(upstream) = override_upstream.or(proxy_for(config)?) {
            gateway.set_upstream(upstream);
        } else {
            gateway.set_direct();
        }
    } else {
        gateway.set_direct();
    }
    Ok(Some(gateway))
}
fn local_proxy(gateway: Option<&Arc<Gateway>>) -> Option<String> {
    gateway.map(|g| format!("http://{}", g.local_addr()))
}

fn main() {
    if let Err(err) = execute(Cli::parse()) {
        eprintln!("ocrun: {err}");
        std::process::exit(1);
    }
}
fn execute(cli: Cli) -> Result<(), String> {
    let base = base_dir()?;
    ensure_dirs(&base)?;
    let mut config = load_config(&base)?;
    if !config_path(&base).exists() {
        save_config(&base, &config)?;
    }
    let direct = cli.direct;
    match cli
        .command
        .unwrap_or(Commands::Run(RunArgs { args: Vec::new() }))
    {
        Commands::Run(args) => run(&base, &config, direct, args),
        Commands::Rotate { force_backend } => rotate(&base, &mut config, force_backend),
        Commands::Status { json } => status(&base, &config, json),
        Commands::Probe => {
            let usage = probe(&base, &config)?;
            println!("{}", usage.label());
            std::process::exit(usage.exit_code());
        }
        Commands::Backend { backend } => {
            config.backend = backend;
            save_config(&base, &config)?;
            println!("backend: {backend}");
            Ok(())
        }
        Commands::Routing { mode } => routing(&base, &mut config, mode),
        Commands::Proxy {
            command: ProxyCommand::Set { url_or_file },
        } => {
            let data = if Path::new(&url_or_file).is_file() {
                fs::read_to_string(&url_or_file)
                    .map_err(|e| format!("could not read proxy pool file: {e}"))?
            } else {
                url_or_file
            };
            let pool = ProxyPool::parse(&data)?;
            config.proxy_pool = data.trim().to_owned();
            config.proxy_active = pool.initial(
                Some(&config.proxy_active),
                &ocrun_egress::pool::new_session_token(),
            );
            config.backend = Backend::Proxy;
            save_config(&base, &config)?;
            println!(
                "proxy pool saved ({} candidate{})",
                pool.len(),
                if pool.len() == 1 { "" } else { "s" }
            );
            Ok(())
        }
        Commands::Tor {
            port,
            control_port,
            password,
        } => {
            config.tor_socks_port = port;
            config.tor_port = control_port.unwrap_or_else(|| tor_control_port(port));
            config.tor_password = password;
            config.backend = Backend::Tor;
            save_config(&base, &config)?;
            println!(
                "Tor SOCKS port configured on 127.0.0.1:{port} (control port {})",
                config.tor_port
            );
            Ok(())
        }
        Commands::Wg { conf_path } => {
            let canonical = fs::canonicalize(&conf_path)
                .map_err(|e| format!("could not open WireGuard config: {e}"))?;
            let text = fs::read_to_string(&canonical)
                .map_err(|e| format!("could not read WireGuard config: {e}"))?;
            ocrun_egress::wireguard::validate_config(&canonical, &text)?;
            config.wireguard_conf = canonical.to_string_lossy().into_owned();
            config.backend = Backend::Wireguard;
            save_config(&base, &config)?;
            println!("WireGuard config validated and saved");
            Ok(())
        }
        Commands::Repair => repair_warp(&base),
        Commands::Ledger { action } => ledger_command(&base, action),
        Commands::InitCommand => init_command(&base),
        Commands::Purge { include_global } => {
            let n = purge_free_identity(&base, include_global)?;
            println!(
                "{}",
                if n {
                    "isolated OpenCode free identity removed; backup saved"
                } else {
                    "no OpenCode free identity found"
                }
            );
            Ok(())
        }
    }
}

impl Usage {
    fn label(self) -> &'static str {
        match self {
            Self::Works => "Works",
            Self::QuotaLimited => "QuotaLimited",
            Self::IpBlocked => "IpBlocked",
            Self::NonIpRefusal => "NonIpRefusal",
            Self::Unverified => "Unverified",
        }
    }
    fn exit_code(self) -> i32 {
        match self {
            Self::Works => 0,
            Self::QuotaLimited => 2,
            Self::IpBlocked => 3,
            Self::NonIpRefusal => 4,
            Self::Unverified => 5,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Usage {
    Works,
    QuotaLimited,
    IpBlocked,
    NonIpRefusal,
    Unverified,
}
fn classify(status_ok: bool, text: &str) -> Usage {
    let lower = text.to_lowercase();
    if [
        "freeusagelimiterror",
        "free usage limit",
        "free-usage limit",
        "free_usage_limit",
        "freeusagelimit",
        "free usage reached",
        "usage limit reached",
        "daily free limit",
        "free limit reached",
        "quota exhausted",
        "free usage exceeded",
        "today's free messages",
        "used today's free",
    ]
    .iter()
    .any(|m| lower.contains(m))
        || (lower.contains("429")
            && (lower.contains("free") || lower.contains("quota") || lower.contains("usage limit")))
    {
        return Usage::QuotaLimited;
    }
    if [
        "freetiererror",
        "free tier error",
        "free-tier error",
        "free tier is not available",
        "free tier not available",
        "free_tier_not_available",
        "not available in your region",
        "not available in your country",
        "region not supported",
        "country not supported",
        "unsupported region",
        "unsupported country",
        "unsupported client",
        "client version",
        "update opencode",
        "upgrade opencode",
        "upgrade to a paid",
        "paid plan required",
        "subscription required",
        "fingerprint",
        "invalid client",
        "can only be used from within opencode",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return Usage::NonIpRefusal;
    }
    if [
        "ipblocked",
        "ip_blocked",
        "ip blocked",
        "ip address is blocked",
        "ip address has been blocked",
        "ip reputation",
        "address reputation",
        "reputation block",
        "abuse block",
        "abuse detected",
        "error 1020",
        "error code: 1020",
        "access denied |",
        "banned ip",
        "not available from your current network",
        "aren't available from your current network",
    ]
    .iter()
    .any(|m| lower.contains(m))
        || (lower.contains("ip")
            && (lower.contains("blocked") || lower.contains("banned") || lower.contains("abuse")))
    {
        return Usage::IpBlocked;
    }
    if status_ok && text.contains("WC_OK") {
        Usage::Works
    } else {
        Usage::Unverified
    }
}
fn probe_binary() -> Result<PathBuf, String> {
    resolve_opencode()
}
fn run_probe(base: &Path, config: &Config) -> Result<(Usage, String), String> {
    if config.routing && config.backend == Backend::Usque {
        let path = usque_config_path(config);
        let process = start_usque(&path, free_loopback_port()?)?;
        return run_probe_with_upstream(base, config, Some(usque_upstream(process.port)));
    }
    run_probe_with_upstream(base, config, None)
}
fn run_probe_with_upstream(
    base: &Path,
    config: &Config,
    upstream: Option<ProxySpec>,
) -> Result<(Usage, String), String> {
    let gateway = if config.routing {
        new_gateway_with_upstream(config, upstream)?
    } else {
        None
    };
    run_probe_with_proxy(base, config, local_proxy(gateway.as_ref()))
}
fn run_probe_via_live_gateway(
    base: &Path,
    config: &Config,
    gateway: &Arc<Gateway>,
) -> Result<(Usage, String), String> {
    run_probe_with_proxy(base, config, local_proxy(Some(gateway)))
}
fn run_probe_with_proxy(
    base: &Path,
    config: &Config,
    proxy: Option<String>,
) -> Result<(Usage, String), String> {
    let binary = probe_binary()?;
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("ocrun-probe-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root).map_err(|e| format!("could not create probe profile: {e}"))?;
    let _cleanup = TempCleanup(root.clone());
    let mut counts = [0u8; 5];
    for _ in 0..3 {
        let work = root.join(ocrun_egress::pool::new_session_token());
        fs::create_dir_all(&work)
            .map_err(|e| format!("could not create probe work folder: {e}"))?;
        let mut cmd = Command::new(&binary);
        cmd.args(["run", "--standalone", "--model"])
            .arg(&config.probe_model)
            .arg(PROBE_PROMPT)
            .current_dir(&work)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        engine_env(&mut cmd, &work);
        set_proxy_env(&mut cmd, proxy.clone());
        let usage = run_timed(&mut cmd, PROBE_TIMEOUT).unwrap_or(Usage::Unverified);
        let idx = match usage {
            Usage::Works => 0,
            Usage::QuotaLimited => 1,
            Usage::IpBlocked => 2,
            Usage::NonIpRefusal => 3,
            Usage::Unverified => 4,
        };
        counts[idx] += 1;
        if usage != Usage::Unverified && counts[idx] >= 2 {
            break;
        }
    }
    let _ = fs::remove_dir_all(&root);
    let usage = [
        Usage::Works,
        Usage::QuotaLimited,
        Usage::IpBlocked,
        Usage::NonIpRefusal,
    ]
    .into_iter()
    .find(|u| {
        let i = match u {
            Usage::Works => 0,
            Usage::QuotaLimited => 1,
            Usage::IpBlocked => 2,
            Usage::NonIpRefusal => 3,
            Usage::Unverified => 4,
        };
        counts[i] >= 2
    })
    .unwrap_or(Usage::Unverified);
    let _ = base;
    Ok((usage, String::new()))
}

struct TempCleanup(PathBuf);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_timed(cmd: &mut Command, timeout: Duration) -> Result<Usage, String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not start OpenCode probe: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = stdout.map(|mut p| {
        thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let err_thread = stderr.map(|mut p| {
        thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.read_to_end(&mut b);
            b
        })
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break Some(status),
            None if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => thread::sleep(Duration::from_millis(100)),
        }
    };
    let mut text = String::new();
    if let Some(t) = out_thread
        && let Ok(b) = t.join()
    {
        text.push_str(&String::from_utf8_lossy(&b));
    }
    if let Some(t) = err_thread
        && let Ok(b) = t.join()
    {
        text.push_str(&String::from_utf8_lossy(&b));
    }
    Ok(classify(status.is_some_and(|s| s.success()), &text))
}

#[cfg(unix)]
static CHILD_PID: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn forward_termination_signal(signal: libc::c_int) {
    let pid = CHILD_PID.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

#[cfg(unix)]
struct SignalForwarding {
    previous: [(libc::c_int, libc::sighandler_t); 2],
}
#[cfg(unix)]
impl SignalForwarding {
    fn install() -> Result<Self, String> {
        let handler = forward_termination_signal as *const () as libc::sighandler_t;
        let term = unsafe { libc::signal(libc::SIGTERM, handler) };
        if term == libc::SIG_ERR {
            return Err("could not install SIGTERM forwarding".into());
        }
        let hup = unsafe { libc::signal(libc::SIGHUP, handler) };
        if hup == libc::SIG_ERR {
            unsafe {
                libc::signal(libc::SIGTERM, term);
            }
            return Err("could not install SIGHUP forwarding".into());
        }
        Ok(Self {
            previous: [(libc::SIGTERM, term), (libc::SIGHUP, hup)],
        })
    }
    fn set_child(&self, pid: u32) {
        CHILD_PID.store(pid as libc::pid_t, Ordering::Release);
    }
    fn clear_child(&self) {
        CHILD_PID.store(0, Ordering::Release);
    }
}
#[cfg(unix)]
impl Drop for SignalForwarding {
    fn drop(&mut self) {
        self.clear_child();
        for (signal, previous) in self.previous {
            unsafe {
                libc::signal(signal, previous);
            }
        }
    }
}
#[cfg(not(unix))]
struct SignalForwarding;
#[cfg(not(unix))]
impl SignalForwarding {
    fn install() -> Result<Self, String> {
        Ok(Self)
    }
    fn set_child(&self, _: u32) {}
    fn clear_child(&self) {}
}

fn run(base: &Path, config: &Config, direct: bool, args: RunArgs) -> Result<(), String> {
    stop_isolated_engine(base);
    let binary = resolve_opencode()?;
    let usque_process = if !direct && config.routing && config.backend == Backend::Usque {
        Some(start_usque(
            &usque_config_path(config),
            free_loopback_port()?,
        )?)
    } else {
        None
    };
    let managed_usque = Arc::new(Mutex::new(usque_process));
    let mut gateway_config = config.clone();
    if let Some(process) = managed_usque
        .lock()
        .map_err(|_| "usque process lock is poisoned")?
        .as_ref()
    {
        gateway_config.usque_port = process.port;
    }
    let gateway = if direct {
        None
    } else {
        new_gateway(&gateway_config)?
    };
    let ctl_stop = Arc::new(AtomicBool::new(false));
    let ctl_path = base.join("ctl.sock");
    let ctl_thread = if !direct {
        Some(start_control(
            base.to_path_buf(),
            ctl_path.clone(),
            Arc::clone(&ctl_stop),
            gateway.clone(),
            gateway_config.clone(),
            Arc::clone(&managed_usque),
        )?)
    } else {
        None
    };
    let mut cmd = Command::new(binary);
    cmd.args(&args.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    engine_env(&mut cmd, base);
    set_proxy_env(&mut cmd, local_proxy(gateway.as_ref()));
    let signal_forwarding = SignalForwarding::install()?;
    let status = match cmd.spawn() {
        Ok(mut child) => {
            signal_forwarding.set_child(child.id());
            let status = child
                .wait()
                .map_err(|e| format!("could not wait for OpenCode: {e}"));
            signal_forwarding.clear_child();
            status
        }
        Err(e) => Err(format!("could not start OpenCode: {e}")),
    };
    stop_isolated_engine(base);
    ctl_stop.store(true, Ordering::Release);
    #[cfg(unix)]
    if ctl_thread.is_some() {
        let _ = std::os::unix::net::UnixStream::connect(&ctl_path);
    }
    if let Some(g) = gateway {
        g.shutdown();
    }
    let _ = fs::remove_file(&ctl_path);
    if let Some(join) = ctl_thread {
        let _ = join.join();
    }
    drop(signal_forwarding);
    let status = status?;
    if !status.success() {
        return Err(format!("OpenCode exited with {status}"));
    }
    Ok(())
}

#[cfg(unix)]
fn start_control(
    base: PathBuf,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    gateway: Option<Arc<Gateway>>,
    config: Config,
    managed_usque: Arc<Mutex<Option<ManagedUsque>>>,
) -> Result<thread::JoinHandle<()>, String> {
    use std::os::unix::net::UnixListener;
    if socket.exists() {
        use std::os::unix::net::UnixStream;
        if UnixStream::connect(&socket).is_ok() {
            return Err("another ocrun session already owns ctl.sock".into());
        }
        let _ = fs::remove_file(&socket);
    }
    let listener =
        UnixListener::bind(&socket).map_err(|e| format!("could not create control socket: {e}"))?;
    set_private(&socket);
    thread::Builder::new().name("ocrun-control".into()).spawn(move || {
        let mut live_config = config;
        while !stop.load(Ordering::Acquire) {
            let (stream, _) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            if stop.load(Ordering::Acquire) { break; }
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                let method = request["method"].as_str().unwrap_or("");
                if let Some(route) = request.get("config") {
                    if let Some(routing) = route["routing"].as_bool() { live_config.routing = routing; }
                    if let Some(backend) = route["backend"].as_str() {
                        live_config.backend = match backend {
                            "warp" => Backend::Warp,
                            "tor" => Backend::Tor,
                            "proxy" => Backend::Proxy,
                            "wireguard" => Backend::Wireguard,
                            "usque" => Backend::Usque,
                            _ => live_config.backend,
                        };
                    }
                    if let Some(proxy) = route["proxyActive"].as_str() { live_config.proxy_active = proxy.to_owned(); }
                }
                let answer = match method {
                    "status" => json!({"ok":true,"backend":live_config.backend.to_string(),"generation":gateway.as_ref().map_or(0, |g| g.generation()),"connections":gateway.as_ref().map_or(0, |g| g.connection_count()),"oldConnections":gateway.as_ref().map_or(0, |g| g.old_connection_count()),"port":gateway.as_ref().map(|g| g.port())}),
                    "swap" | "swap_direct" => match gateway.as_ref() {
                        Some(g) if method == "swap_direct" || request["upstream"].as_str() == Some("direct") || request["upstream"].is_null() => json!({"ok":true,"generation":g.set_direct()}),
                        Some(g) => match request["upstream"].as_str().ok_or_else(|| "upstream is missing".to_owned()).and_then(ProxySpec::parse) { Ok(spec) => json!({"ok":true,"generation":g.set_upstream(spec)}), Err(e) => json!({"ok":false,"error":e}) },
                        None => json!({"ok":false,"error":"gateway is not active"}),
                    },
                    "probe" => {
                        let probe = match gateway.as_ref() {
                            Some(gateway) => run_probe_via_live_gateway(&base, &live_config, gateway),
                            None => run_probe(&base, &live_config),
                        };
                        match probe.and_then(|(usage, _)| record_usage(&base, &live_config, usage).map(|()| usage)) {
                            Ok(usage) => json!({"ok":true,"verdict":usage.label()}),
                            Err(error) => json!({"ok":false,"error":error}),
                        }
                    },
                    "rotate" => match rotate_impl(&base, &mut live_config, None, gateway.as_ref(), Some(&managed_usque)) {
                        Ok(rotated) => json!({"ok":true,"rotated":rotated,"backend":live_config.backend.to_string(),"generation":gateway.as_ref().map_or(0, |g| g.generation())}),
                        Err(error) => json!({"ok":false,"error":error}),
                    },
                    _ => json!({"ok":false,"error":"unknown method"}),
                };
                let _ = writeln!(reader.get_mut(), "{answer}");
            }
        }
        let _ = fs::remove_file(socket);
    }).map_err(|e| format!("could not start control server: {e}"))
}
#[cfg(not(unix))]
fn start_control(
    _: PathBuf,
    _: PathBuf,
    _: Arc<AtomicBool>,
    _: Option<Arc<Gateway>>,
    _: Config,
    _: Arc<Mutex<Option<ManagedUsque>>>,
) -> Result<thread::JoinHandle<()>, String> {
    Err("control socket requires Unix domain sockets".into())
}

#[cfg(unix)]
fn ctl_request(path: &Path, request: Value) -> Result<Value, String> {
    ctl_request_with_timeout(path, request, CTL_TIMEOUT)
}
#[cfg(unix)]
fn ctl_request_with_timeout(
    path: &Path,
    request: Value,
    timeout: Duration,
) -> Result<Value, String> {
    use std::os::unix::net::UnixStream;
    let mut stream =
        UnixStream::connect(path).map_err(|e| format!("control socket unavailable: {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    writeln!(stream, "{request}").map_err(|e| format!("could not send control request: {e}"))?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|e| format!("could not read control response: {e}"))?;
    serde_json::from_str(&line).map_err(|e| format!("invalid control response: {e}"))
}
#[cfg(not(unix))]
fn ctl_request(_: &Path, _: Value) -> Result<Value, String> {
    Err("control socket requires Unix domain sockets".into())
}
#[cfg(not(unix))]
fn ctl_request_with_timeout(_: &Path, _: Value, _: Duration) -> Result<Value, String> {
    Err("control socket requires Unix domain sockets".into())
}
fn probe(base: &Path, config: &Config) -> Result<Usage, String> {
    let socket = base.join("ctl.sock");
    match ctl_request_with_timeout(&socket, json!({"method":"probe"}), CTL_LONG_TIMEOUT) {
        Ok(response) => {
            if response["ok"].as_bool() != Some(true) {
                return Err(response["error"]
                    .as_str()
                    .unwrap_or("live probe failed")
                    .to_owned());
            }
            usage_from_label(response["verdict"].as_str().unwrap_or(""))
                .ok_or_else(|| "live probe returned an unknown verdict".into())
        }
        Err(error) if error.starts_with("control socket unavailable:") => {
            let (usage, _) = run_probe(base, config)?;
            record_usage(base, config, usage)?;
            Ok(usage)
        }
        Err(error) => Err(error),
    }
}
fn usage_from_label(label: &str) -> Option<Usage> {
    match label {
        "Works" => Some(Usage::Works),
        "QuotaLimited" => Some(Usage::QuotaLimited),
        "IpBlocked" => Some(Usage::IpBlocked),
        "NonIpRefusal" => Some(Usage::NonIpRefusal),
        "Unverified" => Some(Usage::Unverified),
        _ => None,
    }
}

fn rotate(base: &Path, config: &mut Config, force: Option<Backend>) -> Result<(), String> {
    let socket = base.join("ctl.sock");
    let should_forward = if let Some(force_backend) = force {
        ctl_request(&socket, json!({"method":"status"}))
            .ok()
            .and_then(|status| {
                status["backend"]
                    .as_str()
                    .and_then(|name| Backend::from_str(name, true).ok())
            })
            == Some(force_backend)
    } else {
        true
    };
    if should_forward {
        match ctl_request_with_timeout(&socket, json!({"method":"rotate"}), CTL_LONG_TIMEOUT) {
            Ok(response) => {
                if response["ok"].as_bool() != Some(true) {
                    return Err(response["error"]
                        .as_str()
                        .unwrap_or("live rotation failed")
                        .to_owned());
                }
                let backend = response["backend"]
                    .as_str()
                    .and_then(|name| Backend::from_str(name, true).ok())
                    .unwrap_or_else(|| force.unwrap_or(config.backend));
                let rotated = response["rotated"].as_bool().unwrap_or(true);
                let generation = response["generation"].as_u64();
                print_rotation_result(backend, rotated, generation);
                return Ok(());
            }
            Err(error) if error.starts_with("control socket unavailable:") => {}
            Err(error) => return Err(error),
        }
    }
    let changed = rotate_impl(base, config, force, None, None)?;
    print_rotation_result(config.backend, changed, None);
    Ok(())
}
fn print_rotation_result(backend: Backend, rotated: bool, generation: Option<u64>) {
    if backend == Backend::Usque {
        if rotated {
            if let Some(generation) = generation {
                println!("rotated and verified through usque (generation {generation})");
            } else {
                println!("rotated and verified through usque");
            }
        } else {
            println!("current route is already verified through usque");
        }
    } else if rotated {
        println!("rotated and verified through {backend}");
    } else {
        println!("current route is already verified through {backend}");
    }
}
fn rotate_impl(
    base: &Path,
    config: &mut Config,
    force: Option<Backend>,
    live: Option<&Arc<Gateway>>,
    managed_usque: Option<&Arc<Mutex<Option<ManagedUsque>>>>,
) -> Result<bool, String> {
    if let Some(backend) = force {
        config.backend = backend;
    }
    config.routing = true;
    let changed = match config.backend {
        Backend::Proxy => rotate_proxy_pool(base, config)?,
        Backend::Tor => rotate_tor(base, config)?,
        Backend::Warp => rotate_warp(base, config)?,
        Backend::Usque => rotate_usque(base, config, live, managed_usque)?,
        Backend::Wireguard => return Err("WireGuard does not have an in-place rotation operation; update the config or use another backend".into()),
    };
    config.routing = true;
    save_config(base, config)?;
    if changed {
        swap_live_route(base, config, live)?;
    }
    match purge_free_identity(base, false) {
        Ok(true) => println!("isolated OpenCode free identity purged (backup saved)"),
        Ok(false) => {}
        Err(err) => eprintln!("ocrun: rotation succeeded but identity cleanup failed: {err}"),
    }
    Ok(changed)
}

fn record_bucket_usage(base: &Path, bucket: &str, usage: Usage) -> Result<(), String> {
    let path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&path);
    match usage {
        Usage::Works => ledger.mark_works(bucket, now_ms()),
        Usage::QuotaLimited => ledger.mark_quota(bucket, now_ms()),
        Usage::IpBlocked => ledger.mark_ip_blocked(bucket, now_ms()),
        Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(bucket, now_ms()),
    }
    ledger.save(&path)
}

fn rotate_proxy_pool(base: &Path, config: &mut Config) -> Result<bool, String> {
    let pool = ProxyPool::parse(&config.proxy_pool)?;
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let active = config.proxy_active.clone();
    let now = now_ms();
    if !active.is_empty() {
        let mut current = config.clone();
        current.routing = true;
        let usage = run_probe(base, &current)?.0;
        if usage == Usage::NonIpRefusal {
            return Err(
                "the provider refused free usage for a non-IP reason; rotation stopped".into(),
            );
        }
        if let Ok(ip) = trace_ip(&current)
            && let Some(bucket) = bucket_key(&ip)
        {
            match usage {
                Usage::Works => ledger.mark_works(&bucket, now),
                Usage::QuotaLimited => ledger.mark_quota(&bucket, now),
                Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now),
                Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(&bucket, now),
            }
        }
        if usage == Usage::Works {
            ledger.mark_candidate_ok(&candidate_key(&active));
            ledger.save(&ledger_path)?;
            return Ok(false);
        }
    }
    let mut selected = None;
    let mut non_ip_refusal = false;
    let mut ledger_error = None;
    pool.next_candidates(&active, |candidate| {
        let key = candidate_key(&candidate);
        if ledger.candidate_cooling(&key, now) {
            return false;
        }
        let mut trial = config.clone();
        trial.proxy_active = candidate.clone();
        trial.routing = true;
        let first = trace_ip(&trial).and_then(|ip| {
            bucket_key(&ip).ok_or_else(|| "Cloudflare trace returned an invalid IP".to_owned())
        });
        let second = trace_ip(&trial).and_then(|ip| {
            bucket_key(&ip).ok_or_else(|| "Cloudflare trace returned an invalid IP".to_owned())
        });
        let (first, second) = match (first, second) {
            (Ok(first), Ok(second)) => (first, second),
            _ => {
                ledger.mark_candidate_failure(&key, now);
                if let Err(err) = ledger.save(&ledger_path) {
                    ledger_error = Some(err);
                    return true;
                }
                return false;
            }
        };
        if first != second {
            ledger.cool_candidate(&key, now, CANDIDATE_MAX_COOLDOWN_MS);
            if let Err(err) = ledger.save(&ledger_path) {
                ledger_error = Some(err);
                return true;
            }
            return false;
        }
        if ledger.bucket_cooling_reason(&first, now).is_some() {
            return false;
        }
        let result = run_probe(base, &trial)
            .map(|(usage, _)| usage)
            .unwrap_or(Usage::Unverified);
        match result {
            Usage::Works => {
                ledger.mark_candidate_ok(&key);
                ledger.mark_works(&first, now);
                selected = Some(candidate);
            }
            Usage::QuotaLimited => {
                ledger.mark_candidate_ok(&key);
                ledger.mark_quota(&first, now);
            }
            Usage::IpBlocked => {
                ledger.mark_candidate_ok(&key);
                ledger.mark_ip_blocked(&first, now);
            }
            Usage::NonIpRefusal => non_ip_refusal = true,
            Usage::Unverified => {
                ledger.mark_candidate_failure(&key, now);
            }
        }
        if let Err(err) = ledger.save(&ledger_path) {
            ledger_error = Some(err);
            return true;
        }
        selected.is_some() || non_ip_refusal
    });
    if let Some(err) = ledger_error {
        return Err(err);
    }
    if non_ip_refusal {
        return Err("the provider refused free usage for a non-IP reason; rotation stopped".into());
    }
    config.proxy_active =
        selected.ok_or("no proxy candidate passed the 2-of-3 usage verification")?;
    Ok(true)
}

fn rotate_tor(base: &Path, config: &Config) -> Result<bool, String> {
    let current_usage = run_probe(base, config)?.0;
    if current_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; Tor rotation stopped".into(),
        );
    }
    let current_trace = trace_report(config).ok();
    let mut previous_ip = current_trace.as_ref().map(|(ip, _)| ip.clone());
    let mut visited = HashSet::new();
    if let Some((ip, _)) = current_trace
        && let Some(bucket) = bucket_key(&ip)
    {
        visited.insert(bucket.clone());
        record_bucket_usage(base, &bucket, current_usage)?;
    }
    if current_usage == Usage::Works {
        return Ok(false);
    }
    let mut last_newnym: Option<Instant> = None;
    for _attempt in 0..3 {
        if let Some(last) = last_newnym {
            let elapsed = last.elapsed();
            if elapsed < Duration::from_secs(10) {
                thread::sleep(Duration::from_secs(10) - elapsed);
            }
        }
        ocrun_egress::tor::newnym(config.tor_port, &config.tor_password)?;
        last_newnym = Some(Instant::now());
        thread::sleep(Duration::from_millis(1500));
        let deadline = Instant::now() + Duration::from_secs(24);
        let mut changed_exit = None;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if let Ok((ip, _)) =
                trace_report_with_budget(config, remaining.min(Duration::from_secs(3)))
                && previous_ip.as_deref() != Some(ip.as_str())
            {
                changed_exit = bucket_key(&ip).map(|bucket| (ip, bucket));
                if changed_exit.is_some() {
                    break;
                }
            }
            let pause = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(500));
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
        let Some((ip, bucket)) = changed_exit else {
            continue;
        };
        previous_ip = Some(ip);
        if !visited.insert(bucket.clone()) {
            continue;
        }
        if Ledger::load(&base.join("egress-ledger.json"))
            .bucket_cooling_reason(&bucket, now_ms())
            .is_some()
        {
            continue;
        }
        let usage = run_probe(base, config)?.0;
        if usage == Usage::NonIpRefusal {
            return Err(
                "the provider refused free usage for a non-IP reason; Tor rotation stopped".into(),
            );
        }
        record_bucket_usage(base, &bucket, usage)?;
        if usage == Usage::Works {
            return Ok(true);
        }
    }
    Err("Tor rotation tried three circuits without finding a verified free-usage exit".into())
}

fn restore_warp_route(config: &Config, timeout: Duration) -> Result<(), String> {
    ensure_warp_proxy_mode(config)?;
    warp_checked(&["--accept-tos", "--no-ansi", "connect"])?;
    wait_warp_verified(config, None, timeout).map(|_| ())
}

fn rotate_warp(base: &Path, config: &mut Config) -> Result<bool, String> {
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let initial_usage = run_probe(base, config)?.0;
    if initial_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; WARP rotation stopped".into(),
        );
    }
    let current_trace = trace_report(config).ok();
    let mut previous_ip = current_trace.as_ref().map(|(ip, _)| ip.clone());
    let mut visited = HashSet::new();
    if let Some((ip, _)) = current_trace
        && let Some(bucket) = bucket_key(&ip)
    {
        visited.insert(bucket.clone());
        match initial_usage {
            Usage::Works => ledger.mark_works(&bucket, now_ms()),
            Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
            Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
        }
        ledger.save(&ledger_path)?;
    }
    if initial_usage == Usage::Works {
        return Ok(false);
    }
    let now = now_ms();
    let cooldown = 45 * 60_000_i64;
    let until = read_cooldown(base).unwrap_or(0);
    if until > now {
        return Err(format!(
            "WARP rotation is cooling down until {}",
            local_datetime(until)
        ));
    }
    config.warp_trusted_flags |= unblock_trusted_warp()?;
    let mut last_error =
        "WARP could not find a verified free-usage exit after three registrations".to_owned();
    for attempt in 0..3 {
        if attempt > 0 {
            thread::sleep(Duration::from_secs(if attempt == 1 { 4 } else { 8 }));
        }
        let _ = warp_checked(&["--accept-tos", "--no-ansi", "disconnect"]);
        if let Err(err) = warp_checked(&["--accept-tos", "--no-ansi", "registration", "new"]) {
            write_cooldown(base, now_ms().saturating_add(cooldown))?;
            let _ = restore_warp_route(config, Duration::from_secs(20));
            return Err(err);
        }
        let _ = fs::remove_file(base.join("rotation-cooldown.json"));
        if let Err(err) = ensure_warp_proxy_mode(config)
            .and_then(|()| warp_checked(&["--accept-tos", "--no-ansi", "connect"]))
        {
            last_error = err;
            continue;
        }
        let (ip, warp) =
            match wait_warp_verified(config, previous_ip.as_deref(), Duration::from_secs(30)) {
                Ok(trace) => trace,
                Err(err) => {
                    last_error = err;
                    continue;
                }
            };
        previous_ip = Some(ip.clone());
        let Some(bucket) = bucket_key(&ip) else {
            continue;
        };
        if !visited.insert(bucket.clone())
            || ledger.bucket_cooling_reason(&bucket, now_ms()).is_some()
        {
            continue;
        }
        let usage = run_probe(base, config)?.0;
        if usage == Usage::NonIpRefusal {
            return Err(
                "the provider refused free usage for a non-IP reason; WARP rotation stopped".into(),
            );
        }
        match usage {
            Usage::Works => {
                ledger.mark_works(&bucket, now_ms());
                ledger.save(&ledger_path)?;
                config.warp_last_rotation_ms = now_ms();
                return Ok(true);
            }
            Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
            Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
            Usage::NonIpRefusal => unreachable!(),
        }
        ledger.save(&ledger_path)?;
        if !warp_active(&warp) {
            last_error = format!("Cloudflare trace reported warp={warp}");
        }
    }
    match restore_warp_route(config, Duration::from_secs(20)) {
        Ok(()) => Err(format!(
            "{last_error}; restored and verified the WARP proxy route"
        )),
        Err(restore_err) => Err(format!(
            "{last_error}; WARP route restoration failed: {restore_err}"
        )),
    }
}

fn rotate_usque(
    base: &Path,
    config: &mut Config,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<Option<ManagedUsque>>>>,
) -> Result<bool, String> {
    if live.is_some() && managed.is_none() {
        return Err("live usque rotation requires ownership of its managed process".into());
    }
    let current_usage = match live {
        Some(gateway) => run_probe_via_live_gateway(base, config, gateway)?.0,
        None => run_probe(base, config)?.0,
    };
    if current_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; usque rotation stopped".into(),
        );
    }
    if current_usage == Usage::Works {
        return Ok(false);
    }
    let current_trace = match live {
        Some(gateway) => trace_gateway(Some(gateway), Duration::from_secs(15)).ok(),
        None => trace_report(config).ok(),
    };
    let mut previous_ip = current_trace.as_ref().map(|(ip, _)| ip.clone());
    let mut visited = HashSet::new();
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    if let Some((ip, _)) = current_trace
        && let Some(bucket) = bucket_key(&ip)
    {
        visited.insert(bucket.clone());
        match current_usage {
            Usage::Works => ledger.mark_works(&bucket, now_ms()),
            Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
            Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
        }
        ledger.save(&ledger_path)?;
    }
    let now = now_ms();
    if let Some(until) = read_cooldown(base).filter(|until| *until > now) {
        return Err(format!(
            "usque rotation is cooling down until {}",
            local_datetime(until)
        ));
    }

    let target_config = usque_config_path(config);
    let target_parent = target_config
        .parent()
        .ok_or("usque config path has no parent directory")?;
    fs::create_dir_all(target_parent)
        .map_err(|e| format!("could not create usque config directory: {e}"))?;
    set_private_dir(target_parent);
    let mut last_error =
        "usque could not find a verified free-usage exit after three registrations".to_owned();
    for attempt in 0..3 {
        let temp_config = target_parent.join(format!(
            ".usque-rotation-{}-{attempt}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&temp_config);
        let _cleanup = TempFileCleanup(temp_config.clone());
        if let Err(err) = register_usque(&temp_config) {
            write_cooldown(base, now_ms().saturating_add(45 * 60_000_i64))?;
            return Err(err);
        }
        let candidate = match start_usque(&temp_config, free_loopback_port()?) {
            Ok(process) => process,
            Err(err) => {
                last_error = err;
                continue;
            }
        };
        let upstream = usque_upstream(candidate.port);
        let (ip, _warp) = match trace_with_upstream(&upstream, Duration::from_secs(12)) {
            Ok(trace) if warp_active(&trace.1) => trace,
            Ok((_, warp)) => {
                last_error = format!("Cloudflare trace reported warp={warp}");
                continue;
            }
            Err(err) => {
                last_error = err;
                continue;
            }
        };
        if previous_ip.as_deref() == Some(ip.as_str()) {
            last_error = "usque registration returned the previous exit IP".into();
            continue;
        }
        previous_ip = Some(ip.clone());
        let Some(bucket) = bucket_key(&ip) else {
            last_error = "Cloudflare trace returned an invalid IP bucket".into();
            continue;
        };
        if !visited.insert(bucket.clone())
            || ledger.bucket_cooling_reason(&bucket, now_ms()).is_some()
        {
            last_error =
                "usque registration returned a previously seen or cooling IP bucket".into();
            continue;
        }
        let mut trial = config.clone();
        trial.usque_port = candidate.port;
        let usage = run_probe_with_upstream(base, &trial, Some(upstream))?.0;
        match usage {
            Usage::Works => {
                ledger.mark_works(&bucket, now_ms());
                ledger.save(&ledger_path)?;
                let parent = target_config
                    .parent()
                    .ok_or("usque config path has no parent directory")?;
                fs::create_dir_all(parent)
                    .map_err(|e| format!("could not create usque config directory: {e}"))?;
                set_private_dir(parent);
                let previous_config = fs::read(&target_config)
                    .map_err(|e| format!("could not preserve current usque config: {e}"))?;
                let new_port = free_loopback_port()?;
                fs::rename(&temp_config, &target_config).map_err(|e| {
                    format!("could not atomically install rotated usque config: {e}")
                })?;
                set_private(&target_config);
                let process = match start_usque(&target_config, new_port) {
                    Ok(process) => process,
                    Err(error) => {
                        return match atomic_write(&target_config, previous_config) {
                            Ok(()) => Err(error),
                            Err(restore_error) => Err(format!(
                                "{error}; restoring the previous usque config failed: {restore_error}"
                            )),
                        };
                    }
                };
                let new_port = process.port;
                let mut managed_guard = match managed
                    .map(|owner| owner.lock().map_err(|_| "usque process lock is poisoned"))
                    .transpose()
                {
                    Ok(guard) => guard,
                    Err(error) => {
                        drop(process);
                        return match atomic_write(&target_config, previous_config) {
                            Ok(()) => Err(error.to_owned()),
                            Err(restore_error) => Err(format!(
                                "{error}; restoring the previous usque config failed: {restore_error}"
                            )),
                        };
                    }
                };
                if let Some(gateway) = live {
                    gateway.set_upstream(usque_upstream(new_port));
                    gateway.drain_old(1_000);
                }
                if let Some(children) = managed_guard.as_mut() {
                    **children = Some(process);
                }
                config.usque_port = new_port;
                let _ = fs::remove_file(base.join("rotation-cooldown.json"));
                return Ok(true);
            }
            Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
            Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
            Usage::NonIpRefusal => {
                return Err(
                    "the provider refused free usage for a non-IP reason; usque rotation stopped"
                        .into(),
                );
            }
        }
        ledger.save(&ledger_path)?;
        last_error = format!(
            "new usque exit {ip} failed usage verification ({})",
            usage.label()
        );
    }
    Err(last_error)
}

struct TempFileCleanup(PathBuf);
impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn swap_live_route(
    base: &Path,
    config: &Config,
    live: Option<&Arc<Gateway>>,
) -> Result<(), String> {
    if config.backend == Backend::Usque {
        return Ok(());
    }
    let upstream = if config.routing {
        proxy_for(config)?
    } else {
        None
    };
    if let Some(gateway) = live {
        if let Some(spec) = upstream {
            gateway.set_upstream(spec);
        } else {
            gateway.set_direct();
        }
        return Ok(());
    }
    let socket = base.join("ctl.sock");
    if !socket.exists() {
        return Ok(());
    }
    let route_config = json!({
        "backend": config.backend.to_string(),
        "routing": config.routing,
        "proxyActive": config.proxy_active,
    });
    let request = match upstream {
        Some(spec) => json!({"method":"swap","upstream":spec.url(),"config":route_config}),
        None => json!({"method":"swap_direct","config":route_config}),
    };
    match ctl_request(&socket, request) {
        Ok(response) if response["ok"].as_bool() == Some(true) => Ok(()),
        Ok(response) => Err(response["error"]
            .as_str()
            .unwrap_or("live gateway refused route swap")
            .to_owned()),
        Err(_) => {
            let _ = fs::remove_file(socket);
            Ok(())
        }
    }
}

fn trace_ip(config: &Config) -> Result<String, String> {
    trace_report(config).map(|(ip, _)| ip)
}

fn parse_trace(text: &str) -> Result<(String, String), String> {
    let ip = text
        .lines()
        .find_map(|line| line.strip_prefix("ip=").map(str::to_owned))
        .ok_or_else(|| "Cloudflare trace did not return an IP".to_owned())?;
    let warp = text
        .lines()
        .find_map(|line| line.strip_prefix("warp=").map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("Cloudflare trace returned an invalid IP".into());
    }
    Ok((ip, warp))
}

fn trace_gateway(
    gateway: Option<&Arc<Gateway>>,
    budget: Duration,
) -> Result<(String, String), String> {
    trace_gateway_using_proxy(local_proxy(gateway), budget)
}
fn trace_gateway_using_proxy(
    proxy: Option<String>,
    budget: Duration,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + budget;
    let mut last_error = "Cloudflare trace request failed".to_owned();
    for attempt in 0..3 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let max_seconds = remaining.as_secs_f64().min(5.0);
        let timeout = format!("{max_seconds:.2}");
        let mut cmd = Command::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--max-time",
            &timeout,
            "https://www.cloudflare.com/cdn-cgi/trace",
        ]);
        set_proxy_env(&mut cmd, proxy.clone());
        match cmd.output() {
            Ok(out) if out.status.success() => {
                match parse_trace(&String::from_utf8_lossy(&out.stdout)) {
                    Ok(trace) => return Ok(trace),
                    Err(err) => last_error = err,
                }
            }
            Ok(_) => last_error = "Cloudflare trace request failed".into(),
            Err(_) => last_error = "could not run curl for Cloudflare trace".into(),
        }
        if attempt < 2 {
            let pause = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
    }
    Err(last_error)
}

fn trace_with_upstream(upstream: &ProxySpec, budget: Duration) -> Result<(String, String), String> {
    let gateway = Arc::new(Gateway::start()?);
    gateway.set_upstream(upstream.clone());
    trace_gateway(Some(&gateway), budget)
}

fn warp_active(warp: &str) -> bool {
    matches!(warp, "on" | "plus")
}

fn warp_upstream(port: u16) -> ProxySpec {
    let socks = ProxySpec::parse(&format!("socks5h://127.0.0.1:{port}"))
        .expect("loopback SOCKS URL is valid");
    if trace_with_upstream(&socks, Duration::from_secs(2)).is_ok_and(|(_, warp)| warp_active(&warp))
    {
        return socks;
    }
    let http =
        ProxySpec::parse(&format!("http://127.0.0.1:{port}")).expect("loopback HTTP URL is valid");
    if trace_with_upstream(&http, Duration::from_secs(2)).is_ok_and(|(_, warp)| warp_active(&warp))
    {
        return http;
    }
    socks
}

fn record_usage(base: &Path, config: &Config, usage: Usage) -> Result<(), String> {
    let Ok(ip) = trace_ip(config) else {
        return Ok(());
    };
    let Some(bucket) = bucket_key(&ip) else {
        return Ok(());
    };
    let path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&path);
    match usage {
        Usage::Works => ledger.mark_works(&bucket, now_ms()),
        Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
        Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
        Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
    }
    ledger.save(&path)
}

fn trace_report_with_budget(config: &Config, budget: Duration) -> Result<(String, String), String> {
    let deadline = Instant::now() + budget;
    if config.routing && config.backend == Backend::Usque {
        let process = start_usque(&usque_config_path(config), free_loopback_port()?)?;
        let gateway = new_gateway_with_upstream(config, Some(usque_upstream(process.port)))?;
        return trace_gateway(
            gateway.as_ref(),
            deadline.saturating_duration_since(Instant::now()),
        );
    }
    let gateway = if config.routing {
        new_gateway(config)?
    } else {
        None
    };
    trace_gateway(
        gateway.as_ref(),
        deadline.saturating_duration_since(Instant::now()),
    )
}
fn trace_report(config: &Config) -> Result<(String, String), String> {
    trace_report_with_budget(config, Duration::from_secs(15))
}

fn wait_warp_verified(
    config: &Config,
    previous_ip: Option<&str>,
    timeout: Duration,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + timeout;
    let upstream = warp_upstream(warp_port(config));
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, warp_port(config)));
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("WARP proxy did not become verified before timeout".into());
        }
        if TcpStream::connect_timeout(&address, remaining.min(Duration::from_millis(500))).is_ok() {
            let trace_budget = remaining.min(Duration::from_secs(3));
            if let Ok((ip, warp)) = trace_with_upstream(&upstream, trace_budget)
                && warp_active(&warp)
                && previous_ip.is_none_or(|previous| previous != ip)
            {
                return Ok((ip, warp));
            }
        }
        let pause = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(400));
        if !pause.is_zero() {
            thread::sleep(pause);
        }
    }
}

struct StatusDetails<'a> {
    live: Option<&'a Value>,
    trace: Option<&'a (String, String)>,
    warp_service: &'a str,
    warp_tunnel: &'a str,
    warp_proxy_owner: Option<&'a str>,
    usque_binary: &'a str,
    usque_config_exists: bool,
    tor_owner: Option<&'a str>,
    cooldown: Option<&'a str>,
    ledger_buckets: usize,
    ledger_candidates: usize,
}

fn status_outputs(config: &Config, details: &StatusDetails<'_>) -> (Value, String) {
    let mut data = json!({
        "backend": config.backend.to_string(),
        "routing": config.routing,
        "activeProxy": if config.backend == Backend::Proxy { ProxySpec::parse(&config.proxy_active).ok().map(|spec| spec.redacted()) } else { None },
        "gateway": details.live,
        "trace": details.trace.map(|(ip, warp)| json!({"ip":ip,"warp":warp})),
        "torPortOwner": details.tor_owner,
        "ledger": {"buckets":details.ledger_buckets,"candidates":details.ledger_candidates}
    });
    match config.backend {
        Backend::Warp => {
            data["warpService"] = json!(details.warp_service);
            data["warpTunnel"] = json!(details.warp_tunnel);
            data["warpPortOwner"] = json!(details.warp_proxy_owner);
            if let Some(until) = details.cooldown {
                data["cooldownUntil"] = json!(until);
            }
        }
        Backend::Usque => {
            data["usque"] = json!({
                "binary": details.usque_binary,
                "configExists": details.usque_config_exists,
            });
            data["warpTunnel"] = json!(details.warp_tunnel);
            if let Some(until) = details.cooldown {
                data["cooldownUntil"] = json!(until);
            }
        }
        Backend::Tor | Backend::Proxy | Backend::Wireguard => {}
    }
    let mut text = format!(
        "backend: {}\nrouting: {}\n",
        config.backend,
        if config.routing { "on" } else { "off" }
    );
    if config.backend == Backend::Proxy {
        let active = ProxySpec::parse(&config.proxy_active)
            .map(|spec| spec.redacted())
            .unwrap_or_else(|_| "unavailable".into());
        text.push_str(&format!("active proxy: {active}\n"));
    }
    if let Some(live) = details.live {
        let port = live["port"]
            .as_u64()
            .map_or("inactive".into(), |p| p.to_string());
        text.push_str(&format!(
            "gateway: port={port} generation={} connections={} old={}\n",
            live["generation"], live["connections"], live["oldConnections"]
        ));
    } else {
        text.push_str("gateway: inactive\n");
    }
    if let Some((ip, warp)) = details.trace {
        text.push_str(&format!("Cloudflare trace: {ip} warp={warp}\n"));
    } else {
        text.push_str("Cloudflare trace: unavailable\n");
    }
    match config.backend {
        Backend::Warp => {
            text.push_str(&format!(
                "WARP service: {}\nWARP tunnel: {}\n",
                details.warp_service, details.warp_tunnel
            ));
            if let Some(owner) = details.warp_proxy_owner {
                text.push_str(&format!("WARP proxy port owner: {owner}\n"));
            }
            if let Some(until) = details.cooldown {
                text.push_str(&format!("WARP cooldown: until {until}\n"));
            }
        }
        Backend::Usque => {
            text.push_str(&format!(
                "usque: {} (usque-config.json: {})\nWARP tunnel: {}\n",
                details.usque_binary,
                if details.usque_config_exists {
                    "exists"
                } else {
                    "missing"
                },
                details.warp_tunnel
            ));
            if let Some(until) = details.cooldown {
                text.push_str(&format!("usque cooldown: until {until}\n"));
            }
        }
        Backend::Tor | Backend::Proxy | Backend::Wireguard => {}
    }
    if let Some(owner) = details.tor_owner {
        text.push_str(&format!("Tor SOCKS port owner: {owner}\n"));
    }
    text.push_str(&format!(
        "ledger: {} buckets, {} candidates\n",
        details.ledger_buckets, details.ledger_candidates
    ));
    (data, text)
}

fn live_gateway_proxy(live: Option<&Value>) -> Option<String> {
    live.and_then(|response| response["port"].as_u64())
        .filter(|port| (1..=u16::MAX as u64).contains(port))
        .map(|port| format!("http://127.0.0.1:{port}"))
}
fn status(base: &Path, config: &Config, as_json: bool) -> Result<(), String> {
    let live = ctl_request(&base.join("ctl.sock"), json!({"method":"status"})).ok();
    let live_proxy = live_gateway_proxy(live.as_ref());
    let trace = if let Some(proxy) = live_proxy {
        trace_gateway_using_proxy(Some(proxy), Duration::from_secs(15)).ok()
    } else {
        trace_report(config).ok()
    };
    let owner = (config.backend == Backend::Tor)
        .then(|| port_owner(config.tor_socks_port))
        .flatten();
    let (warp, warp_proxy_owner) = if config.backend == Backend::Warp {
        let warp = resolve_warp_cli()
            .ok()
            .and_then(|cli| {
                Command::new(cli)
                    .args(["--no-ansi", "status"])
                    .output()
                    .ok()
            })
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_else(|| "not installed or unavailable".into());
        (warp, port_owner(warp_port(config)))
    } else {
        (String::new(), None)
    };
    let usque_binary = if config.backend == Backend::Usque {
        resolve_usque()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "not found".into())
    } else {
        String::new()
    };
    let usque_config_exists =
        config.backend == Backend::Usque && usque_config_path(config).is_file();
    let cd_until = read_cooldown(base).unwrap_or(0);
    let cd = (matches!(config.backend, Backend::Warp | Backend::Usque) && cd_until > now_ms())
        .then(|| local_time(cd_until));
    let ledger = Ledger::load(&base.join("egress-ledger.json"));
    let warp_tunnel = trace
        .as_ref()
        .map(|(_, state)| state.as_str())
        .unwrap_or("unavailable");
    let details = StatusDetails {
        live: live.as_ref(),
        trace: trace.as_ref(),
        warp_service: &warp,
        warp_tunnel,
        warp_proxy_owner: warp_proxy_owner.as_deref(),
        usque_binary: &usque_binary,
        usque_config_exists,
        tor_owner: owner.as_deref(),
        cooldown: cd.as_deref(),
        ledger_buckets: ledger.buckets.len(),
        ledger_candidates: ledger.candidates.len(),
    };
    let (data, text) = status_outputs(config, &details);
    if as_json {
        println!("{data}");
    } else {
        print!("{text}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn port_owner(port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    let interface = format!("-iTCP:{port}");
    let out = Command::new("lsof")
        .args(["-nP", interface.as_str(), "-sTCP:LISTEN", "-t"])
        .output()
        .ok()?;
    let pid = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()?
        .trim()
        .to_owned();
    process_name(&pid)
}
#[cfg(target_os = "linux")]
fn port_owner(port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    let filter = format!("sport = :{port}");
    let out = Command::new("ss").args(["-ltnp", &filter]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if let Some(pid) = text
        .split("pid=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .filter(|s| !s.is_empty())
    {
        if let Some(name) = process_name(pid) {
            return Some(name);
        }
    }
    let interface = format!("-iTCP:{port}");
    let out = Command::new("lsof")
        .args(["-nP", interface.as_str(), "-sTCP:LISTEN", "-t"])
        .output()
        .ok()?;
    process_name(String::from_utf8_lossy(&out.stdout).lines().next()?.trim())
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn port_owner(_: u16) -> Option<String> {
    None
}
fn process_name(pid: &str) -> Option<String> {
    let output = Command::new("ps")
        .args(["-o", "comm=", "-p", pid])
        .output()
        .ok()?;
    let command = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!command.is_empty()).then_some(command)
}

fn routing(base: &Path, config: &mut Config, mode: RoutingMode) -> Result<(), String> {
    match mode {
        RoutingMode::On => {
            if config.backend == Backend::Wireguard && !config.wireguard_conf.is_empty() {
                run_checked("sudo", &["wg-quick", "up", config.wireguard_conf.as_str()])?;
            }
            let changed_trusted = if config.backend == Backend::Warp {
                unblock_trusted_warp()?
            } else {
                0
            };
            config.warp_trusted_flags |= changed_trusted;
            if config.backend == Backend::Warp
                && let Err(err) = ensure_warp_proxy_mode(config)
                    .and_then(|()| warp_checked(&["--accept-tos", "--no-ansi", "connect"]))
            {
                restore_trusted_warp(changed_trusted);
                config.warp_trusted_flags &= !changed_trusted;
                return Err(err);
            }
            config.routing = true;
            let verification = if config.backend == Backend::Warp {
                wait_warp_verified(config, None, Duration::from_secs(20))
            } else {
                trace_report(config)
            };
            match verification {
                Ok((ip, warp)) => println!("verified route: {ip} warp={warp}"),
                Err(err) => {
                    if changed_trusted != 0 {
                        restore_trusted_warp(changed_trusted);
                        config.warp_trusted_flags &= !changed_trusted;
                    }
                    if config.backend == Backend::Wireguard && !config.wireguard_conf.is_empty() {
                        let _ = run_checked(
                            "sudo",
                            &["wg-quick", "down", config.wireguard_conf.as_str()],
                        );
                    }
                    config.routing = false;
                    return Err(err);
                }
            }
        }
        RoutingMode::Off => {
            config.routing = false;
            if config.backend == Backend::Wireguard && !config.wireguard_conf.is_empty() {
                run_checked(
                    "sudo",
                    &["wg-quick", "down", config.wireguard_conf.as_str()],
                )?;
            }
            if config.backend == Backend::Warp {
                let _ = warp_command_status(&["--accept-tos", "--no-ansi", "disconnect"]);
                restore_trusted_warp(config.warp_trusted_flags);
                config.warp_trusted_flags = 0;
            }
        }
    }
    save_config(base, config)?;
    swap_live_route(base, config, None)
}

const TRUSTED_ETHERNET: u8 = 1;
const TRUSTED_WIFI: u8 = 2;
fn resolve_warp_cli() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("warp-cli");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    for candidate in [
        PathBuf::from("/Applications/Cloudflare WARP.app/Contents/Resources/warp-cli"),
        PathBuf::from("/opt/homebrew/bin/warp-cli"),
        PathBuf::from("/usr/local/bin/warp-cli"),
    ] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("Cloudflare WARP CLI was not found".into())
}
fn warp_command_output(args: &[&str]) -> Result<std::process::Output, String> {
    let cli = resolve_warp_cli()?;
    Command::new(cli)
        .args(args)
        .output()
        .map_err(|e| format!("could not run WARP CLI: {e}"))
}
fn warp_command_status(args: &[&str]) -> Option<std::process::ExitStatus> {
    let cli = resolve_warp_cli().ok()?;
    Command::new(cli).args(args).status().ok()
}
fn warp_checked(args: &[&str]) -> Result<(), String> {
    let output = warp_command_output(args)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("WARP CLI command failed with {}", output.status))
    }
}
fn ensure_warp_proxy_mode(config: &Config) -> Result<(), String> {
    let port = warp_port(config).to_string();
    let apply = || {
        warp_checked(&["--accept-tos", "--no-ansi", "mode", "proxy"])?;
        warp_checked(&["--accept-tos", "--no-ansi", "proxy", "port", &port])
    };
    match apply() {
        Ok(()) => Ok(()),
        Err(_) => {
            thread::sleep(Duration::from_millis(1200));
            apply()
        }
    }
}
fn warp_settings() -> Option<Value> {
    let output = warp_command_output(&["--accept-tos", "--no-ansi", "-j", "settings"]).ok()?;
    serde_json::from_slice(&output.stdout).ok()
}

fn unblock_trusted_warp() -> Result<u8, String> {
    let Some(settings) = warp_settings() else {
        return Ok(0);
    };
    let s = &settings["settings"];
    let mut changed = 0;
    for (name, flag, key) in [
        ("ethernet", TRUSTED_ETHERNET, "disable_for_ethernet"),
        ("wifi", TRUSTED_WIFI, "disable_for_wifi"),
    ] {
        if s[key].as_bool() != Some(true) {
            continue;
        }
        let args = ["--accept-tos", "--no-ansi", "trusted", name, "disable"];
        if warp_command_status(&args).is_some_and(|status| status.success()) {
            changed |= flag;
        }
    }
    Ok(changed)
}
fn restore_trusted_warp(mask: u8) {
    for (name, flag) in [("ethernet", TRUSTED_ETHERNET), ("wifi", TRUSTED_WIFI)] {
        if mask & flag != 0 {
            let _ = warp_command_status(&["--accept-tos", "--no-ansi", "trusted", name, "enable"]);
        }
    }
}

fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
    if program == "sudo" {
        let status = Command::new(program)
            .args(args)
            .status()
            .map_err(|e| format!("could not run {program}: {e}"))?;
        if !status.success() {
            return Err(format!("{program} command failed with {status}"));
        }
        return Ok(());
    }
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("could not run {program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} command failed with {}", out.status));
    }
    Ok(())
}
fn repair_warp(base: &Path) -> Result<(), String> {
    const SERVICE: &str = "system/com.cloudflare.1dot1dot1dot1.macos.warp.daemon";
    let kick = Command::new("sudo")
        .args(["launchctl", "kickstart", "-k", SERVICE])
        .status();
    if !kick.is_ok_and(|s| s.success()) {
        let plist = "/Library/LaunchDaemons/com.cloudflare.1dot1dot1dot1.macos.warp.daemon.plist";
        run_checked("sudo", &["launchctl", "bootout", "system", plist])?;
        run_checked("sudo", &["launchctl", "bootstrap", "system", plist])?;
    }
    let mut config = load_config(base)?;
    config.backend = Backend::Warp;
    config.warp_trusted_flags |= unblock_trusted_warp()?;
    config.routing = true;
    save_config(base, &config)?;
    ensure_warp_proxy_mode(&config)?;
    warp_checked(&["--accept-tos", "--no-ansi", "connect"])?;
    let (ip, warp) = wait_warp_verified(&config, None, Duration::from_secs(20))?;
    println!("WARP daemon repaired and route verified: {ip} warp={warp}");
    Ok(())
}
fn ledger_command(base: &Path, action: Option<LedgerAction>) -> Result<(), String> {
    let path = base.join("egress-ledger.json");
    if matches!(action, Some(LedgerAction::Clear)) {
        fs::write(&path, "{\"version\":1,\"buckets\":{},\"candidates\":{}}\n")
            .map_err(|e| e.to_string())?;
        println!("ledger cleared");
        return Ok(());
    }
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|_| "{\"version\":1,\"buckets\":{},\"candidates\":{}}".into());
    println!("{text}");
    Ok(())
}
fn init_command(base: &Path) -> Result<(), String> {
    let path = engine_dir(base, "config").join("opencode/commands/rotate.md");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, "---\ndescription: Rotate and verify the OpenCode egress route\n---\nRun `ocrun rotate` in a terminal, then check the result with `ocrun status`.\n").map_err(|e| format!("could not install command file: {e}"))?;
    println!("installed {}", path.display());
    Ok(())
}

fn purge_free_identity(base: &Path, include_global: bool) -> Result<bool, String> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    purge_free_identity_at(base, include_global, home.as_deref())
}
fn purge_free_identity_at(
    base: &Path,
    include_global: bool,
    home: Option<&Path>,
) -> Result<bool, String> {
    let mut dirs = vec![engine_dir(base, "data").join("opencode")];
    if include_global && let Some(home) = home {
        dirs.push(home.join(".local/share/opencode"));
    }
    let mut removed = false;
    let mut errors = Vec::new();
    for (index, dir) in dirs.into_iter().enumerate() {
        let auth = dir.join("auth.json");
        if auth.is_file() {
            match purge_auth_file(base, &auth, index) {
                Ok(r) => removed |= r,
                Err(e) => errors.push(e),
            }
        }
        let db = dir.join("opencode.db");
        if db.is_file() {
            match purge_db(base, &db, index) {
                Ok(r) => removed |= r,
                Err(e) => errors.push(e),
            }
        }
    }
    if removed {
        Ok(true)
    } else if let Some(e) = errors.into_iter().next() {
        Err(e)
    } else {
        Ok(false)
    }
}
fn backup_path(base: &Path, prefix: &str, index: usize) -> Result<PathBuf, String> {
    fs::create_dir_all(base.join("backups"))
        .map_err(|e| format!("could not create backups: {e}"))?;
    set_private_dir(&base.join("backups"));
    let stamp = now_ms();
    let suffix = if index == 0 {
        String::new()
    } else {
        format!("-{index}")
    };
    Ok(base
        .join("backups")
        .join(format!("{prefix}-{stamp}{suffix}.json")))
}
fn purge_auth_file(base: &Path, path: &Path, index: usize) -> Result<bool, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("could not read isolated auth file: {e}"))?;
    let mut value: Value =
        serde_json::from_str(&text).map_err(|_| "auth.json is not valid JSON".to_owned())?;
    let Some(map) = value.as_object_mut() else {
        return Ok(false);
    };
    if map.remove("opencode").is_none() {
        return Ok(false);
    }
    let backup = backup_path(base, "free-identity-auth", index)?;
    fs::write(&backup, text).map_err(|e| format!("could not back up auth file: {e}"))?;
    set_private(&backup);
    atomic_write(
        path,
        serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?,
    )?;
    Ok(true)
}
fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |_| Ok(()),
    )
    .optional()
    .map(|v| v.is_some())
    .map_err(|e| e.to_string())
}
fn table_columns(conn: &Connection, name: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{}\")", name.replace('"', "")))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}
fn rows_for(conn: &Connection, table: &str, filter: &str) -> Result<Vec<Value>, String> {
    if !table_exists(conn, table)? {
        return Ok(Vec::new());
    }
    let columns = table_columns(conn, table)?;
    let sql = format!(
        "SELECT * FROM \"{}\" WHERE {filter}",
        table.replace('"', "")
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
    let mut result = Vec::new();
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut object = serde_json::Map::new();
        for (i, name) in columns.iter().enumerate() {
            let value: rusqlite::types::Value = row.get(i).map_err(|e| e.to_string())?;
            object.insert(
                name.clone(),
                match value {
                    rusqlite::types::Value::Null => Value::Null,
                    rusqlite::types::Value::Integer(v) => json!(v),
                    rusqlite::types::Value::Real(v) => json!(v),
                    rusqlite::types::Value::Text(v) => json!(v),
                    rusqlite::types::Value::Blob(v) => json!(
                        v.iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<String>()
                    ),
                },
            );
        }
        result.push(Value::Object(object));
    }
    Ok(result)
}
fn purge_db(base: &Path, path: &Path, index: usize) -> Result<bool, String> {
    let mut conn = Connection::open(path)
        .map_err(|e| format!("could not open isolated OpenCode database: {e}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    let credential_filter = if table_columns(&conn, "credential")
        .unwrap_or_default()
        .iter()
        .any(|c| c == "integration_id")
    {
        "integration_id='opencode'"
    } else {
        "0"
    };
    let credential_columns = table_columns(&conn, "credential").unwrap_or_default();
    let account_columns = table_columns(&conn, "account").unwrap_or_default();
    let control_columns = table_columns(&conn, "control_account").unwrap_or_default();
    let account_filter = if account_columns.iter().any(|c| c == "url") {
        "url LIKE '%opencode.ai%'"
    } else {
        "0"
    };
    let control_filter = if control_columns.iter().any(|c| c == "url") {
        "url LIKE '%opencode.ai%'"
    } else {
        "0"
    };
    let credential = if table_exists(&conn, "credential")? {
        rows_for(&conn, "credential", credential_filter)?
    } else {
        Vec::new()
    };
    let account = if table_exists(&conn, "account")? {
        rows_for(&conn, "account", account_filter)?
    } else {
        Vec::new()
    };
    let control = if table_exists(&conn, "control_account")? {
        rows_for(&conn, "control_account", control_filter)?
    } else {
        Vec::new()
    };
    if credential.is_empty() && account.is_empty() && control.is_empty() {
        return Ok(false);
    }
    let backup = backup_path(base, "free-identity-db", index)?;
    let body = json!({"database":path.file_name().and_then(|s|s.to_str()).unwrap_or("opencode.db"),"credential":credential,"account":account,"control_account":control});
    fs::write(
        &backup,
        serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("could not back up free identity rows: {e}"))?;
    set_private(&backup);
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    if credential_columns.iter().any(|c| c == "integration_id") {
        tx.execute("DELETE FROM credential WHERE integration_id='opencode'", [])
            .map_err(|e| e.to_string())?;
    }
    if account_columns.iter().any(|c| c == "url") {
        tx.execute("DELETE FROM account WHERE url LIKE '%opencode.ai%'", [])
            .map_err(|e| e.to_string())?;
    }
    if control_columns.iter().any(|c| c == "url") {
        tx.execute(
            "DELETE FROM control_account WHERE url LIKE '%opencode.ai%'",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    if (!account.is_empty() || !control.is_empty()) && table_exists(&tx, "account_state")? {
        tx.execute(
            "UPDATE account_state SET active_account_id = NULL, active_org_id = NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(true)
}

fn read_cooldown(base: &Path) -> Option<i64> {
    let text = fs::read_to_string(base.join("rotation-cooldown.json")).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .get("until")?
        .as_i64()
}
fn write_cooldown(base: &Path, until: i64) -> Result<(), String> {
    atomic_write(
        &base.join("rotation-cooldown.json"),
        serde_json::to_vec(&json!({"until":until,"setAt":now_ms()})).map_err(|e| e.to_string())?,
    )
}
fn local_parts(ms: i64) -> Option<libc::tm> {
    let secs = ms.div_euclid(1000) as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    let result = unsafe { libc::localtime_r(&secs, tm.as_mut_ptr()) };
    if result.is_null() {
        return None;
    }
    Some(unsafe { tm.assume_init() })
}
fn local_time(ms: i64) -> String {
    local_parts(ms)
        .map(|tm| format!("{:02}:{:02}", tm.tm_hour, tm.tm_min))
        .unwrap_or_else(|| "unknown local time".into())
}
fn local_datetime(ms: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    local_parts(ms)
        .map(|tm| {
            format!(
                "{} {}, {:02}:{:02}",
                MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("?"),
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min
            )
        })
        .unwrap_or_else(|| "unknown local time".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;
    #[test]
    fn tor_control_port_defaults_follow_socks_port() {
        assert_eq!(tor_control_port(9050), 9051);
        assert_eq!(tor_control_port(9150), 9151);
    }
    #[test]
    fn warp_port_defaults_to_40000_and_supports_configuration() {
        assert_eq!(warp_port(&Config::default()), 40000);
        let config = Config {
            warp_port: 41000,
            ..Config::default()
        };
        assert_eq!(warp_port(&config), 41000);
    }

    #[test]
    fn usque_port_defaults_to_40000_and_zero_uses_the_default() {
        assert_eq!(usque_port(&Config::default()), 40000);
        let config = Config {
            usque_port: 0,
            ..Config::default()
        };
        assert_eq!(usque_port(&config), 40000);
        assert!(default_usque_config_path().ends_with(".local/share/ocrun/usque-config.json"));
    }

    #[test]
    fn usque_backend_serializes_with_the_expected_name() {
        assert_eq!(
            serde_json::to_value(Backend::Usque).unwrap(),
            json!("usque")
        );
        assert_eq!(Backend::from_str("usque", true).unwrap(), Backend::Usque);
    }

    #[test]
    fn status_trace_proxy_uses_the_live_gateway_port() {
        let live = json!({"ok":true,"port":45678});
        assert_eq!(
            live_gateway_proxy(Some(&live)).as_deref(),
            Some("http://127.0.0.1:45678")
        );
        assert_eq!(live_gateway_proxy(Some(&json!({"port":null}))), None);
    }

    #[cfg(unix)]
    #[test]
    fn ctl_rotate_and_probe_are_forwarded_to_the_live_session() {
        use std::os::unix::net::UnixListener;

        let base = PathBuf::from("/tmp").join(format!("occtlr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let socket = base.join("ctl.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            for expected in ["rotate", "status", "rotate", "probe"] {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(request["method"], expected);
                let response = match expected {
                    "status" => json!({"ok":true,"backend":"usque"}),
                    "probe" => json!({"ok":true,"verdict":"Works"}),
                    "rotate" => json!({"ok":true,"rotated":true,"backend":"usque","generation":2}),
                    _ => unreachable!(),
                };
                writeln!(reader.get_mut(), "{response}").unwrap();
            }
        });

        let mut config = Config {
            backend: Backend::Usque,
            ..Config::default()
        };
        rotate(&base, &mut config, None).unwrap();
        rotate(&base, &mut config, Some(Backend::Usque)).unwrap();
        assert_eq!(probe(&base, &config).unwrap(), Usage::Works);
        server.join().unwrap();
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn ctl_request_timeout_is_configurable_and_rotate_probe_timeouts_are_long() {
        use std::os::unix::net::UnixListener;

        assert_eq!(CTL_TIMEOUT, Duration::from_secs(8));
        assert_eq!(CTL_LONG_TIMEOUT, Duration::from_secs(300));
        let base = PathBuf::from("/tmp").join(format!("occtlt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let socket = base.join("ctl.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            thread::sleep(Duration::from_millis(100));
            let _ = writeln!(reader.get_mut(), "{{\"ok\":true}}");
        });
        let result = ctl_request_with_timeout(
            &socket,
            json!({"method":"rotate"}),
            Duration::from_millis(20),
        );
        assert!(result.is_err());
        server.join().unwrap();
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn usque_live_upstream_swap_increments_gateway_generation() {
        let gateway = Gateway::start().unwrap();
        assert_eq!(gateway.set_upstream(usque_upstream(41000)), 1);
        let generation = gateway.set_upstream(usque_upstream(41001));
        assert_eq!(generation, 2);
        assert_eq!(gateway.generation(), 2);
        gateway.drain_old(0);
        gateway.shutdown();
    }

    #[test]
    fn swap_live_route_does_not_select_an_unstarted_usque_port() {
        let base = PathBuf::from("/tmp").join(format!("ocroute-{}", std::process::id()));
        let gateway = Arc::new(Gateway::start().unwrap());
        let config = Config {
            backend: Backend::Usque,
            routing: true,
            usque_port: 40000,
            ..Config::default()
        };
        swap_live_route(&base, &config, Some(&gateway)).unwrap();
        assert_eq!(gateway.generation(), 0);
        gateway.shutdown();
    }

    #[test]
    fn macos_comm_paths_match_only_isolated_engine_basenames() {
        let comm = ["/Users", "example", ".opencode", "bin", "opencode"].join("/");
        assert!(is_isolated_engine_comm(&comm));
        assert!(is_isolated_engine_comm("/opt/homebrew/bin/OPENCODE-CLI"));
        assert!(is_isolated_engine_comm("/usr/local/bin/bun"));
        assert!(!is_isolated_engine_comm("/usr/bin/python3"));
    }

    #[test]
    fn status_outputs_redact_credentials() {
        let config = Config {
            backend: Backend::Proxy,
            routing: true,
            proxy_active: "http://user:SUPERSECRET@proxy.example:8080".into(),
            tor_password: "TORSECRET".into(),
            ..Config::default()
        };
        let details = StatusDetails {
            live: None,
            trace: None,
            warp_service: "unavailable",
            warp_tunnel: "off",
            warp_proxy_owner: None,
            usque_binary: "not found",
            usque_config_exists: false,
            tor_owner: None,
            cooldown: None,
            ledger_buckets: 0,
            ledger_candidates: 0,
        };
        let (data, text) = status_outputs(&config, &details);
        let json_text = data.to_string();
        for secret in ["SUPERSECRET", "TORSECRET"] {
            assert!(!text.contains(secret));
            assert!(!json_text.contains(secret));
        }
        assert!(text.contains("user:***@proxy.example:8080"));
        assert!(json_text.contains("user:***@proxy.example:8080"));
        assert!(!text.contains("WARP service:"));
        assert!(data.get("warpService").is_none());
    }

    #[test]
    fn usque_status_shows_binary_config_warp_and_cooldown_without_warp_cli_fields() {
        let config = Config {
            backend: Backend::Usque,
            routing: true,
            ..Config::default()
        };
        let details = StatusDetails {
            live: None,
            trace: None,
            warp_service: "should not appear",
            warp_tunnel: "on",
            warp_proxy_owner: Some("warp-cli"),
            usque_binary: "/opt/homebrew/bin/usque",
            usque_config_exists: true,
            tor_owner: None,
            cooldown: Some("12:34"),
            ledger_buckets: 0,
            ledger_candidates: 0,
        };
        let (data, text) = status_outputs(&config, &details);
        assert!(text.contains("usque: /opt/homebrew/bin/usque (usque-config.json: exists)"));
        assert!(text.contains("WARP tunnel: on"));
        assert!(text.contains("usque cooldown: until 12:34"));
        assert!(!text.contains("WARP service:"));
        assert!(!text.contains("WARP proxy port owner:"));
        assert!(data.get("usque").is_some());
        assert_eq!(data["warpTunnel"], "on");
        assert!(data.get("warpService").is_none());
        assert!(data.get("warpPortOwner").is_none());
    }

    #[test]
    fn v2_console_markers_classify_correctly() {
        assert_eq!(classify(false, "Free usage exceeded"), Usage::QuotaLimited);
        assert_eq!(
            classify(false, "You have used today's free messages"),
            Usage::QuotaLimited
        );
        assert_eq!(
            classify(false, "not available from your current network"),
            Usage::IpBlocked
        );
        assert_eq!(
            classify(false, "aren't available from your current network"),
            Usage::IpBlocked
        );
        assert_eq!(
            classify(false, "can only be used from within OpenCode"),
            Usage::NonIpRefusal
        );
    }
    #[test]
    fn local_rotation_clock_is_hhmm() {
        assert_eq!(local_time(1_700_000_000_000).len(), 5);
        assert!(local_datetime(1_700_000_000_000).contains(", "));
    }
    #[test]
    fn ctl_swap_advances_route_without_dropping_an_active_connection() {
        let base = PathBuf::from("/tmp").join(format!("ocrct-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let target = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_port = target.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut stream, _) = target.accept().unwrap();
            let mut first = [0u8; 6];
            stream.read_exact(&mut first).unwrap();
            stream.write_all(&first).unwrap();
            let mut second = [0u8; 5];
            stream.read_exact(&mut second).unwrap();
            stream.write_all(&second).unwrap();
        });
        let gateway = Arc::new(Gateway::start().unwrap());
        gateway.set_direct();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = start_control(
            base.clone(),
            base.join("ctl.sock"),
            Arc::clone(&stop),
            Some(Arc::clone(&gateway)),
            Config::default(),
            Arc::new(Mutex::new(None)),
        )
        .unwrap();
        let mut client = TcpStream::connect(gateway.local_addr()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            client,
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        )
        .unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("200"));
        while !line.trim().is_empty() {
            line.clear();
            reader.read_line(&mut line).unwrap();
        }
        let mut client = reader.into_inner();
        client.write_all(b"before").unwrap();
        let mut first = [0u8; 6];
        client.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"before");
        let response = ctl_request(
            &base.join("ctl.sock"),
            json!({"method":"swap","upstream":"http://127.0.0.1:18082"}),
        )
        .unwrap();
        assert!(response["ok"].as_bool().unwrap_or(false));
        assert_eq!(gateway.generation(), 2);
        assert_eq!(gateway.old_connection_count(), 1);
        client.write_all(b"after").unwrap();
        let mut second = [0u8; 5];
        client.read_exact(&mut second).unwrap();
        assert_eq!(&second, b"after");
        stop.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(base.join("ctl.sock"));
        drop(client);
        gateway.shutdown();
        let _ = thread.join();
        echo.join().unwrap();
        let _ = fs::remove_dir_all(base);
    }
    #[test]
    fn purge_isolated_identity_keeps_paid_provider_keys_and_global_state() {
        let root = std::env::temp_dir().join(format!("ocrun-purge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let data = root.join("engine/data/opencode");
        fs::create_dir_all(&data).unwrap();
        fs::write(
            data.join("auth.json"),
            r#"{"opencode":{"token":"free"},"anthropic":{"key":"a"},"openai":{"key":"o"}}"#,
        )
        .unwrap();
        let db = Connection::open(data.join("opencode.db")).unwrap();
        db.execute_batch("CREATE TABLE credential(id TEXT, integration_id TEXT, value TEXT); INSERT INTO credential VALUES ('1','opencode','free'),('2','anthropic','paid'),('3','openai','paid');").unwrap();
        drop(db);
        let global = root.join(".local/share/opencode");
        fs::create_dir_all(&global).unwrap();
        fs::write(
            global.join("auth.json"),
            r#"{"opencode":{"token":"global"}}"#,
        )
        .unwrap();
        let base = root;
        assert!(purge_free_identity_at(&base, false, Some(&base)).unwrap());
        let auth: Value =
            serde_json::from_slice(&fs::read(base.join("engine/data/opencode/auth.json")).unwrap())
                .unwrap();
        assert!(auth.get("opencode").is_none());
        assert!(auth.get("anthropic").is_some());
        assert!(auth.get("openai").is_some());
        let conn = Connection::open(base.join("engine/data/opencode/opencode.db")).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM credential WHERE integration_id='opencode'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        let paid: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM credential WHERE integration_id IN ('anthropic','openai')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(paid, 2);
        assert!(base.join("backups").read_dir().unwrap().next().is_some());
        assert!(
            fs::read_to_string(base.join(".local/share/opencode/auth.json"))
                .unwrap()
                .contains("global")
        );
        let _ = fs::remove_dir_all(base);
    }
}
