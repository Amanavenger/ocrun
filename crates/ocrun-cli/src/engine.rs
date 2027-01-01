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
pub(crate) const SYSTEM_OPENCODE_SERVICE_PORT: u16 = 49374;

pub(crate) fn is_isolated_engine_comm(comm: &str) -> bool {
    Path::new(comm.trim())
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            ["opencode", "opencode-cli", "bun"]
                .iter()
                .any(|expected| name.eq_ignore_ascii_case(expected))
        })
}

fn isolated_service_config_path(base: &Path) -> PathBuf {
    engine_dir(base, "config").join("opencode/service.json")
}

fn isolated_service_state_dir(base: &Path) -> PathBuf {
    engine_dir(base, "state").join("opencode")
}

fn read_json_file(path: &Path) -> Option<Value> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn service_record_port(path: &Path) -> Option<u16> {
    let service = read_json_file(path)?;
    let url = service.get("url")?.as_str()?;
    let authority = url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| url.strip_prefix("http://localhost:"))?;
    authority
        .split('/')
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
}

pub(crate) fn isolated_service_pid(path: &Path) -> Option<i32> {
    let service = read_json_file(path)?;
    service
        .get("pid")
        .and_then(|value| value.as_i64().or_else(|| value.as_str()?.parse().ok()))
        .filter(|pid| *pid > 1 && *pid <= i32::MAX as i64)
        .map(|pid| pid as i32)
}

pub(crate) fn remove_service_file_for_pid(path: &Path, pid: i32) {
    if isolated_service_pid(path) == Some(pid) {
        let _ = fs::remove_file(path);
    }
}

pub(crate) fn isolated_service_stop_target(
    pid: i32,
    port: u16,
    comm: &str,
    owns_listener: bool,
) -> Option<i32> {
    (port != SYSTEM_OPENCODE_SERVICE_PORT && owns_listener && is_isolated_engine_comm(comm))
        .then_some(pid)
}

fn pid_listens_on_loopback_port(pid: i32, port: u16) -> bool {
    let pid_arg = pid.to_string();
    let port_arg = format!("-iTCP:{port}");
    Command::new("lsof")
        .args([
            "-nP",
            "-a",
            "-p",
            pid_arg.as_str(),
            port_arg.as_str(),
            "-sTCP:LISTEN",
            "-t",
        ])
        .output()
        .ok()
        .is_some_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line.trim().parse::<i32>() == Ok(pid))
        })
}

fn isolated_service_owns_port(base: &Path, port: u16) -> bool {
    if port == SYSTEM_OPENCODE_SERVICE_PORT {
        return false;
    }
    ["service.json", "service-local.json"].iter().any(|name| {
        let path = isolated_service_state_dir(base).join(name);
        let Some(pid) = isolated_service_pid(&path) else {
            return false;
        };
        service_record_port(&path) == Some(port)
            && process_name(&pid.to_string()).is_some_and(|comm| is_isolated_engine_comm(&comm))
            && pid_listens_on_loopback_port(pid, port)
    })
}

fn loopback_port_is_bound(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err()
}

fn free_isolated_service_port() -> Result<u16, String> {
    for _ in 0..64 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|error| {
            format!("could not allocate an isolated OpenCode service port: {error}")
        })?;
        let port = listener
            .local_addr()
            .map_err(|error| {
                format!("could not inspect an isolated OpenCode service port: {error}")
            })?
            .port();
        drop(listener);
        if port != SYSTEM_OPENCODE_SERVICE_PORT {
            return Ok(port);
        }
    }
    Err("could not allocate a non-default OpenCode service port".into())
}

pub(crate) fn ensure_isolated_service_port(base: &Path) -> Result<u16, String> {
    let path = isolated_service_config_path(base);
    let parent = path
        .parent()
        .ok_or("isolated OpenCode service config has no parent")?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("could not create isolated OpenCode config directory: {error}"))?;
    set_private_dir(parent);

    let mut config = match read_json_file(&path) {
        Some(config) => config,
        None if !path.exists() => json!({}),
        None => return Err("isolated OpenCode service config is invalid JSON".into()),
    };
    let saved_port = config
        .get("port")
        .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0);

    for name in ["service.json", "service-local.json"] {
        let state_path = isolated_service_state_dir(base).join(name);
        let Some(record_port) = service_record_port(&state_path) else {
            continue;
        };
        let Some(pid) = isolated_service_pid(&state_path) else {
            let _ = fs::remove_file(state_path);
            continue;
        };
        if record_port == SYSTEM_OPENCODE_SERVICE_PORT {
            let _ = fs::remove_file(state_path);
        } else if isolated_service_owns_port(base, record_port) {
            if saved_port != Some(record_port) {
                stop_isolated_engine(base);
            }
        } else {
            remove_service_file_for_pid(&state_path, pid);
        }
    }

    if let Some(port) = saved_port
        && port != SYSTEM_OPENCODE_SERVICE_PORT
        && (!loopback_port_is_bound(port) || isolated_service_owns_port(base, port))
    {
        return Ok(port);
    }

    let port = free_isolated_service_port()?;
    let object = config
        .as_object_mut()
        .ok_or("isolated OpenCode service config must be a JSON object")?;
    object.insert("port".into(), json!(port));
    atomic_write(
        &path,
        serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?,
    )?;

    let state_dir = isolated_service_state_dir(base);
    for name in ["service.json", "service-local.json"] {
        let state_path = state_dir.join(name);
        if service_record_port(&state_path).is_some_and(|recorded_port| recorded_port != port) {
            if let Some(pid) = isolated_service_pid(&state_path) {
                remove_service_file_for_pid(&state_path, pid);
            } else {
                let _ = fs::remove_file(state_path);
            }
        }
    }
    Ok(port)
}

#[cfg(unix)]
pub(crate) fn stop_isolated_engine(base: &Path) {
    let state_dir = isolated_service_state_dir(base);
    for service_path in [
        state_dir.join("service.json"),
        state_dir.join("service-local.json"),
    ] {
        let Some(pid) = isolated_service_pid(&service_path) else {
            continue;
        };
        let Some(port) = service_record_port(&service_path) else {
            remove_service_file_for_pid(&service_path, pid);
            continue;
        };
        let pid_text = pid.to_string();
        let comm = process_name(&pid_text).unwrap_or_default();
        let owns_listener = pid_listens_on_loopback_port(pid, port);
        if isolated_service_stop_target(pid, port, &comm, owns_listener).is_none() {
            remove_service_file_for_pid(&service_path, pid);
            continue;
        }
        let is_engine_process =
            || process_name(&pid_text).is_some_and(|name| is_isolated_engine_comm(&name));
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
pub(crate) fn stop_isolated_engine(_: &Path) {}

pub(crate) fn resolve_opencode() -> Result<PathBuf, String> {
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
pub(crate) fn proxy_for(config: &Config) -> Result<Option<ProxySpec>, String> {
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
        Backend::Ssh => {
            if config.ssh_port == 0 {
                return Err("SSH local SOCKS port is not active".into());
            }
            Ok(Some(socks_upstream(config.ssh_port)))
        }
        Backend::Wireproxy => {
            if config.wireproxy_port == 0 {
                return Err("wireproxy local SOCKS port is not active".into());
            }
            Ok(Some(socks_upstream(config.wireproxy_port)))
        }
    }
}
pub(crate) fn set_proxy_env(cmd: &mut Command, local: Option<String>) {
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
pub(crate) fn new_gateway(config: &Config) -> Result<Option<Arc<Gateway>>, String> {
    new_gateway_with_upstream(config, None)
}
pub(crate) fn new_gateway_with_upstream(
    config: &Config,
    override_upstream: Option<ProxySpec>,
) -> Result<Option<Arc<Gateway>>, String> {
    let gateway = Arc::new(Gateway::start()?);
    gateway.set_opencode_only(config.route_scope == RouteScope::OpencodeOnly);
    gateway.set_direct_bypass(config.direct_bypass.clone());
    if config.routing {
        let upstream = match override_upstream {
            Some(spec) => Some(spec),
            None => proxy_for(config)?,
        };
        if let Some(upstream) = upstream {
            gateway.set_upstream(upstream);
        } else {
            gateway.set_direct();
        }
    } else {
        gateway.set_direct();
    }
    Ok(Some(gateway))
}
pub(crate) fn local_proxy(gateway: Option<&Arc<Gateway>>) -> Option<String> {
    gateway.map(|g| format!("http://{}", g.local_addr()))
}
#[cfg(unix)]
pub(crate) static CHILD_PID: AtomicI32 = AtomicI32::new(0);
#[cfg(unix)]
static PENDING_SIGNALS: AtomicI32 = AtomicI32::new(0);
#[cfg(unix)]
const FORWARDED: [i32; 3] = [libc::SIGTERM, libc::SIGHUP, libc::SIGINT];

#[cfg(unix)]
extern "C" fn forward_termination_signal(signal: libc::c_int) {
    PENDING_SIGNALS.fetch_or(1 << signal, Ordering::SeqCst);
    flush_signals();
}

#[cfg(unix)]
fn flush_signals() {
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        let pending = PENDING_SIGNALS.swap(0, Ordering::SeqCst);
        for signal in FORWARDED {
            if pending & (1 << signal) != 0 {
                unsafe {
                    libc::kill(pid, signal);
                }
            }
        }
    }
}

#[cfg(unix)]
pub(crate) struct SignalForwarding {
    previous: Vec<(libc::c_int, libc::sighandler_t)>,
}
#[cfg(unix)]
impl SignalForwarding {
    fn install() -> Result<Self, String> {
        let handler = forward_termination_signal as *const () as libc::sighandler_t;
        PENDING_SIGNALS.store(0, Ordering::SeqCst);
        let mut guard = Self {
            previous: Vec::new(),
        };
        for signal in FORWARDED {
            let previous = unsafe { libc::signal(signal, handler) };
            if previous == libc::SIG_ERR {
                return Err(format!("could not install forwarding for signal {signal}"));
            }
            guard.previous.push((signal, previous));
        }
        Ok(guard)
    }
    fn set_child(&self, pid: u32) {
        CHILD_PID.store(pid as libc::pid_t, Ordering::SeqCst);
        flush_signals();
    }
    fn clear_child(&self) {
        CHILD_PID.store(0, Ordering::Release);
    }
}
#[cfg(unix)]
impl Drop for SignalForwarding {
    fn drop(&mut self) {
        self.clear_child();
        for &(signal, previous) in &self.previous {
            unsafe {
                libc::signal(signal, previous);
            }
        }
    }
}
#[cfg(not(unix))]
pub(crate) struct SignalForwarding;

#[cfg(all(test, unix))]
#[test]
fn termination_before_pid_publication_is_forwarded() {
    // Isolate process-wide signal handlers from parallel tests.
    if std::env::var_os("OCRUN_TEST_SIGNAL_CHILD").is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "engine::termination_before_pid_publication_is_forwarded",
            ])
            .env("OCRUN_TEST_SIGNAL_CHILD", "1")
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    use std::os::unix::process::ExitStatusExt;
    let guard = SignalForwarding::install().unwrap();
    for signal in FORWARDED {
        unsafe {
            libc::raise(signal);
        }
        let mut child = Command::new("sleep").arg("2").spawn().unwrap();
        guard.set_child(child.id());
        let result = child.wait().unwrap();
        guard.clear_child();
        assert_eq!(result.signal(), Some(signal));
    }
}
#[cfg(not(unix))]
impl SignalForwarding {
    fn install() -> Result<Self, String> {
        Ok(Self)
    }
    fn set_child(&self, _: u32) {}
    fn clear_child(&self) {}
}

pub(crate) fn run(base: &Path, config: &Config, direct: bool, args: RunArgs) -> Result<(), String> {
    let signal_forwarding = SignalForwarding::install()?;
    let ctl_path = base.join("ctl.sock");
    #[cfg(unix)]
    let (_session_lock, mut claimed_listener) = if direct {
        let lock = claim_session(&ctl_path)?;
        stop_isolated_engine(base);
        (lock, None)
    } else {
        let listener = claim_control_before_stop(&ctl_path, || stop_isolated_engine(base))?;
        (
            listener.lock_file.try_clone().map_err(|e| e.to_string())?,
            Some(listener),
        )
    };
    #[cfg(not(unix))]
    stop_isolated_engine(base);

    let binary = resolve_opencode()?;
    sync_profile_plugin(base)?;
    let mut cmd = Command::new(binary);
    cmd.args(&args.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    engine_env(&mut cmd, base)?;
    let route = if !direct {
        startup_route(base, config)?
    } else {
        StartupRoute::default()
    };
    let mut gateway_config = config.clone();
    match route.tunnel.as_ref() {
        Some(ManagedTunnel::Usque(process)) => gateway_config.usque_port = process.port,
        Some(ManagedTunnel::Ssh(process)) => gateway_config.ssh_port = process.port,
        Some(ManagedTunnel::Wireproxy(process)) => gateway_config.wireproxy_port = process.port,
        None => {}
    }
    let managed_tunnels = Arc::new(Mutex::new(ManagedTunnelState::new(route.tunnel)));
    let gateway = if direct {
        None
    } else if route.failover == Some(FailoverTarget::Direct) {
        new_gateway(&Config {
            routing: false,
            ..gateway_config.clone()
        })?
    } else {
        new_gateway_with_upstream(&gateway_config, route.upstream)?
    };
    let ctl_stop = Arc::new(AtomicBool::new(false));
    let mut initial_auto_limit = load_auto_limit_state(base);
    let policy = CooldownPolicy::restore(&mut initial_auto_limit, Instant::now(), now_ms());
    initial_auto_limit.enabled = !direct && gateway.is_some() && config.auto_rotate;
    let auto_limit_state = Arc::new(Mutex::new(initial_auto_limit));
    let retired_tunnel_reaper = gateway
        .as_ref()
        .map(|g| spawn_retired_tunnel_reaper(Arc::clone(g), Arc::clone(&managed_tunnels)))
        .transpose()?;
    #[cfg(unix)]
    let ctl_thread = if !direct {
        Some(start_control_with_listener(
            base.to_path_buf(),
            ctl_path.clone(),
            Arc::clone(&ctl_stop),
            gateway.clone(),
            gateway_config.clone(),
            route.failover,
            Arc::clone(&managed_tunnels),
            Arc::clone(&auto_limit_state),
            claimed_listener
                .take()
                .ok_or_else(|| "control socket was not claimed".to_owned())?,
        )?)
    } else {
        None
    };
    #[cfg(not(unix))]
    let ctl_thread = if !direct {
        Some(start_control(
            base.to_path_buf(),
            ctl_path.clone(),
            Arc::clone(&ctl_stop),
            gateway.clone(),
            gateway_config.clone(),
            Arc::clone(&managed_tunnels),
        )?)
    } else {
        None
    };
    let watcher_stop = Arc::new(StopSignal::new());
    let mut watcher_thread = None;
    let status = (|| {
        if !direct && gateway.is_some() && config.auto_rotate {
            watcher_thread = Some(spawn_auto_limit_watcher(
                base.to_path_buf(),
                ctl_path.clone(),
                Arc::clone(&watcher_stop),
                Arc::clone(&auto_limit_state),
                policy,
            )?);
        }
        set_proxy_env(&mut cmd, local_proxy(gateway.as_ref()));
        match cmd.spawn() {
            Ok(mut child) => {
                signal_forwarding.set_child(child.id());
                let status = child
                    .wait()
                    .map_err(|e| format!("could not wait for OpenCode: {e}"));
                if status.is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                signal_forwarding.clear_child();
                status
            }
            Err(e) => Err(format!("could not start OpenCode: {e}")),
        }
    })();
    watcher_stop.stop();
    ctl_stop.store(true, Ordering::Release);
    stop_isolated_engine(base);
    if let Some(g) = gateway {
        g.shutdown();
    }
    if let Some(join) = watcher_thread {
        let _ = join.join();
    }
    if let Some(join) = ctl_thread {
        let _ = join.join();
    }
    if let Some(reaper) = retired_tunnel_reaper {
        reaper.stop_and_join();
    }
    shutdown_managed_tunnels(&managed_tunnels);
    let status = status?;
    if !status.success() {
        return Err(format!("OpenCode exited with {status}"));
    }
    Ok(())
}
