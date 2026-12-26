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

pub(crate) fn isolated_service_pid(path: &Path) -> Option<i32> {
    let bytes = fs::read(path).ok()?;
    let service: Value = serde_json::from_slice(&bytes).ok()?;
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

#[cfg(unix)]
pub(crate) fn stop_isolated_engine(base: &Path) {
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
pub(crate) fn local_proxy(gateway: Option<&Arc<Gateway>>) -> Option<String> {
    gateway.map(|g| format!("http://{}", g.local_addr()))
}
#[cfg(unix)]
pub(crate) static CHILD_PID: AtomicI32 = AtomicI32::new(0);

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
pub(crate) struct SignalForwarding {
    pub(crate) previous: [(libc::c_int, libc::sighandler_t); 2],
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
pub(crate) struct SignalForwarding;
#[cfg(not(unix))]
impl SignalForwarding {
    fn install() -> Result<Self, String> {
        Ok(Self)
    }
    fn set_child(&self, _: u32) {}
    fn clear_child(&self) {}
}

pub(crate) fn run(base: &Path, config: &Config, direct: bool, args: RunArgs) -> Result<(), String> {
    let ctl_path = base.join("ctl.sock");
    #[cfg(unix)]
    let mut claimed_listener = if direct {
        ensure_control_socket_unowned(&ctl_path)?;
        stop_isolated_engine(base);
        None
    } else {
        Some(claim_control_before_stop(&ctl_path, || {
            stop_isolated_engine(base)
        })?)
    };
    #[cfg(unix)]
    let _ctl_cleanup = (!direct).then(|| ControlSocketCleanup(ctl_path.clone()));
    #[cfg(not(unix))]
    stop_isolated_engine(base);

    let binary = resolve_opencode()?;
    let signal_forwarding = SignalForwarding::install()?;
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
    #[cfg(unix)]
    let ctl_thread = if !direct {
        Some(start_control_with_listener(
            base.to_path_buf(),
            ctl_path.clone(),
            Arc::clone(&ctl_stop),
            gateway.clone(),
            gateway_config.clone(),
            Arc::clone(&managed_usque),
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
