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
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct ClaimedControlListener {
    listener: std::os::unix::net::UnixListener,
    pub(crate) lock_file: fs::File,
    path: PathBuf,
    inode: u64,
}

#[cfg(unix)]
impl Drop for ClaimedControlListener {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
pub(crate) fn ensure_control_socket_unowned(socket: &Path) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    match UnixStream::connect(socket) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(format!("could not check control socket ownership: {e}")),
        Ok(_) => Err("another ocrun session already owns ctl.sock".into()),
    }
}

#[cfg(unix)]
pub(crate) fn claim_session(socket: &Path) -> Result<fs::File, String> {
    let lock_path = socket.with_extension("lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("could not claim control socket: {e}"))?;
    set_private(&lock_path);
    lock_file
        .try_lock()
        .map_err(|_| "another ocrun session already owns ctl.sock".to_string())?;
    ensure_control_socket_unowned(socket)?;
    Ok(lock_file)
}

#[cfg(unix)]
pub(crate) fn bind_control_listener(socket: &Path) -> Result<ClaimedControlListener, String> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;
    let lock_file = claim_session(socket)?;
    if socket.exists() {
        fs::remove_file(socket)
            .map_err(|e| format!("could not remove stale control socket: {e}"))?;
    }
    let listener =
        UnixListener::bind(socket).map_err(|e| format!("could not create control socket: {e}"))?;
    set_private(socket);
    Ok(ClaimedControlListener {
        listener,
        lock_file,
        path: socket.to_owned(),
        inode: fs::symlink_metadata(socket)
            .map_err(|e| e.to_string())?
            .ino(),
    })
}

#[cfg(unix)]
pub(crate) fn claim_control_before_stop(
    socket: &Path,
    stop: impl FnOnce(),
) -> Result<ClaimedControlListener, String> {
    let listener = bind_control_listener(socket)?;
    stop();
    Ok(listener)
}

#[cfg(unix)]
#[cfg(test)]
pub(crate) fn start_control(
    base: PathBuf,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    gateway: Option<Arc<Gateway>>,
    config: Config,
    managed_tunnels: Arc<Mutex<ManagedTunnelState>>,
) -> Result<thread::JoinHandle<()>, String> {
    let listener = bind_control_listener(&socket)?;
    start_control_with_listener(
        base,
        socket,
        stop,
        gateway,
        config,
        None,
        managed_tunnels,
        Arc::new(Mutex::new(AutoLimitSnapshot::default())),
        listener,
    )
}

#[cfg(unix)]
fn read_request(stream: &mut std::os::unix::net::UnixStream) -> Option<Value> {
    const MAX_REQUEST: usize = 64 * 1024;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    while bytes.len() < MAX_REQUEST {
        stream
            .set_read_timeout(Some(deadline.checked_duration_since(Instant::now())?))
            .ok()?;
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        if let Some(end) = chunk[..n].iter().position(|b| *b == b'\n') {
            bytes.extend_from_slice(&chunk[..end]);
            if bytes.len() <= MAX_REQUEST {
                return serde_json::from_slice(&bytes).ok();
            }
            break;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    None
}

#[cfg(unix)]
fn write_response(
    stream: &mut std::os::unix::net::UnixStream,
    response: &Value,
) -> std::io::Result<()> {
    let line = format!("{response}\n");
    let mut bytes = line.as_bytes();
    let deadline = Instant::now() + Duration::from_secs(1);
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let n = stream.write(bytes)?;
        if n == 0 {
            break;
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_control_with_listener(
    base: PathBuf,
    _socket: PathBuf,
    stop: Arc<AtomicBool>,
    gateway: Option<Arc<Gateway>>,
    config: Config,
    mut active_failover: Option<FailoverTarget>,
    managed_tunnels: Arc<Mutex<ManagedTunnelState>>,
    auto_limit: Arc<Mutex<AutoLimitSnapshot>>,
    claimed: ClaimedControlListener,
) -> Result<thread::JoinHandle<()>, String> {
    claimed
        .listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;
    thread::Builder::new().name("ocrun-control".into()).spawn(move || {
        let mut committed = config;
        while !stop.load(Ordering::Acquire) {
            let (mut stream, _) = match claimed.listener.accept() {
                Ok(accepted) => accepted,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                    continue;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            if stop.load(Ordering::Acquire) { break; }
            if stream.set_nonblocking(false).is_err() { continue; }
            if let Some(request) = read_request(&mut stream) {
                if stop.load(Ordering::Acquire) { break; }
                let mut live_config = committed.clone();
                let method = request["method"].as_str().unwrap_or("");
                if matches!(method, "swap" | "swap_direct") && let Some(route) = request.get("config") {
                    if let Some(routing) = route["routing"].as_bool() { live_config.routing = routing; }
                    if let Some(backend) = route["backend"].as_str() {
                        live_config.backend = match backend {
                            "warp" => Backend::Warp,
                            "tor" => Backend::Tor,
                            "proxy" => Backend::Proxy,
                            "wireguard" => Backend::Wireguard,
                            "wireproxy" => Backend::Wireproxy,
                            "usque" => Backend::Usque,
                            "ssh" => Backend::Ssh,
                            _ => live_config.backend,
                        };
                    }
                    if let Some(proxy) = route["proxyActive"].as_str() { live_config.proxy_active = proxy.to_owned(); }
                }
                let answer = match method {
                    "status" => {
                        let auto_rotate = auto_limit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        let effective_backend = match active_failover {
                            Some(target) => target.as_backend(),
                            None => Some(live_config.backend),
                        };
                        let usque_alive = (effective_backend == Some(Backend::Usque)
                            && live_config.routing)
                            .then(|| {
                                managed_tunnels
                                    .lock()
                                    .ok()
                                    .and_then(|mut guard| match guard.active.as_mut() {
                                        Some(ManagedTunnel::Usque(proc)) => Some(proc.is_alive()),
                                        _ => None,
                                    })
                                    .unwrap_or(false)
                            });
                        let ssh_alive = (effective_backend == Some(Backend::Ssh)
                            && live_config.routing)
                            .then(|| {
                                managed_tunnels
                                    .lock()
                                    .ok()
                                    .and_then(|mut guard| match guard.active.as_mut() {
                                        Some(ManagedTunnel::Ssh(proc)) => Some(proc.is_alive()),
                                        _ => None,
                                    })
                                    .unwrap_or(false)
                            });
                        let wireproxy_alive = (effective_backend == Some(Backend::Wireproxy)
                            && live_config.routing)
                            .then(|| {
                                managed_tunnels
                                    .lock()
                                    .ok()
                                    .and_then(|mut guard| match guard.active.as_mut() {
                                        Some(ManagedTunnel::Wireproxy(proc)) => {
                                            Some(proc.is_alive())
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or(false)
                            });
                        let probe_routed = gateway.as_ref().is_some_and(|g| probe_routed(&live_config, g));
                        let bypass = gateway.as_ref().map_or_else(|| live_config.direct_bypass.clone(), |g| g.direct_bypass());
                        json!({"ok":true,"backend":live_config.backend.to_string(),"routing":live_config.routing,"routeScope":live_config.route_scope,"probeRouted":probe_routed,"generation":gateway.as_ref().map_or(0, |g| g.generation()),"connections":gateway.as_ref().map_or(0, |g| g.connection_count()),"oldConnections":gateway.as_ref().map_or(0, |g| g.old_connection_count()),"port":gateway.as_ref().map(|g| g.port()),"usqueAlive":usque_alive,"sshAlive":ssh_alive,"wireproxyAlive":wireproxy_alive,"activeFailover":active_failover,"autoRotate":auto_rotate,"directBypass":bypass})
                    },
                    "set_scope" => match serde_json::from_value::<RouteScope>(request["routeScope"].clone()) {
                        Ok(scope) => {
                            if let Some(g) = &gateway {
                                g.set_opencode_only(scope == RouteScope::OpencodeOnly);
                            }
                            live_config.route_scope = scope;
                            json!({"ok":true,"routeScope":scope})
                        }
                        Err(_) => json!({"ok":false,"error":"invalid route scope"}),
                    },
                    "set_bypass" => {
                        let raw_patterns: Vec<String> = request["patterns"]
                            .as_array()
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|item| item.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        match ocrun_egress::bypass::BypassList::from_patterns(raw_patterns) {
                            Ok(list) => {
                                let normalized = list.patterns().to_vec();
                                live_config.direct_bypass = normalized.clone();
                                if let Some(g) = gateway.as_ref() {
                                    g.set_direct_bypass(normalized.clone());
                                }
                                json!({"ok":true,"directBypass":normalized})
                            }
                            Err(error) => json!({"ok":false,"error":error}),
                        }
                    },
                    "swap" | "swap_direct" => match gateway.as_ref() {
                        Some(g) if method == "swap_direct" || request["upstream"].as_str() == Some("direct") || request["upstream"].is_null() => {
                            active_failover = None;
                            let generation = g.set_direct();
                            retire_active_tunnel(&managed_tunnels);
                            json!({"ok":true,"generation":generation})
                        }
                        Some(g) if request["upstream"].as_str() == Some("managed") && live_config.backend == Backend::Usque => {
                            match apply_managed_usque_swap(&base, &mut live_config, g, &managed_tunnels) {
                                Ok(generation) => {
                                    active_failover = None;
                                    json!({"ok":true,"generation":generation})
                                }
                                Err(error) => {
                                    json!({"ok":false,"error":error})
                                }
                            }
                        }
                        Some(g) if request["upstream"].as_str() == Some("managed") && live_config.backend == Backend::Ssh => {
                            match apply_managed_ssh_swap(&mut live_config, g, &managed_tunnels) {
                                Ok(generation) => {
                                    active_failover = None;
                                    json!({"ok":true,"generation":generation})
                                }
                                Err(error) => {
                                    json!({"ok":false,"error":error})
                                }
                            }
                        }
                        Some(g) if request["upstream"].as_str() == Some("managed") && live_config.backend == Backend::Wireproxy => {
                            match apply_managed_wireproxy_swap(&base, &mut live_config, g, &managed_tunnels) {
                                Ok(generation) => {
                                    active_failover = None;
                                    json!({"ok":true,"generation":generation})
                                }
                                Err(error) => {
                                    json!({"ok":false,"error":error})
                                }
                            }
                        }
                        Some(g) => match request["upstream"].as_str().ok_or_else(|| "upstream is missing".to_owned()).and_then(ProxySpec::parse) {
                            Ok(spec) => {
                                active_failover = None;
                                let generation = g.set_upstream(spec);
                                retire_active_tunnel(&managed_tunnels);
                                json!({"ok":true,"generation":generation})
                            }
                            Err(e) => {
                                json!({"ok":false,"error":e})
                            }
                        },
                        None => {
                            json!({"ok":false,"error":"gateway is not active"})
                        }
                    },
                    "probe" => {
                        let mut probe_config = live_config.clone();
                        if let Some(model) = request["model"].as_str() {
                            probe_config.probe_model = model.to_owned();
                        }
                        let probe = match gateway.as_ref() {
                            Some(gateway) => {
                                run_probe_report_via_live_gateway(&base, &probe_config, gateway)
                            }
                            None => run_probe_report(&base, &probe_config),
                        };
                        match probe {
                            Ok(report) => json!({
                                "ok": true,
                                "verdict": report.usage.label(),
                                "model": if report.fallback_model.is_empty() { None } else { Some(report.fallback_model) },
                                "traceV4": report.trace_v4,
                                "traceV6": report.trace_v6,
                            }),
                            Err(error) => json!({"ok":false,"error":error}),
                        }
                    },
                    "rotate" if request["automatic"] == true && (active_failover == Some(FailoverTarget::Direct)
                        || !gateway.as_ref().is_some_and(|g| probe_routed(&live_config, g)
                            && request["generation"] == g.generation())) => {
                        json!({"ok":false,"error":"automatic rotation skipped: route changed or direct"})
                    }
                    "rotate" => {
                        match rotate_impl_with_failover(
                            &base,
                            &mut live_config,
                            None,
                            request["force"].as_bool().unwrap_or(false),
                            gateway.as_ref(),
                            Some(&managed_tunnels),
                            active_failover,
                        ) {
                            Ok(outcome) => {
                                active_failover = outcome.active_failover;
                                rotation_control_response(
                                    live_config.backend,
                                    gateway.as_ref().map_or(0, |g| g.generation()),
                                    outcome,
                                )
                            }
                            Err(error) => json!({"ok":false,"error":error}),
                        }
                    },
                    _ => json!({"ok":false,"error":"unknown method"}),
                };
                if answer["ok"] == true {
                    committed = live_config;
                }
                let _ = write_response(&mut stream, &answer);
            }
        }
    }).map_err(|error| format!("could not start control server: {error}"))
}
#[cfg(not(unix))]
pub(crate) fn start_control(
    _: PathBuf,
    _: PathBuf,
    _: Arc<AtomicBool>,
    _: Option<Arc<Gateway>>,
    _: Config,
    _: Arc<Mutex<ManagedTunnelState>>,
) -> Result<thread::JoinHandle<()>, String> {
    Err("control socket requires Unix domain sockets".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CtlErrorKind {
    Busy,
    Unavailable,
    Other,
}

#[cfg(unix)]
pub(crate) fn ctl_request_classified(
    path: &Path,
    request: Value,
    timeout: Duration,
) -> Result<Value, (CtlErrorKind, String)> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(path).map_err(|e| {
        let kind = match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => CtlErrorKind::Busy,
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                CtlErrorKind::Unavailable
            }
            _ => CtlErrorKind::Other,
        };
        (kind, format!("control socket unavailable: {e}"))
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| {
            (
                CtlErrorKind::Other,
                format!("could not set control timeout: {e}"),
            )
        })?;
    writeln!(stream, "{request}").map_err(|e| {
        let kind = match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => CtlErrorKind::Busy,
            _ => CtlErrorKind::Other,
        };
        (kind, format!("could not send control request: {e}"))
    })?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).map_err(|e| {
        let kind = match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => CtlErrorKind::Busy,
            _ => CtlErrorKind::Other,
        };
        (kind, format!("could not read control response: {e}"))
    })?;
    serde_json::from_str(&line).map_err(|e| {
        (
            CtlErrorKind::Other,
            format!("invalid control response: {e}"),
        )
    })
}
#[cfg(not(unix))]
pub(crate) fn ctl_request_classified(
    _: &Path,
    _: Value,
    _: Duration,
) -> Result<Value, (CtlErrorKind, String)> {
    Err((
        CtlErrorKind::Unavailable,
        "control socket requires Unix domain sockets".into(),
    ))
}

pub(crate) fn live_status(socket: &Path, timeout: Duration) -> Result<Option<Value>, String> {
    match ctl_request_classified(socket, json!({"method":"status"}), timeout) {
        Ok(status) if status["ok"] == true => Ok(Some(status)),
        Ok(_) => Err("invalid live session status".into()),
        Err((CtlErrorKind::Unavailable, _)) => Ok(None),
        Err((CtlErrorKind::Busy, _)) => Err("live session busy; retry after rotation".into()),
        Err((_, error)) => Err(error),
    }
}

#[cfg(all(unix, test))]
pub(crate) fn ctl_request(path: &Path, request: Value) -> Result<Value, String> {
    ctl_request_with_timeout(path, request, CTL_TIMEOUT)
}
#[cfg(all(unix, test))]
pub(crate) fn ctl_request_with_timeout(
    path: &Path,
    request: Value,
    timeout: Duration,
) -> Result<Value, String> {
    ctl_request_classified(path, request, timeout).map_err(|(_, error)| error)
}
#[cfg(not(unix))]
pub(crate) fn ctl_request(_: &Path, _: Value) -> Result<Value, String> {
    Err("control socket requires Unix domain sockets".into())
}
#[cfg(not(unix))]
pub(crate) fn ctl_request_with_timeout(_: &Path, _: Value, _: Duration) -> Result<Value, String> {
    Err("control socket requires Unix domain sockets".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveBypassSync {
    Applied,
    Offline,
    Busy,
}

pub(crate) fn push_live_bypass_with_timeout(
    base: &Path,
    patterns: &[String],
    timeout: Duration,
) -> Result<LiveBypassSync, String> {
    push_live_policy(
        base,
        json!({"method":"set_bypass","patterns":patterns}),
        timeout,
    )
}

pub(crate) fn push_live_policy(
    base: &Path,
    request: Value,
    timeout: Duration,
) -> Result<LiveBypassSync, String> {
    match ctl_request_classified(&base.join("ctl.sock"), request, timeout) {
        Ok(response) => {
            if response["ok"].as_bool() == Some(true) {
                Ok(LiveBypassSync::Applied)
            } else {
                Err(response["error"]
                    .as_str()
                    .unwrap_or("live routing update failed")
                    .to_owned())
            }
        }
        Err((CtlErrorKind::Busy, _)) => Ok(LiveBypassSync::Busy),
        Err((CtlErrorKind::Unavailable, _)) => Ok(LiveBypassSync::Offline),
        Err((_, error)) => Err(error),
    }
}

pub(crate) fn probe_with_model_report(
    base: &Path,
    config: &Config,
    model: Option<&str>,
) -> Result<ProbeReport, String> {
    let socket = base.join("ctl.sock");
    match ctl_request_classified(
        &socket,
        json!({"method":"probe","model":model}),
        CTL_LONG_TIMEOUT,
    ) {
        Ok(response) => {
            if response["ok"].as_bool() != Some(true) {
                return Err(response["error"]
                    .as_str()
                    .unwrap_or("live probe failed")
                    .to_owned());
            }
            let usage = usage_from_label(response["verdict"].as_str().unwrap_or(""))
                .ok_or_else(|| "live probe returned an unknown verdict".to_owned())?;
            let trace_v4 = response
                .get("traceV4")
                .and_then(|v| serde_json::from_value::<Option<TraceInfo>>(v.clone()).ok())
                .flatten();
            let trace_v6 = response
                .get("traceV6")
                .and_then(|v| serde_json::from_value::<Option<TraceInfo>>(v.clone()).ok())
                .flatten();
            Ok(ProbeReport {
                usage,
                fallback_model: response["model"].as_str().unwrap_or("").to_owned(),
                trace_v4,
                trace_v6,
            })
        }
        Err((CtlErrorKind::Unavailable, _)) => {
            let mut probe_config = config.clone();
            if let Some(model) = model {
                probe_config.probe_model = model.to_owned();
            }
            run_probe_report(base, &probe_config)
        }
        Err((CtlErrorKind::Busy, _)) => Err("live session busy; probe timed out".into()),
        Err((_, error)) => Err(error),
    }
}
pub(crate) fn usage_from_label(label: &str) -> Option<Usage> {
    match label {
        "Works" => Some(Usage::Works),
        "QuotaLimited" => Some(Usage::QuotaLimited),
        "IpBlocked" => Some(Usage::IpBlocked),
        "NonIpRefusal" => Some(Usage::NonIpRefusal),
        "Unverified" => Some(Usage::Unverified),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) fn rotate(
    base: &Path,
    config: &mut Config,
    force: Option<Backend>,
) -> Result<(), String> {
    rotate_with_force(base, config, force, false)
}

pub(crate) fn rotate_with_force(
    base: &Path,
    config: &mut Config,
    force_backend: Option<Backend>,
    force_rotation: bool,
) -> Result<(), String> {
    let socket = base.join("ctl.sock");
    let should_forward = if let Some(force_backend) = force_backend {
        live_status(&socket, CTL_TIMEOUT)?.and_then(|status| {
            status["backend"]
                .as_str()
                .and_then(|name| Backend::from_str(name, true).ok())
        }) == Some(force_backend)
    } else {
        true
    };
    if should_forward {
        match ctl_request_classified(
            &socket,
            json!({"method":"rotate","force":force_rotation}),
            CTL_LONG_TIMEOUT,
        ) {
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
                    .unwrap_or_else(|| force_backend.unwrap_or(config.backend));
                let rotated = response["rotated"].as_bool().unwrap_or(true);
                let generation = response["generation"].as_u64();
                let purged = response["purged"].as_bool().unwrap_or(false);
                let warning = response["warning"].as_str();
                let active_failover = response["activeFailover"]
                    .as_str()
                    .and_then(|name| name.parse::<FailoverTarget>().ok());
                print_rotation_result_with_failover(backend, rotated, generation, active_failover);
                print_rotation_messages(purged, warning);
                return Ok(());
            }
            Err((CtlErrorKind::Unavailable, _)) => {}
            Err((CtlErrorKind::Busy, _)) => {
                return Err("live session busy; rotation request timed out".into());
            }
            Err((_, error)) => return Err(error),
        }
    }
    let outcome = rotate_impl_with_failover(
        base,
        config,
        force_backend,
        force_rotation,
        None,
        None,
        None,
    )?;
    print_rotation_result_with_failover(
        config.backend,
        outcome.rotated,
        None,
        outcome.active_failover,
    );
    print_rotation_messages(outcome.identity_purged, outcome.warning.as_deref());
    Ok(())
}

fn apply_managed_usque_swap(
    base: &Path,
    live_config: &mut Config,
    gateway: &Arc<Gateway>,
    managed_tunnels: &Arc<Mutex<ManagedTunnelState>>,
) -> Result<u64, String> {
    let mut guard = managed_tunnels
        .lock()
        .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
    let reuse_port = match guard.active.as_mut() {
        Some(ManagedTunnel::Usque(proc)) => {
            if !proc.is_alive() {
                guard.active.take();
                None
            } else if verify_tunnel(proc.port, Duration::from_secs(4)).is_ok() {
                Some(proc.port)
            } else {
                None
            }
        }
        Some(ManagedTunnel::Ssh(proc)) => {
            if !proc.is_alive() {
                guard.active.take();
            }
            None
        }
        _ => None,
    };
    let port = match reuse_port {
        Some(port) => port,
        None => {
            let started =
                start_usque(base, &usque_config_path(live_config), free_loopback_port()?)?;
            swap_live_usque_route(gateway, &mut guard, started)
        }
    };
    live_config.usque_port = port;
    live_config.routing = true;
    Ok(if reuse_port.is_some() {
        gateway.set_upstream(usque_upstream(port))
    } else {
        gateway.generation()
    })
}

fn apply_managed_ssh_swap(
    live_config: &mut Config,
    gateway: &Arc<Gateway>,
    managed_tunnels: &Arc<Mutex<ManagedTunnelState>>,
) -> Result<u64, String> {
    let mut guard = managed_tunnels
        .lock()
        .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
    let reuse_port = match guard.active.as_mut() {
        Some(ManagedTunnel::Ssh(proc)) => {
            if !proc.is_alive() {
                guard.active.take();
                None
            } else if verify_tunnel(proc.port, Duration::from_secs(4)).is_ok() {
                Some(proc.port)
            } else {
                None
            }
        }
        Some(ManagedTunnel::Usque(proc)) => {
            if !proc.is_alive() {
                guard.active.take();
            }
            None
        }
        Some(ManagedTunnel::Wireproxy(proc)) => {
            if !proc.is_alive() {
                guard.active.take();
            }
            None
        }
        _ => None,
    };
    let port = match reuse_port {
        Some(port) => port,
        None => {
            let target = ssh_active_target(live_config)?;
            let started = start_ssh(&target, free_loopback_port()?)?;
            swap_live_ssh_route(gateway, &mut guard, started)
        }
    };
    live_config.ssh_port = port;
    live_config.routing = true;
    Ok(if reuse_port.is_some() {
        gateway.set_upstream(socks_upstream(port))
    } else {
        gateway.generation()
    })
}

fn apply_managed_wireproxy_swap(
    base: &Path,
    live_config: &mut Config,
    gateway: &Arc<Gateway>,
    managed_tunnels: &Arc<Mutex<ManagedTunnelState>>,
) -> Result<u64, String> {
    let reuse_port = {
        let mut guard = managed_tunnels
            .lock()
            .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
        match guard.active.as_mut() {
            Some(ManagedTunnel::Wireproxy(proc)) => {
                if !proc.is_alive() {
                    gateway.clear_upstream();
                    guard.active.take();
                    None
                } else if verify_tunnel(proc.port, Duration::from_secs(4)).is_ok() {
                    Some(proc.port)
                } else {
                    None
                }
            }
            Some(ManagedTunnel::Usque(proc)) => {
                if !proc.is_alive() {
                    guard.active.take();
                }
                None
            }
            Some(ManagedTunnel::Ssh(proc)) => {
                if !proc.is_alive() {
                    guard.active.take();
                }
                None
            }
            None => None,
        }
    };
    if let Some(port) = reuse_port {
        live_config.wireproxy_port = port;
        live_config.routing = true;
        return Ok(gateway.set_upstream(socks_upstream(port)));
    }
    let profile = wireproxy_active_profile(base, live_config)?;
    let started = replace_wireproxy(
        live_config.wireproxy_single_session,
        Some(gateway),
        Some(managed_tunnels),
        || start_wireproxy(&profile, free_loopback_port()?).map(Some),
        start_wireproxy,
    )?
    .ok_or("wireproxy replacement rejected")?;
    let (port, stopped) = {
        let mut guard = managed_tunnels
            .lock()
            .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
        swap_live_wireproxy_route(
            gateway,
            &mut guard,
            started,
            live_config.wireproxy_single_session,
        )
    };
    drop(stopped);
    live_config.wireproxy_port = port;
    live_config.routing = true;
    Ok(gateway.generation())
}

pub(crate) fn swap_live_route(
    base: &Path,
    config: &Config,
    live: Option<&Arc<Gateway>>,
) -> Result<(), String> {
    if matches!(
        config.backend,
        Backend::Usque | Backend::Ssh | Backend::Wireproxy
    ) && config.routing
    {
        if live.is_some() {
            // Never pick an unstarted managed tunnel port when called with only a Gateway handle.
            return Ok(());
        }
        let socket = base.join("ctl.sock");
        if !socket.exists() {
            return Ok(());
        }
        let route_config = json!({
            "backend": config.backend.to_string(),
            "routing": true,
            "proxyActive": config.proxy_active,
        });
        let request = json!({"method":"swap","upstream":"managed","config":route_config});
        return send_live_route_swap(&socket, request);
    }
    let upstream = if config.routing {
        proxy_for(config)?
    } else {
        None
    };
    remaining_budget(Duration::MAX)?;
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
    send_live_route_swap(&socket, request)
}

fn send_live_route_swap(socket: &Path, request: Value) -> Result<(), String> {
    match ctl_request_classified(socket, request, CTL_TIMEOUT) {
        Ok(response) if response["ok"].as_bool() == Some(true) => Ok(()),
        Ok(response) => Err(response["error"]
            .as_str()
            .unwrap_or("live gateway refused route swap")
            .to_owned()),
        Err((CtlErrorKind::Unavailable, _)) => Ok(()),
        Err((_, error)) => Err(error),
    }
}
