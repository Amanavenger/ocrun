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
pub(crate) fn resolve_usque() -> Result<PathBuf, String> {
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

pub(crate) const RETIRED_USQUE_GRACE: Duration = Duration::from_secs(30);
pub(crate) const RETIRED_USQUE_MIN_GRACE: Duration = Duration::from_secs(2);
const RETIRED_USQUE_REAP_INTERVAL: Duration = Duration::from_millis(500);

pub(crate) struct ManagedUsque {
    pub(crate) child: Child,
    pub(crate) port: u16,
}
impl ManagedUsque {
    pub(crate) fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}
impl Drop for ManagedUsque {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

pub(crate) enum ManagedTunnel {
    Usque(ManagedUsque),
    Ssh(ManagedSsh),
    Wireproxy(ManagedWireproxy),
}

impl ManagedTunnel {
    pub(crate) fn port(&self) -> u16 {
        match self {
            Self::Usque(proc) => proc.port,
            Self::Ssh(proc) => proc.port,
            Self::Wireproxy(proc) => proc.port,
        }
    }

    pub(crate) fn is_alive(&mut self) -> bool {
        match self {
            Self::Usque(proc) => proc.is_alive(),
            Self::Ssh(proc) => proc.is_alive(),
            Self::Wireproxy(proc) => proc.is_alive(),
        }
    }
}

pub(crate) struct RetiredTunnel {
    pub(crate) process: ManagedTunnel,
    pub(crate) retired_at: Instant,
}

#[derive(Default)]
pub(crate) struct ManagedTunnelState {
    pub(crate) active: Option<ManagedTunnel>,
    pub(crate) retired: Vec<RetiredTunnel>,
}

impl ManagedTunnelState {
    pub(crate) fn new(active: Option<ManagedTunnel>) -> Self {
        Self {
            active,
            retired: Vec::new(),
        }
    }

    pub(crate) fn retire(&mut self, mut process: ManagedTunnel, retired_at: Instant) {
        if process.is_alive() {
            self.retired.push(RetiredTunnel {
                process,
                retired_at,
            });
        } else {
            drop(process);
        }
    }

    pub(crate) fn drain_all(&mut self) -> Vec<ManagedTunnel> {
        let mut processes = Vec::new();
        if let Some(active) = self.active.take() {
            processes.push(active);
        }
        for entry in self.retired.drain(..) {
            processes.push(entry.process);
        }
        processes
    }
}

impl Drop for ManagedTunnelState {
    fn drop(&mut self) {
        let _ = self.drain_all();
    }
}

/// Removes retired tunnel processes (`usque` or `ssh`) that have exited, exceeded `grace`, or
/// waited at least `min_grace` with zero active connections on old gateway generations. Returns
/// them so callers drop (kill + reap) them outside any mutex lock.
pub(crate) fn take_expired_retired_tunnels(
    state: &mut ManagedTunnelState,
    old_connections: usize,
    sample_time: Instant,
    grace: Duration,
    min_grace: Duration,
) -> Vec<ManagedTunnel> {
    let mut keep = Vec::with_capacity(state.retired.len());
    let mut expired = Vec::new();
    for mut entry in state.retired.drain(..) {
        if entry.retired_at > sample_time {
            keep.push(entry);
            continue;
        }
        let elapsed = sample_time.saturating_duration_since(entry.retired_at);
        let dead = !entry.process.is_alive();
        let early_reap = elapsed >= min_grace && old_connections == 0;
        if dead || elapsed >= grace || early_reap {
            expired.push(entry.process);
        } else {
            keep.push(entry);
        }
    }
    state.retired = keep;
    expired
}

pub(crate) struct RetiredUsqueReaper {
    stop: Arc<StopSignal>,
    join: Option<thread::JoinHandle<()>>,
}

impl RetiredUsqueReaper {
    pub(crate) fn stop_and_join(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.stop();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for RetiredUsqueReaper {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

pub(crate) fn spawn_retired_tunnel_reaper(
    gateway: Arc<Gateway>,
    managed_tunnels: Arc<Mutex<ManagedTunnelState>>,
) -> Result<RetiredUsqueReaper, String> {
    let stop = Arc::new(StopSignal::new());
    let worker_stop = Arc::clone(&stop);
    let join = thread::Builder::new()
        .name("ocrun-tunnel-reaper".into())
        .spawn(move || {
            while !worker_stop.wait_timeout(RETIRED_USQUE_REAP_INTERVAL) {
                let has_retired = managed_tunnels
                    .lock()
                    .map(|guard| !guard.retired.is_empty())
                    .unwrap_or(false);
                if !has_retired {
                    continue;
                }
                let sample_time = Instant::now();
                let (old_connections, min_grace) = if gateway.is_running() {
                    (gateway.old_connection_count(), RETIRED_USQUE_MIN_GRACE)
                } else {
                    (0, Duration::ZERO)
                };
                let expired = managed_tunnels
                    .lock()
                    .map(|mut guard| {
                        take_expired_retired_tunnels(
                            &mut guard,
                            old_connections,
                            sample_time,
                            RETIRED_USQUE_GRACE,
                            min_grace,
                        )
                    })
                    .unwrap_or_default();
                drop(expired);
            }
        })
        .map_err(|e| format!("could not start retired tunnel reaper: {e}"))?;
    Ok(RetiredUsqueReaper {
        stop,
        join: Some(join),
    })
}

pub(crate) fn shutdown_managed_tunnels(managed_tunnels: &Arc<Mutex<ManagedTunnelState>>) {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        if let Ok(mut guard) = managed_tunnels.try_lock() {
            let processes = guard.drain_all();
            drop(guard);
            drop(processes);
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
}
pub(crate) fn free_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("could not allocate a loopback port: {e}"))?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|e| e.to_string())
}
pub(crate) fn register_usque(config_path: &Path) -> Result<(), String> {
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
pub(crate) fn usque_socks_ready(address: SocketAddr) -> bool {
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
pub(crate) fn start_usque(config_path: &Path, port: u16) -> Result<ManagedUsque, String> {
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
pub(crate) fn usque_upstream(port: u16) -> ProxySpec {
    ProxySpec::parse(&format!("socks5h://127.0.0.1:{port}")).expect("loopback SOCKS URL is valid")
}
pub(crate) const USQUE_MAX_USAGE_PROBES: usize = 3;
pub(crate) const USQUE_MAX_CANDIDATE_DRAWS: usize = 8;
pub(crate) const USQUE_ROTATION_BUDGET: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UsqueRotationStats {
    pub(crate) draws: usize,
    pub(crate) probes: usize,
    pub(crate) quota_limited: usize,
    pub(crate) ip_blocked: usize,
    pub(crate) unverified: usize,
    pub(crate) skipped_duplicate_or_cooling: usize,
    pub(crate) trace_or_start_failures: usize,
    pub(crate) last_colo: Option<String>,
    pub(crate) last_error: Option<String>,
}

impl UsqueRotationStats {
    pub(crate) fn can_continue(&self, elapsed: Duration) -> bool {
        self.probes < USQUE_MAX_USAGE_PROBES
            && self.draws < USQUE_MAX_CANDIDATE_DRAWS
            && elapsed < USQUE_ROTATION_BUDGET
    }

    pub(crate) fn record_probe_usage(&mut self, usage: Usage) {
        self.probes += 1;
        match usage {
            Usage::QuotaLimited => self.quota_limited += 1,
            Usage::IpBlocked => self.ip_blocked += 1,
            Usage::Unverified => self.unverified += 1,
            Usage::Works | Usage::NonIpRefusal => {}
        }
    }

    pub(crate) fn format_exhausted(&self, elapsed: Duration) -> String {
        let mut parts = vec![format!(
            "usque rotation exhausted ({} draws/{}, {} probes/{}, {:.0}s/{}s)",
            self.draws,
            USQUE_MAX_CANDIDATE_DRAWS,
            self.probes,
            USQUE_MAX_USAGE_PROBES,
            elapsed.as_secs_f32(),
            USQUE_ROTATION_BUDGET.as_secs(),
        )];
        let mut outcomes = Vec::new();
        if self.quota_limited > 0 {
            outcomes.push(format!("{} QuotaLimited", self.quota_limited));
        }
        if self.ip_blocked > 0 {
            outcomes.push(format!("{} IpBlocked", self.ip_blocked));
        }
        if self.unverified > 0 {
            outcomes.push(format!("{} Unverified", self.unverified));
        }
        if self.skipped_duplicate_or_cooling > 0 {
            outcomes.push(format!(
                "{} skipped duplicate/cooling",
                self.skipped_duplicate_or_cooling
            ));
        }
        if self.trace_or_start_failures > 0 {
            outcomes.push(format!(
                "{} start/trace failed",
                self.trace_or_start_failures
            ));
        }
        if !outcomes.is_empty() {
            parts.push(outcomes.join(", "));
        }
        if let Some(colo) = self.last_colo.as_deref().filter(|c| !c.is_empty()) {
            parts.push(format!("colo={colo}"));
        }
        if let Some(last) = self.last_error.as_deref().filter(|e| !e.is_empty()) {
            parts.push(format!("last: {last}"));
        }
        parts.join("; ")
    }
}

pub(crate) enum UsqueDrawOutcome {
    Promoted,
    ProbeFailed {
        usage: Usage,
        colo: Option<String>,
        error: String,
    },
    Skipped {
        colo: Option<String>,
        reason: String,
    },
    TraceFailed(String),
}

pub(crate) fn run_usque_draw_loop<F>(
    stats: &mut UsqueRotationStats,
    started: Instant,
    mut attempt_draw: F,
) -> Result<bool, String>
where
    F: FnMut(usize, Duration) -> Result<UsqueDrawOutcome, String>,
{
    while stats.can_continue(started.elapsed()) {
        let attempt = stats.draws;
        let remaining = USQUE_ROTATION_BUDGET.saturating_sub(started.elapsed());
        stats.draws += 1;
        match attempt_draw(attempt, remaining)? {
            UsqueDrawOutcome::Promoted => return Ok(true),
            UsqueDrawOutcome::ProbeFailed { usage, colo, error } => {
                stats.record_probe_usage(usage);
                if colo.is_some() {
                    stats.last_colo = colo;
                }
                stats.last_error = Some(error);
            }
            UsqueDrawOutcome::Skipped { colo, reason } => {
                stats.skipped_duplicate_or_cooling += 1;
                if colo.is_some() {
                    stats.last_colo = colo;
                }
                stats.last_error = Some(reason);
            }
            UsqueDrawOutcome::TraceFailed(error) => {
                stats.trace_or_start_failures += 1;
                stats.last_error = Some(error);
            }
        }
    }
    Err(stats.format_exhausted(started.elapsed()))
}

fn format_exit_colo(colo: Option<&str>) -> String {
    match colo.filter(|c| !c.is_empty()) {
        Some(c) => format!(" (colo={c})"),
        None => String::new(),
    }
}

pub(crate) fn rotate_usque(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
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
    if current_usage == Usage::Works && !force_rotation {
        return Ok(false);
    }
    let current_trace = match live {
        Some(gateway) => trace_gateway_info(Some(gateway), Duration::from_secs(15)).ok(),
        None => trace_report_info(config).ok(),
    };
    let mut previous_ip = current_trace.as_ref().map(|info| info.ip.clone());
    let old_bucket = current_trace.as_ref().and_then(|info| bucket_key(&info.ip));
    if force_rotation && old_bucket.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
    let mut visited = HashSet::new();
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let mut stats = UsqueRotationStats {
        last_colo: current_trace.as_ref().and_then(|info| info.colo.clone()),
        ..UsqueRotationStats::default()
    };
    if let Some(info) = current_trace
        && let Some(bucket) = bucket_key(&info.ip)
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
    let target_config = usque_config_path(config);
    let target_parent = target_config
        .parent()
        .ok_or("usque config path has no parent directory")?;
    fs::create_dir_all(target_parent)
        .map_err(|e| format!("could not create usque config directory: {e}"))?;
    set_private_dir(target_parent);
    let rotation_started = Instant::now();

    if target_config.exists()
        && let (Some(gateway), Some(owner), Some(old_bucket)) =
            (live, managed, old_bucket.as_deref())
    {
        stats.draws += 1;
        match start_usque(&target_config, free_loopback_port()?) {
            Ok(candidate) => {
                let upstream = usque_upstream(candidate.port);
                let trace_budget = STABLE_TRACE_BUDGET
                    .min(USQUE_ROTATION_BUDGET.saturating_sub(rotation_started.elapsed()));
                match verify_stable_exit_with_upstream(&upstream, trace_budget) {
                    Ok(stable) if warp_active(&stable.warp) => {
                        let (ip, warp, bucket, colo) =
                            (stable.ip, stable.warp, stable.bucket, stable.colo);
                        if colo.is_some() {
                            stats.last_colo = colo.clone();
                        }
                        if bucket != old_bucket
                            && ledger.bucket_cooling_reason(&bucket, now_ms()).is_none()
                        {
                            let mut trial = config.clone();
                            trial.usque_port = candidate.port;
                            let mut probe_error = None;
                            let usage =
                                match run_probe_with_upstream(base, &trial, Some(upstream.clone()))
                                {
                                    Ok((usage, _)) => usage,
                                    Err(error) => {
                                        probe_error = Some(error);
                                        Usage::Unverified
                                    }
                                };
                            if usage == Usage::NonIpRefusal {
                                return Err("the provider refused free usage for a non-IP reason; usque rotation stopped".into());
                            }
                            let eligible =
                                usque_reconnect_eligible(old_bucket, &bucket, &warp, false, usage);
                            match usage {
                                Usage::Works => ledger.mark_works(&bucket, now_ms()),
                                Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
                                Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
                                Usage::NonIpRefusal => unreachable!(),
                                Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
                            }
                            ledger.save(&ledger_path)?;
                            if eligible {
                                let mut children =
                                    owner.lock().map_err(|_| "usque process lock is poisoned")?;
                                let new_port =
                                    swap_live_usque_route(gateway, &mut children, candidate);
                                config.usque_port = new_port;
                                return Ok(true);
                            }
                            stats.record_probe_usage(usage);
                            stats.last_error = Some(probe_error.unwrap_or_else(|| {
                                format!(
                                    "reconnected usque exit {ip}{} failed rotation verification ({})",
                                    format_exit_colo(colo.as_deref()),
                                    usage.label()
                                )
                            }));
                        } else if bucket == old_bucket {
                            stats.skipped_duplicate_or_cooling += 1;
                            stats.last_error =
                                Some("usque reconnect returned the current IP bucket".into());
                        } else {
                            stats.skipped_duplicate_or_cooling += 1;
                            stats.last_error =
                                Some("usque reconnect returned a cooling IP bucket".into());
                        }
                    }
                    Ok(stable) => {
                        if stable.colo.is_some() {
                            stats.last_colo = stable.colo;
                        }
                        stats.trace_or_start_failures += 1;
                        stats.last_error =
                            Some(format!("Cloudflare trace reported warp={}", stable.warp));
                    }
                    Err(error) => {
                        stats.trace_or_start_failures += 1;
                        stats.last_error = Some(error.to_string());
                    }
                }
            }
            Err(error) => {
                stats.trace_or_start_failures += 1;
                stats.last_error = Some(error);
            }
        }
    }

    let now = now_ms();
    if let Some(until) = read_cooldown(base).filter(|until| *until > now) {
        return Err(format!(
            "usque rotation is cooling down until {}",
            local_datetime(until)
        ));
    }

    run_usque_draw_loop(&mut stats, rotation_started, |attempt, remaining| {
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
            Err(err) => return Ok(UsqueDrawOutcome::TraceFailed(err)),
        };
        let upstream = usque_upstream(candidate.port);
        let stable =
            match verify_stable_exit_with_upstream(&upstream, STABLE_TRACE_BUDGET.min(remaining)) {
                Ok(stable) if warp_active(&stable.warp) => stable,
                Ok(stable) => {
                    return Ok(UsqueDrawOutcome::TraceFailed(format!(
                        "Cloudflare trace reported warp={}{}",
                        stable.warp,
                        format_exit_colo(stable.colo.as_deref())
                    )));
                }
                Err(err) => return Ok(UsqueDrawOutcome::TraceFailed(err.to_string())),
            };
        let ip = stable.ip;
        let colo = stable.colo;
        if previous_ip.as_deref() == Some(ip.as_str()) {
            return Ok(UsqueDrawOutcome::Skipped {
                colo,
                reason: "usque registration returned the previous exit IP".into(),
            });
        }
        previous_ip = Some(ip.clone());
        let bucket = stable.bucket;
        if (force_rotation && old_bucket.as_deref() == Some(bucket.as_str()))
            || !visited.insert(bucket.clone())
            || ledger.bucket_cooling_reason(&bucket, now_ms()).is_some()
        {
            return Ok(UsqueDrawOutcome::Skipped {
                colo: colo.clone(),
                reason: format!(
                    "usque registration returned a previously seen or cooling IP bucket {bucket}{}",
                    format_exit_colo(colo.as_deref())
                ),
            });
        }
        let mut trial = config.clone();
        trial.usque_port = candidate.port;
        let usage = run_probe_with_upstream(base, &trial, Some(upstream))?.0;
        match usage {
            Usage::Works => {
                ledger.mark_works(&bucket, now_ms());
                ledger.save(&ledger_path)?;
                if let Some(new_port) = promote_registered_usque_candidate(
                    base,
                    &temp_config,
                    &target_config,
                    candidate,
                    live.map(Arc::as_ref),
                    managed.map(Arc::as_ref),
                )? {
                    config.usque_port = new_port;
                }
                return Ok(UsqueDrawOutcome::Promoted);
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
        Ok(UsqueDrawOutcome::ProbeFailed {
            usage,
            colo: colo.clone(),
            error: format!(
                "new usque exit {ip}{} failed usage verification ({})",
                format_exit_colo(colo.as_deref()),
                usage.label()
            ),
        })
    })
}

pub(crate) fn activate_usque_for_failover(
    base: &Path,
    config: &mut Config,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<(), String> {
    if live.is_some() && managed.is_none() {
        return Err("live usque failover requires ownership of its managed process".into());
    }
    let target_config = usque_config_path(config);
    let target_parent = target_config
        .parent()
        .ok_or("usque config path has no parent directory")?;
    fs::create_dir_all(target_parent)
        .map_err(|e| format!("could not create usque config directory: {e}"))?;
    set_private_dir(target_parent);
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let mut stats = UsqueRotationStats::default();
    let mut visited = HashSet::new();
    let rotation_started = Instant::now();

    if target_config.exists() {
        stats.draws += 1;
        match start_usque(&target_config, free_loopback_port()?) {
            Ok(candidate) => {
                let upstream = usque_upstream(candidate.port);
                let budget = STABLE_TRACE_BUDGET
                    .min(USQUE_ROTATION_BUDGET.saturating_sub(rotation_started.elapsed()));
                match verify_stable_exit_with_upstream(&upstream, budget) {
                    Ok(stable) if warp_active(&stable.warp) => {
                        if stable.colo.is_some() {
                            stats.last_colo = stable.colo.clone();
                        }
                        visited.insert(stable.bucket.clone());
                        if ledger
                            .bucket_cooling_reason(&stable.bucket, now_ms())
                            .is_none()
                        {
                            let mut trial = config.clone();
                            trial.backend = Backend::Usque;
                            trial.routing = true;
                            trial.usque_port = candidate.port;
                            let usage = run_probe_with_upstream(base, &trial, Some(upstream))?.0;
                            match usage {
                                Usage::Works => {
                                    ledger.mark_works(&stable.bucket, now_ms());
                                    ledger.save(&ledger_path)?;
                                    match (live, managed) {
                                        (Some(gateway), Some(owner)) => {
                                            let mut children = owner
                                                .lock()
                                                .map_err(|_| "managed tunnel lock is poisoned")?;
                                            config.usque_port = swap_live_usque_route(
                                                gateway,
                                                &mut children,
                                                candidate,
                                            );
                                        }
                                        (None, Some(owner)) => {
                                            let mut children = owner
                                                .lock()
                                                .map_err(|_| "managed tunnel lock is poisoned")?;
                                            config.usque_port = candidate.port;
                                            children.active = Some(ManagedTunnel::Usque(candidate));
                                        }
                                        (None, None) => drop(candidate),
                                        (Some(_), None) => unreachable!("checked above"),
                                    }
                                    return Ok(());
                                }
                                Usage::QuotaLimited => ledger.mark_quota(&stable.bucket, now_ms()),
                                Usage::IpBlocked => {
                                    ledger.mark_ip_blocked(&stable.bucket, now_ms())
                                }
                                Usage::Unverified => ledger.mark_seen(&stable.bucket, now_ms()),
                                Usage::NonIpRefusal => {
                                    return Err(
                                        "the provider refused free usage for a non-IP reason; usque failover stopped"
                                            .into(),
                                    );
                                }
                            }
                            ledger.save(&ledger_path)?;
                            stats.record_probe_usage(usage);
                        } else {
                            stats.skipped_duplicate_or_cooling += 1;
                        }
                    }
                    Ok(stable) => {
                        stats.trace_or_start_failures += 1;
                        stats.last_error =
                            Some(format!("Cloudflare trace reported warp={}", stable.warp));
                    }
                    Err(error) => {
                        stats.trace_or_start_failures += 1;
                        stats.last_error = Some(error.to_string());
                    }
                }
            }
            Err(error) => {
                stats.trace_or_start_failures += 1;
                stats.last_error = Some(error);
            }
        }
    }

    let now = now_ms();
    if let Some(until) = read_cooldown(base).filter(|until| *until > now) {
        return Err(format!(
            "usque rotation is cooling down until {}",
            local_datetime(until)
        ));
    }

    run_usque_draw_loop(&mut stats, rotation_started, |attempt, remaining| {
        let temp_config = target_parent.join(format!(
            ".usque-failover-{}-{attempt}.json",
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
            Err(err) => return Ok(UsqueDrawOutcome::TraceFailed(err)),
        };
        let upstream = usque_upstream(candidate.port);
        let stable =
            match verify_stable_exit_with_upstream(&upstream, STABLE_TRACE_BUDGET.min(remaining)) {
                Ok(stable) if warp_active(&stable.warp) => stable,
                Ok(stable) => {
                    return Ok(UsqueDrawOutcome::TraceFailed(format!(
                        "Cloudflare trace reported warp={}{}",
                        stable.warp,
                        format_exit_colo(stable.colo.as_deref())
                    )));
                }
                Err(err) => return Ok(UsqueDrawOutcome::TraceFailed(err.to_string())),
            };
        let bucket = stable.bucket;
        let colo = stable.colo;
        if !visited.insert(bucket.clone())
            || ledger.bucket_cooling_reason(&bucket, now_ms()).is_some()
        {
            return Ok(UsqueDrawOutcome::Skipped {
                colo: colo.clone(),
                reason: format!(
                    "usque registration returned a previously seen or cooling IP bucket {bucket}{}",
                    format_exit_colo(colo.as_deref())
                ),
            });
        }
        let mut trial = config.clone();
        trial.backend = Backend::Usque;
        trial.routing = true;
        trial.usque_port = candidate.port;
        let usage = run_probe_with_upstream(base, &trial, Some(upstream))?.0;
        match usage {
            Usage::Works => {
                ledger.mark_works(&bucket, now_ms());
                ledger.save(&ledger_path)?;
                if let Some(new_port) = promote_registered_usque_candidate(
                    base,
                    &temp_config,
                    &target_config,
                    candidate,
                    live.map(Arc::as_ref),
                    managed.map(Arc::as_ref),
                )? {
                    config.usque_port = new_port;
                }
                return Ok(UsqueDrawOutcome::Promoted);
            }
            Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
            Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
            Usage::NonIpRefusal => {
                return Err(
                    "the provider refused free usage for a non-IP reason; usque failover stopped"
                        .into(),
                );
            }
        }
        ledger.save(&ledger_path)?;
        Ok(UsqueDrawOutcome::ProbeFailed {
            usage,
            colo: colo.clone(),
            error: format!(
                "new usque exit {}{} failed usage verification ({})",
                stable.ip,
                format_exit_colo(colo.as_deref()),
                usage.label()
            ),
        })
    })
    .map(|_| ())
}

pub(crate) struct TempFileCleanup(PathBuf);
pub(crate) fn promote_registered_usque_candidate(
    base: &Path,
    temp_config: &Path,
    target_config: &Path,
    candidate: ManagedUsque,
    live: Option<&Gateway>,
    managed: Option<&Mutex<ManagedTunnelState>>,
) -> Result<Option<u16>, String> {
    if live.is_some() && managed.is_none() {
        return Err("live usque rotation requires ownership of its managed process".into());
    }
    let parent = target_config
        .parent()
        .ok_or("usque config path has no parent directory")?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("could not create usque config directory: {e}"))?;
    set_private_dir(parent);
    // Lock before renaming so a poisoned lock cannot overwrite target_config.
    let mut managed_guard = managed
        .map(|owner| owner.lock().map_err(|_| "managed tunnel lock is poisoned"))
        .transpose()?;
    fs::rename(temp_config, target_config)
        .map_err(|e| format!("could not atomically install rotated usque config: {e}"))?;
    set_private(target_config);
    let promoted_port = match (live, managed_guard.as_mut()) {
        (Some(gateway), Some(children)) => {
            Some(swap_live_usque_route(gateway, children, candidate))
        }
        (None, Some(children)) => {
            let port = candidate.port;
            children.active = Some(ManagedTunnel::Usque(candidate));
            Some(port)
        }
        (None, None) => {
            drop(candidate);
            None
        }
        (Some(_), None) => unreachable!("checked above"),
    };
    let _ = fs::remove_file(base.join("rotation-cooldown.json"));
    Ok(promoted_port)
}

pub(crate) fn swap_live_tunnel_route(
    gateway: &Gateway,
    managed: &mut ManagedTunnelState,
    candidate: ManagedTunnel,
) -> u16 {
    let port = candidate.port();
    gateway.set_upstream(socks_upstream(port));
    gateway.drain_old(1_000);
    if let Some(previous) = managed.active.replace(candidate) {
        managed.retire(previous, Instant::now());
    }
    port
}

pub(crate) fn take_wireproxy_tunnels(state: &mut ManagedTunnelState) -> Vec<ManagedTunnel> {
    let mut stopped = Vec::new();
    if matches!(state.active, Some(ManagedTunnel::Wireproxy(_)))
        && let Some(active) = state.active.take()
    {
        stopped.push(active);
    }
    let mut keep = Vec::with_capacity(state.retired.len());
    for entry in state.retired.drain(..) {
        if matches!(entry.process, ManagedTunnel::Wireproxy(_)) {
            stopped.push(entry.process);
        } else {
            keep.push(entry);
        }
    }
    state.retired = keep;
    stopped
}

pub(crate) fn stop_active_wireproxy_tunnels(managed: &Arc<Mutex<ManagedTunnelState>>) {
    let stopped = managed
        .lock()
        .map(|mut guard| take_wireproxy_tunnels(&mut guard))
        .unwrap_or_default();
    drop(stopped);
}

pub(crate) fn swap_live_wireproxy_route(
    gateway: &Gateway,
    managed: &mut ManagedTunnelState,
    candidate: ManagedWireproxy,
    single_session: bool,
) -> (u16, Vec<ManagedTunnel>) {
    if single_session {
        let port = candidate.port;
        let stopped = take_wireproxy_tunnels(managed);
        gateway.set_upstream(socks_upstream(port));
        gateway.drain_old(1_000);
        if let Some(previous) = managed.active.replace(ManagedTunnel::Wireproxy(candidate)) {
            managed.retire(previous, Instant::now());
        }
        (port, stopped)
    } else {
        (
            swap_live_tunnel_route(gateway, managed, ManagedTunnel::Wireproxy(candidate)),
            Vec::new(),
        )
    }
}

pub(crate) fn retire_active_tunnel(managed: &Arc<Mutex<ManagedTunnelState>>) {
    if let Ok(mut guard) = managed.lock()
        && let Some(previous) = guard.active.take()
    {
        guard.retire(previous, Instant::now());
    }
}

pub(crate) fn swap_live_usque_route(
    gateway: &Gateway,
    managed: &mut ManagedTunnelState,
    candidate: ManagedUsque,
) -> u16 {
    swap_live_tunnel_route(gateway, managed, ManagedTunnel::Usque(candidate))
}

pub(crate) fn usque_reconnect_eligible(
    old_bucket: &str,
    new_bucket: &str,
    warp: &str,
    cooling: bool,
    usage: Usage,
) -> bool {
    old_bucket != new_bucket && warp_active(warp) && !cooling && usage == Usage::Works
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
