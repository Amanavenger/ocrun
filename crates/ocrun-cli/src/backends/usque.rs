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

pub(crate) struct ManagedUsque {
    pub(crate) child: Child,
    pub(crate) port: u16,
}
impl Drop for ManagedUsque {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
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
pub(crate) fn rotate_usque(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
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
    if current_usage == Usage::Works && !force_rotation {
        return Ok(false);
    }
    let current_trace = match live {
        Some(gateway) => trace_gateway(Some(gateway), Duration::from_secs(15)).ok(),
        None => trace_report(config).ok(),
    };
    let mut previous_ip = current_trace.as_ref().map(|(ip, _)| ip.clone());
    let old_bucket = current_trace.as_ref().and_then(|(ip, _)| bucket_key(ip));
    if force_rotation && old_bucket.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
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
    let target_config = usque_config_path(config);
    let target_parent = target_config
        .parent()
        .ok_or("usque config path has no parent directory")?;
    fs::create_dir_all(target_parent)
        .map_err(|e| format!("could not create usque config directory: {e}"))?;
    set_private_dir(target_parent);
    let mut last_error =
        "usque could not find a verified free-usage exit after three registrations".to_owned();

    if target_config.exists()
        && let (Some(gateway), Some(owner), Some(old_bucket)) =
            (live, managed, old_bucket.as_deref())
    {
        match start_usque(&target_config, free_loopback_port()?) {
            Ok(candidate) => {
                let upstream = usque_upstream(candidate.port);
                match trace_with_upstream(&upstream, Duration::from_secs(12)) {
                    Ok((ip, warp)) if warp_active(&warp) => {
                        if let Some(bucket) = bucket_key(&ip) {
                            if bucket != old_bucket
                                && ledger.bucket_cooling_reason(&bucket, now_ms()).is_none()
                            {
                                let mut trial = config.clone();
                                trial.usque_port = candidate.port;
                                let mut probe_error = None;
                                let usage = match run_probe_with_upstream(
                                    base,
                                    &trial,
                                    Some(upstream.clone()),
                                ) {
                                    Ok((usage, _)) => usage,
                                    Err(error) => {
                                        probe_error = Some(error);
                                        Usage::Unverified
                                    }
                                };
                                if usage == Usage::NonIpRefusal {
                                    return Err("the provider refused free usage for a non-IP reason; usque rotation stopped".into());
                                }
                                let eligible = usque_reconnect_eligible(
                                    old_bucket, &bucket, &warp, false, usage,
                                );
                                match usage {
                                    Usage::Works => ledger.mark_works(&bucket, now_ms()),
                                    Usage::QuotaLimited => ledger.mark_quota(&bucket, now_ms()),
                                    Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now_ms()),
                                    Usage::NonIpRefusal => unreachable!(),
                                    Usage::Unverified => ledger.mark_seen(&bucket, now_ms()),
                                }
                                ledger.save(&ledger_path)?;
                                if eligible {
                                    let mut children = owner
                                        .lock()
                                        .map_err(|_| "usque process lock is poisoned")?;
                                    let new_port =
                                        swap_live_usque_route(gateway, &mut children, candidate);
                                    config.usque_port = new_port;
                                    return Ok(true);
                                }
                                last_error = probe_error.unwrap_or_else(|| {
                                    format!(
                                        "reconnected usque exit {ip} failed rotation verification ({})",
                                        usage.label()
                                    )
                                });
                            } else if bucket == old_bucket {
                                last_error =
                                    "usque reconnect returned the current IP bucket".into();
                            } else {
                                last_error = "usque reconnect returned a cooling IP bucket".into();
                            }
                        } else {
                            last_error = "Cloudflare trace returned an invalid IP bucket".into();
                        }
                    }
                    Ok((_, warp)) => {
                        last_error = format!("Cloudflare trace reported warp={warp}");
                    }
                    Err(error) => last_error = error,
                }
            }
            Err(error) => last_error = error,
        }
    }

    let now = now_ms();
    if let Some(until) = read_cooldown(base).filter(|until| *until > now) {
        return Err(format!(
            "usque rotation is cooling down until {}",
            local_datetime(until)
        ));
    }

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
        if (force_rotation && old_bucket.as_deref() == Some(bucket.as_str()))
            || !visited.insert(bucket.clone())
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

pub(crate) struct TempFileCleanup(PathBuf);
pub(crate) fn swap_live_usque_route(
    gateway: &Gateway,
    managed: &mut Option<ManagedUsque>,
    candidate: ManagedUsque,
) -> u16 {
    let port = candidate.port;
    gateway.set_upstream(usque_upstream(port));
    gateway.drain_old(1_000);
    *managed = Some(candidate);
    port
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
