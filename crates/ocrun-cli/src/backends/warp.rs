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
pub(crate) fn restore_warp_route(config: &Config, timeout: Duration) -> Result<(), String> {
    ensure_warp_proxy_mode(config)?;
    warp_checked(&["--accept-tos", "--no-ansi", "connect"])?;
    wait_warp_verified(config, None, timeout).map(|_| ())
}

pub(crate) fn rotate_warp(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
) -> Result<bool, String> {
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let (initial_usage, current_trace) = run_probe(base, config, None)?;
    if initial_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; WARP rotation stopped".into(),
        );
    }
    let mut previous_ip = current_trace.as_ref().map(|info| info.ip.clone());
    let mut visited = HashSet::new();
    if let Some(trace) = current_trace
        && let Some(bucket) = bucket_key(&trace.ip)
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
    if initial_usage == Usage::Works && !force_rotation {
        return Ok(false);
    }
    if force_rotation && previous_ip.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
    let now = now_ms();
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
            thread::sleep(remaining_budget(Duration::from_secs(if attempt == 1 {
                4
            } else {
                8
            }))?);
        }
        remaining_budget(PROBE_TIMEOUT)?;
        let _ = warp_checked(&["--accept-tos", "--no-ansi", "disconnect"]);
        if let Err(err) = warp_command_output(&["--accept-tos", "--no-ansi", "registration", "new"])
            .and_then(|output| check_registration(base, "WARP", &output))
        {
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
        if let Err(err) =
            wait_warp_verified(config, previous_ip.as_deref(), Duration::from_secs(30))
        {
            last_error = err;
            continue;
        }
        let (stable, gateway) = match verify_stable_exit(config, STABLE_TRACE_BUDGET) {
            Ok((stable, gateway)) if warp_active(&stable.warp) => (stable, gateway),
            Ok((stable, _)) => {
                last_error = format!("Cloudflare trace reported warp={}", stable.warp);
                continue;
            }
            Err(err) => {
                last_error = err.to_string();
                continue;
            }
        };
        let (ip, warp, bucket) = (stable.ip, stable.warp, stable.bucket);
        previous_ip = Some(ip.clone());
        if !visited.insert(bucket.clone())
            || ledger.bucket_cooling_reason(&bucket, now_ms()).is_some()
        {
            continue;
        }
        let usage = probe_candidate(base, config, &gateway)?;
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
pub(crate) fn routing(base: &Path, config: &mut Config, mode: RoutingMode) -> Result<(), String> {
    let old_flags = config.warp_trusted_flags;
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
                let _ = warp_checked(&["--accept-tos", "--no-ansi", "disconnect"]);
                restore_trusted_warp(config.warp_trusted_flags);
                config.warp_trusted_flags = 0;
            }
        }
    }
    update_config(base, |saved| {
        if !config_path(base).try_exists().map_err(|e| e.to_string())? {
            saved.backend = config.backend;
        } else if saved.backend != config.backend {
            return Err("backend changed during routing update; retry".into());
        }
        saved.routing = config.routing;
        if config.backend == Backend::Warp {
            saved.warp_trusted_flags &= !(old_flags & !config.warp_trusted_flags);
            saved.warp_trusted_flags |= config.warp_trusted_flags & !old_flags;
        }
        Ok(())
    })?;
    swap_live_route(base, config, None)
}

pub(crate) const TRUSTED_ETHERNET: u8 = 1;
pub(crate) const TRUSTED_WIFI: u8 = 2;
pub(crate) fn resolve_warp_cli() -> Result<PathBuf, String> {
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
fn warp_command_output(args: &[&str]) -> Result<CapturedProcess, String> {
    let cli = resolve_warp_cli()?;
    run_timed_output(
        Command::new(cli)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(if args.last() == Some(&"settings") {
                Stdio::null()
            } else {
                Stdio::piped()
            }),
        Duration::from_secs(15),
    )
    .map_err(|e| format!("could not run WARP CLI: {e}"))
}
pub(crate) fn warp_checked(args: &[&str]) -> Result<(), String> {
    let output = warp_command_output(args)?;
    if output.timed_out {
        Err("WARP CLI command timed out".into())
    } else if output.status_ok {
        Ok(())
    } else {
        Err("WARP CLI command failed".into())
    }
}
pub(crate) fn ensure_warp_proxy_mode(config: &Config) -> Result<(), String> {
    let port = warp_port(config).to_string();
    let apply = || {
        warp_checked(&["--accept-tos", "--no-ansi", "mode", "proxy"])?;
        warp_checked(&["--accept-tos", "--no-ansi", "proxy", "port", &port])
    };
    match apply() {
        Ok(()) => Ok(()),
        Err(_) => {
            thread::sleep(remaining_budget(Duration::from_millis(1200))?);
            apply()
        }
    }
}
pub(crate) fn warp_settings() -> Option<Value> {
    let output = warp_command_output(&["--accept-tos", "--no-ansi", "-j", "settings"]).ok()?;
    serde_json::from_str(&output.text).ok()
}

pub(crate) fn unblock_trusted_warp() -> Result<u8, String> {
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
        if warp_checked(&args).is_ok() {
            changed |= flag;
        }
    }
    Ok(changed)
}
pub(crate) fn restore_trusted_warp(mask: u8) {
    for (name, flag) in [("ethernet", TRUSTED_ETHERNET), ("wifi", TRUSTED_WIFI)] {
        if mask & flag != 0 {
            let _ = warp_checked(&["--accept-tos", "--no-ansi", "trusted", name, "enable"]);
        }
    }
}

pub(crate) fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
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
pub(crate) fn repair_warp(base: &Path) -> Result<(), String> {
    const SERVICE: &str = "system/com.cloudflare.1dot1dot1dot1.macos.warp.daemon";
    let kick = Command::new("sudo")
        .args(["launchctl", "kickstart", "-k", SERVICE])
        .status();
    if !kick.is_ok_and(|s| s.success()) {
        let plist = "/Library/LaunchDaemons/com.cloudflare.1dot1dot1dot1.macos.warp.daemon.plist";
        run_checked("sudo", &["launchctl", "bootout", "system", plist])?;
        run_checked("sudo", &["launchctl", "bootstrap", "system", plist])?;
    }
    let flags = unblock_trusted_warp()?;
    let config = update_config(base, |config| {
        config.backend = Backend::Warp;
        config.warp_trusted_flags |= flags;
        config.routing = true;
        Ok(config.clone())
    })?;
    ensure_warp_proxy_mode(&config)?;
    warp_checked(&["--accept-tos", "--no-ansi", "connect"])?;
    let (ip, warp) = wait_warp_verified(&config, None, Duration::from_secs(20))?;
    println!("WARP daemon repaired and route verified: {ip} warp={warp}");
    Ok(())
}
