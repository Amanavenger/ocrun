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
pub(crate) fn rotate_tor(
    base: &Path,
    config: &Config,
    force_rotation: bool,
) -> Result<bool, String> {
    let (current_usage, current_trace) = run_probe(base, config, None)?;
    if current_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; Tor rotation stopped".into(),
        );
    }
    let mut previous_ip = current_trace.as_ref().map(|info| info.ip.clone());
    let mut visited = HashSet::new();
    if let Some(trace) = current_trace
        && let Some(bucket) = bucket_key(&trace.ip)
    {
        visited.insert(bucket.clone());
        record_bucket_usage(base, &bucket, current_usage)?;
    }
    if current_usage == Usage::Works && !force_rotation {
        return Ok(false);
    }
    if force_rotation && previous_ip.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
    let mut last_newnym: Option<Instant> = None;
    for _attempt in 0..3 {
        if let Some(last) = last_newnym {
            let elapsed = last.elapsed();
            if elapsed < Duration::from_secs(10) {
                thread::sleep(remaining_budget(Duration::from_secs(10) - elapsed)?);
            }
        }
        let deadline = Instant::now() + remaining_budget(USQUE_ROTATION_BUDGET)?;
        ocrun_egress::tor::newnym_until(config.tor_port, &config.tor_password, deadline)?;
        last_newnym = Some(Instant::now());
        thread::sleep(remaining_budget(Duration::from_millis(1500))?);
        let deadline = Instant::now() + remaining_budget(Duration::from_secs(24))?;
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
        if changed_exit.is_none() {
            continue;
        }
        let Ok((stable, gateway)) = verify_stable_exit(config, STABLE_TRACE_BUDGET) else {
            continue;
        };
        let (ip, bucket) = (stable.ip, stable.bucket);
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
        let usage = probe_candidate(base, config, &gateway)?;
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
