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
pub(crate) fn cool_candidate_for_stability_error(
    ledger: &mut Ledger,
    candidate_id: &str,
    now: i64,
    error: &StableExitError,
) {
    match error {
        StableExitError::UnstableBucket { .. } => {
            ledger.cool_candidate(candidate_id, now, CANDIDATE_MAX_COOLDOWN_MS);
        }
        StableExitError::TraceFailed(_) | StableExitError::InvalidIp(_) => {
            ledger.mark_candidate_failure(candidate_id, now);
        }
    }
}

pub(crate) fn rotate_proxy_pool(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
) -> Result<bool, String> {
    rotate_proxy_pool_with(base, config, force_rotation, verify_stable_exit)
}

fn rotate_proxy_pool_with(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
    mut verify: impl FnMut(&Config, Duration) -> Result<(StableExit, Arc<Gateway>), StableExitError>,
) -> Result<bool, String> {
    let pool = ProxyPool::parse(&config.proxy_pool)?;
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let active = config.proxy_active.clone();
    let mut old_bucket = None;
    if !active.is_empty() {
        let mut current = config.clone();
        current.routing = true;
        let (usage, trace) = run_probe(base, &current, None)?;
        if usage == Usage::NonIpRefusal {
            return Err(
                "the provider refused free usage for a non-IP reason; rotation stopped".into(),
            );
        }
        if let Some(trace) = trace
            && let Some(bucket) = bucket_key(&trace.ip)
        {
            old_bucket = Some(bucket.clone());
            let now = now_ms();
            match usage {
                Usage::Works => ledger.mark_works(&bucket, now),
                Usage::QuotaLimited => ledger.mark_quota(&bucket, now),
                Usage::IpBlocked => ledger.mark_ip_blocked(&bucket, now),
                Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(&bucket, now),
            }
        }
        if usage == Usage::Works && !force_rotation {
            ledger.mark_candidate_ok(&candidate_key(&active));
            ledger.save(&ledger_path)?;
            return Ok(false);
        }
    }
    if force_rotation && old_bucket.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
    let mut selected = None;
    let mut non_ip_refusal = false;
    let mut ledger_error = None;
    pool.next_candidates(&active, |candidate| {
        if remaining_budget(PROBE_TIMEOUT).is_err() {
            return true;
        }
        let key = candidate_key(&candidate);
        if ledger.candidate_cooling(&key, now_ms()) {
            return false;
        }
        let mut trial = config.clone();
        trial.proxy_active = candidate.clone();
        trial.routing = true;
        let (stable, gateway) = match verify(&trial, STABLE_TRACE_BUDGET) {
            Ok(stable) => stable,
            Err(error) => {
                cool_candidate_for_stability_error(&mut ledger, &key, now_ms(), &error);
                if let Err(err) = ledger.save(&ledger_path) {
                    ledger_error = Some(err);
                    return true;
                }
                return false;
            }
        };
        let first = stable.bucket;
        if (force_rotation && old_bucket.as_deref() == Some(first.as_str()))
            || ledger.bucket_cooling_reason(&first, now_ms()).is_some()
        {
            return false;
        }
        let result = probe_candidate(base, &trial, &gateway).unwrap_or(Usage::Unverified);
        if remaining_budget(PROBE_TIMEOUT).is_err() {
            return true;
        }
        let now = now_ms();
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
    remaining_budget(PROBE_TIMEOUT)?;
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

#[test]
fn slow_verification_dates_failures_at_completion_and_rechecks_next_candidate() {
    let base = std::env::temp_dir().join(format!("ocrun-pool-clock-{}", std::process::id()));
    let path = base.join("egress-ledger.json");
    let first = "http://first.test:8080";
    let second = "http://second.test:8080";
    let mut config = Config {
        proxy_pool: format!("{first}\n{second}"),
        ..Config::default()
    };
    let mut ledger = Ledger::default();
    ledger.cool_candidate(&candidate_key(second), now_ms(), 25);
    ledger.save(&path).unwrap();
    let mut failures = Vec::new();
    let result = rotate_proxy_pool_with(&base, &mut config, false, |trial, _| {
        thread::sleep(Duration::from_millis(35));
        failures.push((candidate_key(&trial.proxy_active), now_ms()));
        Err(StableExitError::TraceFailed("mock timeout".into()))
    });
    assert!(result.is_err());
    assert_eq!(failures.len(), 2);
    let ledger = Ledger::load(&path);
    for (key, finished) in failures {
        assert!(ledger.candidates[&key].last_failure_ms >= finished);
    }
    fs::remove_dir_all(base).unwrap();
}
