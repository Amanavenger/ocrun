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
pub(crate) fn rotate_proxy_pool(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
) -> Result<bool, String> {
    let pool = ProxyPool::parse(&config.proxy_pool)?;
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let active = config.proxy_active.clone();
    let now = now_ms();
    let mut old_bucket = None;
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
            old_bucket = Some(bucket.clone());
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
        if (force_rotation && old_bucket.as_deref() == Some(first.as_str()))
            || ledger.bucket_cooling_reason(&first, now).is_some()
        {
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
