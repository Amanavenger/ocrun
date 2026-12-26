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
pub(crate) const PROBE_PROMPT: &str = "Reply with exactly WC_OK and nothing else.";
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(45);
impl Usage {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Works => "Works",
            Self::QuotaLimited => "QuotaLimited",
            Self::IpBlocked => "IpBlocked",
            Self::NonIpRefusal => "NonIpRefusal",
            Self::Unverified => "Unverified",
        }
    }
    pub(crate) fn exit_code(self) -> i32 {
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
pub(crate) enum Usage {
    Works,
    QuotaLimited,
    IpBlocked,
    NonIpRefusal,
    Unverified,
}
pub(crate) fn classify(status_ok: bool, text: &str) -> Usage {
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
pub(crate) fn probe_binary() -> Result<PathBuf, String> {
    resolve_opencode()
}
pub(crate) fn run_probe(base: &Path, config: &Config) -> Result<(Usage, String), String> {
    if config.routing && config.backend == Backend::Usque {
        let path = usque_config_path(config);
        let process = start_usque(&path, free_loopback_port()?)?;
        return run_probe_with_upstream(base, config, Some(usque_upstream(process.port)));
    }
    run_probe_with_upstream(base, config, None)
}
pub(crate) fn run_probe_with_upstream(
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
pub(crate) fn run_probe_via_live_gateway(
    base: &Path,
    config: &Config,
    gateway: &Arc<Gateway>,
) -> Result<(Usage, String), String> {
    run_probe_with_proxy(base, config, local_proxy(Some(gateway)))
}
pub(crate) fn run_probe_with_proxy(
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

pub(crate) struct TempCleanup(PathBuf);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn run_timed(cmd: &mut Command, timeout: Duration) -> Result<Usage, String> {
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
pub(crate) fn record_usage(base: &Path, config: &Config, usage: Usage) -> Result<(), String> {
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
