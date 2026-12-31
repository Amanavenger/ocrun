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
        "region restricted",
        "region is not supported",
        "unsupported client",
        "client version",
        "update opencode",
        "upgrade opencode",
        "upgrade to a paid",
        "paid plan required",
        "subscription required",
        "account suspended",
        "account disabled",
        "account is suspended",
        "account is disabled",
        "account has been disabled",
        "account has been suspended",
        "account blocked",
        "account is blocked",
        "account restricted",
        "account deactivated",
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
        "content_filter",
        "content filter",
        "content-filter",
        "content_policy",
        "content policy",
        "content-policy",
        "policy violation",
        "policy_violation",
        "blocked by policy",
        "content management policy",
        "content moderation",
        "content_moderation",
        "safety filter",
        "safety_filter",
        "safety-filter",
        "safety policy",
        "safety_policy",
        "safety system",
        "safety settings",
        "safety refusal",
        "blocked by safety",
        "moderation_blocked",
        "moderation block",
        "moderation policy",
        "violates our content",
        "violates our safety",
        "violates our usage policy",
        "harmful content",
        "prohibited content",
        "unsafe content",
        "inappropriate content",
        "prompt was flagged",
        "flagged as unsafe",
        "responsible ai",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return Usage::NonIpRefusal;
    }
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
        "ipblocked",
        "ip_blocked",
        "ip blocked",
        "ip address is blocked",
        "ip address has been blocked",
        "ip is blocked",
        "ip has been blocked",
        "ip address is banned",
        "ip banned",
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
pub(crate) fn probe_policy_allows_accounting(config: &Config) -> bool {
    let rules = ocrun_egress::bypass::BypassList::from_normalized(config.direct_bypass.clone());
    if !config.probe_model.starts_with("opencode/") {
        return config.route_scope == RouteScope::All && rules.is_empty();
    }
    !rules.matches_host("www.cloudflare.com")
        && !rules.matches_host("opencode.ai")
        && !rules.patterns().iter().any(|p| p.ends_with(".opencode.ai"))
}

pub(crate) fn probe_routed(config: &Config, gateway: &Gateway) -> bool {
    config.routing
        && probe_policy_allows_accounting(config)
        && gateway.routes_via_upstream("www.cloudflare.com")
        && gateway.routes_via_upstream("opencode.ai")
        && !gateway
            .direct_bypass()
            .iter()
            .any(|p| p.ends_with(".opencode.ai"))
}

pub(crate) fn run_probe(
    base: &Path,
    config: &Config,
    live: Option<&Arc<Gateway>>,
) -> Result<(Usage, Option<TraceInfo>), String> {
    remaining_budget(PROBE_TIMEOUT)?;
    let tunnel;
    let offline;
    let gateway = match live {
        Some(gateway) => gateway,
        None => {
            tunnel = start_ephemeral_tunnel_at(base, config)?;
            let upstream = tunnel.as_ref().map(|p| socks_upstream(p.port()));
            offline =
                new_gateway_with_upstream(config, upstream)?.ok_or("probe gateway unavailable")?;
            &offline
        }
    };
    let usage =
        run_probe_with_proxy_mode(base, config, local_proxy(Some(gateway)), live.is_some())?.0;
    let trace = if usage != Usage::NonIpRefusal && probe_routed(config, gateway) {
        trace_gateway_info(Some(gateway), STABLE_TRACE_BUDGET).ok()
    } else {
        None
    };
    remaining_budget(PROBE_TIMEOUT)?;
    Ok((usage, trace))
}
pub(crate) struct ProbeReport {
    pub(crate) usage: Usage,
    pub(crate) fallback_model: String,
    pub(crate) trace_v4: Option<TraceInfo>,
    pub(crate) trace_v6: Option<TraceInfo>,
}

pub(crate) fn run_probe_report(base: &Path, config: &Config) -> Result<ProbeReport, String> {
    let tunnel = start_ephemeral_tunnel_at(base, config)?;
    let gateway = if config.routing {
        new_gateway_with_upstream(config, tunnel.as_ref().map(|p| socks_upstream(p.port())))?
    } else {
        None
    };
    let proxy = local_proxy(gateway.as_ref());
    let (usage, fallback_model) = run_probe_with_proxy(base, config, proxy.clone())?;
    let (trace_v4, trace_v6) = trace_families_using_proxy(proxy.clone(), FAMILY_TRACE_BUDGET);
    if gateway.as_ref().is_some_and(|g| probe_routed(config, g)) {
        record_usage_with_proxy(base, proxy, usage)?;
    }
    Ok(ProbeReport {
        usage,
        fallback_model,
        trace_v4,
        trace_v6,
    })
}

pub(crate) fn run_probe_report_via_live_gateway(
    base: &Path,
    config: &Config,
    gateway: &Arc<Gateway>,
) -> Result<ProbeReport, String> {
    let proxy = local_proxy(Some(gateway));
    let (usage, fallback_model) = run_probe_with_proxy_mode(base, config, proxy.clone(), true)?;
    let (trace_v4, trace_v6) = trace_families_using_proxy(proxy.clone(), FAMILY_TRACE_BUDGET);
    if probe_routed(config, gateway) {
        record_usage_with_proxy(base, proxy, usage)?;
    }
    Ok(ProbeReport {
        usage,
        fallback_model,
        trace_v4,
        trace_v6,
    })
}

pub(crate) fn probe_candidate(
    base: &Path,
    config: &Config,
    gateway: &Arc<Gateway>,
) -> Result<Usage, String> {
    gateway.set_opencode_only(config.route_scope == RouteScope::OpencodeOnly);
    gateway.set_direct_bypass(config.direct_bypass.clone());
    if !probe_routed(config, gateway) {
        return Err("cannot attribute a direct or bypassed probe to a tunnel".into());
    }
    let (usage, _) = run_probe_with_proxy(base, config, local_proxy(Some(gateway)))?;
    remaining_budget(PROBE_TIMEOUT)?;
    Ok(usage)
}
pub(crate) fn run_probe_with_proxy(
    base: &Path,
    config: &Config,
    proxy: Option<String>,
) -> Result<(Usage, String), String> {
    run_probe_with_proxy_mode(base, config, proxy, false)
}

fn run_probe_with_proxy_mode(
    base: &Path,
    config: &Config,
    proxy: Option<String>,
    preserve_running_service: bool,
) -> Result<(Usage, String), String> {
    remaining_budget(PROBE_TIMEOUT)?;
    let binary = probe_binary()?;
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("ocrun-probe-{}-{seq}", std::process::id()));
    fs::create_dir_all(&root)
        .map_err(|error| format!("could not create probe profile: {error}"))?;
    let _cleanup = TempCleanup(root.clone());

    let (mut usage, missing_model) =
        run_probe_model(&binary, &root, &config.probe_model, proxy.clone())?;
    let mut fallback_model = String::new();
    if missing_model {
        let catalog = catalog_models(
            base,
            "opencode",
            false,
            proxy.as_deref(),
            preserve_running_service,
        )?;
        let catalog = overlay_config_models(base, "opencode", catalog)?;
        let Some(fallback) = select_fallback_model(&catalog, &config.probe_model) else {
            return Ok((Usage::Unverified, String::new()));
        };
        fallback_model = fallback.id.clone();
        (usage, _) = run_probe_model(&binary, &root, &fallback_model, proxy)?;
    }
    Ok((usage, fallback_model))
}

fn run_probe_model(
    binary: &Path,
    root: &Path,
    model: &str,
    proxy: Option<String>,
) -> Result<(Usage, bool), String> {
    let mut counts = [0u8; 5];
    for _ in 0..3 {
        remaining_budget(PROBE_TIMEOUT)?;
        let work = root.join(ocrun_egress::pool::new_session_token());
        fs::create_dir_all(&work)
            .map_err(|error| format!("could not create probe work folder: {error}"))?;
        let mut command = Command::new(binary);
        command
            .args(["run", "--standalone", "--model"])
            .arg(model)
            .arg(PROBE_PROMPT)
            .current_dir(&work)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        engine_env(&mut command, &work)?;
        set_proxy_env(&mut command, proxy.clone());
        let process = run_timed_output(&mut command, PROBE_TIMEOUT)?;
        remaining_budget(PROBE_TIMEOUT)?;
        let usage = if process.timed_out {
            Usage::Unverified
        } else {
            classify(process.status_ok, &process.text)
        };
        let index = usage_index(usage);
        if usage == Usage::NonIpRefusal {
            return Ok((usage, false));
        }
        if !process.timed_out && is_missing_model_output(&process.text) {
            return Ok((Usage::Unverified, true));
        }
        counts[index] += 1;
        if counts[index] >= 2 {
            break;
        }
    }
    let usage = [
        Usage::Works,
        Usage::QuotaLimited,
        Usage::IpBlocked,
        Usage::NonIpRefusal,
    ]
    .into_iter()
    .find(|usage| counts[usage_index(*usage)] >= 2)
    .unwrap_or(Usage::Unverified);
    Ok((usage, false))
}

fn usage_index(usage: Usage) -> usize {
    match usage {
        Usage::Works => 0,
        Usage::QuotaLimited => 1,
        Usage::IpBlocked => 2,
        Usage::NonIpRefusal => 3,
        Usage::Unverified => 4,
    }
}

pub(crate) fn is_missing_model_output(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "model not found",
        "model_not_found",
        "modelnotfound",
        "model was not found",
        "unknown model",
        "unknownmodel",
        "model does not exist",
        "model doesn't exist",
        "no such model",
        "no model named",
        "model is unavailable",
        "model unavailable",
        "model not available",
        "model has been retired",
        "model retired",
        "invalid model id",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(crate) struct TempCleanup(PathBuf);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CapturedProcess {
    pub(crate) status_ok: bool,
    pub(crate) timed_out: bool,
    pub(crate) text: String,
}

pub(crate) fn run_timed_output(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<CapturedProcess, String> {
    let deadline = Instant::now() + remaining_budget(timeout)?;
    let mut child = cmd
        .spawn()
        .map_err(|error| format!("could not start subprocess: {error}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = stdout.map(|mut pipe| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    });
    let err_thread = stderr.map(|mut pipe| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    });
    let (status, mut timed_out) = loop {
        match child.try_wait().map_err(|error| error.to_string())? {
            Some(status) => break (Some(status), false),
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let status = child.wait().ok();
                break (status, true);
            }
            None => thread::sleep(
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
            ),
        }
    };
    let mut text = String::new();
    for reader in [out_thread, err_thread].into_iter().flatten() {
        while !reader.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        if !reader.is_finished() {
            timed_out = true;
            continue;
        }
        let Ok(bytes) = reader.join() else { continue };
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&bytes));
    }
    Ok(CapturedProcess {
        status_ok: status.is_some_and(|status| status.success()),
        timed_out,
        text,
    })
}
pub(crate) fn record_usage_with_proxy(
    base: &Path,
    proxy: Option<String>,
    usage: Usage,
) -> Result<(), String> {
    let Ok(info) = trace_url_using_proxy(TRACE_URL, proxy, Duration::from_secs(15), 3) else {
        return Ok(());
    };
    let Some(bucket) = bucket_key(&info.ip) else {
        return Ok(());
    };
    record_bucket_usage(base, &bucket, usage)
}
