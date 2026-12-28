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
        "content_filter",
        "content filter",
        "content-filter",
        "content_policy",
        "content policy",
        "content-policy",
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
pub(crate) struct ProbeReport {
    pub(crate) usage: Usage,
    pub(crate) fallback_model: String,
    pub(crate) trace_v4: Option<TraceInfo>,
    pub(crate) trace_v6: Option<TraceInfo>,
}

pub(crate) fn run_probe_report(base: &Path, config: &Config) -> Result<ProbeReport, String> {
    let _usque = if config.routing && config.backend == Backend::Usque {
        let path = usque_config_path(config);
        Some(start_usque(&path, free_loopback_port()?)?)
    } else {
        None
    };
    let gateway = if config.routing {
        match _usque.as_ref() {
            Some(process) => new_gateway_with_upstream(config, Some(usque_upstream(process.port)))?,
            None => new_gateway(config)?,
        }
    } else {
        None
    };
    let proxy = local_proxy(gateway.as_ref());
    let (usage, fallback_model) = run_probe_with_proxy(base, config, proxy.clone())?;
    let (trace_v4, trace_v6) = trace_families_using_proxy(proxy.clone(), FAMILY_TRACE_BUDGET);
    record_usage_with_proxy(base, proxy, usage)?;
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
    record_usage_with_proxy(base, proxy, usage)?;
    Ok(ProbeReport {
        usage,
        fallback_model,
        trace_v4,
        trace_v6,
    })
}

pub(crate) fn run_probe_via_live_gateway(
    base: &Path,
    config: &Config,
    gateway: &Arc<Gateway>,
) -> Result<(Usage, String), String> {
    run_probe_with_proxy_mode(base, config, local_proxy(Some(gateway)), true)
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
        let process = run_timed_output(&mut command, PROBE_TIMEOUT).unwrap_or_default();
        if is_missing_model_output(&process.text) {
            return Ok((Usage::Unverified, true));
        }
        let usage = if process.timed_out {
            Usage::Unverified
        } else {
            classify(process.status_ok, &process.text)
        };
        let index = usage_index(usage);
        counts[index] += 1;
        if usage != Usage::Unverified && counts[index] >= 2 {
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
    let mut child = cmd
        .spawn()
        .map_err(|error| format!("could not start OpenCode process: {error}"))?;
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
    let started = Instant::now();
    let (status, timed_out) = loop {
        match child.try_wait().map_err(|error| error.to_string())? {
            Some(status) => break (Some(status), false),
            None if started.elapsed() >= timeout => {
                let _ = child.kill();
                let status = child.wait().ok();
                break (status, true);
            }
            None => thread::sleep(Duration::from_millis(50)),
        }
    };
    let mut text = String::new();
    if let Some(thread) = out_thread
        && let Ok(bytes) = thread.join()
    {
        text.push_str(&String::from_utf8_lossy(&bytes));
    }
    if let Some(thread) = err_thread
        && let Ok(bytes) = thread.join()
    {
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
