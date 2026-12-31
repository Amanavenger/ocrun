#![allow(unused_imports)]
use crate::*;
use clap::{Args, Parser, Subcommand, ValueEnum};
use net_trust::{agent_config_for, build_agent, with_external_buffers};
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
pub(crate) const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
pub(crate) const TRACE_URL_V4: &str = "https://1.1.1.1/cdn-cgi/trace";
pub(crate) const TRACE_URL_V6: &str = "https://[2606:4700:4700::1111]/cdn-cgi/trace";
pub(crate) const FAMILY_TRACE_BUDGET: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct TraceInfo {
    pub(crate) ip: String,
    pub(crate) warp: String,
    pub(crate) colo: Option<String>,
}

pub(crate) fn parse_trace_info(text: &str) -> Result<TraceInfo, String> {
    let ip = text
        .lines()
        .find_map(|line| line.strip_prefix("ip=").map(str::to_owned))
        .ok_or_else(|| "Cloudflare trace did not return an IP".to_owned())?;
    let warp = text
        .lines()
        .find_map(|line| line.strip_prefix("warp=").map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    let colo = text
        .lines()
        .find_map(|line| line.strip_prefix("colo="))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("Cloudflare trace returned an invalid IP".into());
    }
    Ok(TraceInfo { ip, warp, colo })
}

pub(crate) fn trace_gateway(
    gateway: Option<&Arc<Gateway>>,
    budget: Duration,
) -> Result<(String, String), String> {
    trace_gateway_info(gateway, budget).map(|info| (info.ip, info.warp))
}

pub(crate) fn trace_gateway_info(
    gateway: Option<&Arc<Gateway>>,
    budget: Duration,
) -> Result<TraceInfo, String> {
    trace_url_using_proxy(TRACE_URL, local_proxy(gateway), budget, 3)
}

#[cfg(test)]
pub(crate) fn trace_gateway_using_proxy(
    proxy: Option<String>,
    budget: Duration,
) -> Result<(String, String), String> {
    trace_url_using_proxy(TRACE_URL, proxy, budget, 3).map(|info| (info.ip, info.warp))
}

pub(crate) fn trace_url_using_proxy(
    url: &str,
    proxy: Option<String>,
    budget: Duration,
    attempts: usize,
) -> Result<TraceInfo, String> {
    let deadline = Instant::now() + remaining_budget(budget.min(Duration::from_secs(15)))?;
    let mut last_error = "Cloudflare trace request failed".to_owned();
    let max_attempts = attempts.max(1);
    for attempt in 0..max_attempts {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let mut builder =
            with_external_buffers(agent_config_for(url)).timeout_global(Some(remaining));
        if let Some(proxy_url) = proxy.as_deref() {
            let proxy = ureq::Proxy::new(proxy_url)
                .map_err(|_| "invalid HTTP gateway proxy for Cloudflare trace".to_owned())?;
            builder = builder.proxy(Some(proxy));
        }
        let agent = build_agent(builder.build());
        match agent.get(url).call() {
            Ok(mut response) => match response.body_mut().read_to_string() {
                Ok(body) => match parse_trace_info(&body) {
                    Ok(trace) => {
                        remaining_budget(budget)?;
                        return Ok(trace);
                    }
                    Err(error) => last_error = error,
                },
                Err(_) => last_error = "could not read Cloudflare trace response".into(),
            },
            Err(_) => last_error = "Cloudflare trace request failed".into(),
        }
        if attempt + 1 < max_attempts {
            let pause = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
    }
    remaining_budget(budget)?;
    Err(last_error)
}

/// Best-effort concurrent IPv4 and IPv6 Cloudflare trace using a single short timeout.
/// Never fails or retries so callers can surface dual-family diagnostics without blocking.
pub(crate) fn trace_families_using_proxy(
    proxy: Option<String>,
    budget: Duration,
) -> (Option<TraceInfo>, Option<TraceInfo>) {
    let proxy_v4 = proxy.clone();
    let v4 = thread::spawn(move || trace_url_using_proxy(TRACE_URL_V4, proxy_v4, budget, 1).ok());
    let v6 = thread::spawn(move || trace_url_using_proxy(TRACE_URL_V6, proxy, budget, 1).ok());
    (v4.join().ok().flatten(), v6.join().ok().flatten())
}

#[cfg(test)]
pub(crate) fn trace_status_info(
    config: &Config,
    live_proxy: Option<String>,
) -> (Option<TraceInfo>, Option<TraceInfo>, Option<TraceInfo>) {
    let base = base_dir().unwrap_or_default();
    trace_status_info_at(&base, config, live_proxy)
}

pub(crate) fn trace_status_info_at(
    base: &Path,
    config: &Config,
    live_proxy: Option<String>,
) -> (Option<TraceInfo>, Option<TraceInfo>, Option<TraceInfo>) {
    if let Some(proxy) = live_proxy {
        let primary =
            trace_url_using_proxy(TRACE_URL, Some(proxy.clone()), Duration::from_secs(15), 3).ok();
        let (v4, v6) = trace_families_using_proxy(Some(proxy), FAMILY_TRACE_BUDGET);
        return (primary, v4, v6);
    }
    let Ok(_tunnel) = start_ephemeral_tunnel_at(base, config) else {
        return (None, None, None);
    };
    let gateway = if config.routing {
        let result = match _tunnel.as_ref() {
            Some(process) => {
                new_gateway_with_upstream(config, Some(socks_upstream(process.port())))
            }
            None => new_gateway(config),
        };
        let Ok(gateway) = result else {
            return (None, None, None);
        };
        gateway
    } else {
        None
    };
    let proxy = local_proxy(gateway.as_ref());
    if config.routing && proxy.is_none() {
        return (None, None, None);
    }
    let primary = trace_url_using_proxy(TRACE_URL, proxy.clone(), Duration::from_secs(15), 3).ok();
    let (v4, v6) = trace_families_using_proxy(proxy, FAMILY_TRACE_BUDGET);
    (primary, v4, v6)
}

pub(crate) fn trace_with_upstream(
    upstream: &ProxySpec,
    budget: Duration,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + remaining_budget(budget)?;
    let gateway = Arc::new(Gateway::start()?);
    gateway.set_upstream(upstream.clone());
    trace_gateway(
        Some(&gateway),
        deadline.saturating_duration_since(Instant::now()),
    )
}

pub(crate) fn warp_active(warp: &str) -> bool {
    matches!(warp, "on" | "plus")
}

pub(crate) fn warp_upstream(port: u16) -> ProxySpec {
    let socks = ProxySpec::parse(&format!("socks5h://127.0.0.1:{port}"))
        .expect("loopback SOCKS URL is valid");
    if trace_with_upstream(&socks, Duration::from_secs(2)).is_ok_and(|(_, warp)| warp_active(&warp))
    {
        return socks;
    }
    let http =
        ProxySpec::parse(&format!("http://127.0.0.1:{port}")).expect("loopback HTTP URL is valid");
    if trace_with_upstream(&http, Duration::from_secs(2)).is_ok_and(|(_, warp)| warp_active(&warp))
    {
        return http;
    }
    socks
}
pub(crate) fn trace_report_info_with_budget(
    config: &Config,
    budget: Duration,
) -> Result<TraceInfo, String> {
    let deadline = Instant::now() + remaining_budget(budget)?;
    if let Some(process) = start_ephemeral_tunnel(config)? {
        let gateway = new_gateway_with_upstream(config, Some(socks_upstream(process.port())))?;
        return trace_gateway_info(
            gateway.as_ref(),
            deadline.saturating_duration_since(Instant::now()),
        );
    }
    let gateway = if config.routing {
        new_gateway(config)?
    } else {
        None
    };
    trace_gateway_info(
        gateway.as_ref(),
        deadline.saturating_duration_since(Instant::now()),
    )
}
pub(crate) fn trace_report_with_budget(
    config: &Config,
    budget: Duration,
) -> Result<(String, String), String> {
    trace_report_info_with_budget(config, budget).map(|info| (info.ip, info.warp))
}
pub(crate) const STABLE_TRACE_BUDGET: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StableExit {
    pub(crate) ip: String,
    pub(crate) warp: String,
    pub(crate) bucket: String,
    pub(crate) colo: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StableExitError {
    TraceFailed(String),
    InvalidIp(String),
    UnstableBucket { first: String, second: String },
}

impl std::fmt::Display for StableExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TraceFailed(error) => f.write_str(error),
            Self::InvalidIp(_) => f.write_str("Cloudflare trace returned an invalid IP"),
            Self::UnstableBucket { first, second } => write!(
                f,
                "exit IP bucket changed between consecutive traces ({first} != {second})"
            ),
        }
    }
}

#[cfg(test)]
pub(crate) fn verify_stable_exit_with<F>(
    budget: Duration,
    mut trace: F,
) -> Result<StableExit, StableExitError>
where
    F: FnMut(Duration) -> Result<(String, String), String>,
{
    verify_stable_exit_info_with(budget, |step_budget| {
        trace(step_budget).map(|(ip, warp)| TraceInfo {
            ip,
            warp,
            colo: None,
        })
    })
}

pub(crate) fn verify_stable_exit_info_with<F>(
    budget: Duration,
    mut trace: F,
) -> Result<StableExit, StableExitError>
where
    F: FnMut(Duration) -> Result<TraceInfo, String>,
{
    let deadline =
        Instant::now() + remaining_budget(budget).map_err(StableExitError::TraceFailed)?;
    let first_remaining = deadline.saturating_duration_since(Instant::now());
    if first_remaining.is_zero() {
        return Err(StableExitError::TraceFailed(
            "Cloudflare trace budget exhausted".into(),
        ));
    }
    let first = trace(first_remaining).map_err(StableExitError::TraceFailed)?;
    let first_bucket =
        bucket_key(&first.ip).ok_or_else(|| StableExitError::InvalidIp(first.ip.clone()))?;

    let second_remaining = deadline.saturating_duration_since(Instant::now());
    if second_remaining.is_zero() {
        return Err(StableExitError::TraceFailed(
            "Cloudflare trace budget exhausted before stability check".into(),
        ));
    }
    let second = trace(second_remaining).map_err(StableExitError::TraceFailed)?;
    if Instant::now() >= deadline {
        return Err(StableExitError::TraceFailed(
            "Cloudflare trace budget exhausted".into(),
        ));
    }
    let second_bucket =
        bucket_key(&second.ip).ok_or_else(|| StableExitError::InvalidIp(second.ip.clone()))?;

    if first_bucket != second_bucket {
        return Err(StableExitError::UnstableBucket {
            first: first_bucket,
            second: second_bucket,
        });
    }
    let warp = if warp_active(&first.warp) {
        second.warp
    } else {
        first.warp
    };
    let colo = second.colo.or(first.colo);
    Ok(StableExit {
        ip: second.ip,
        warp,
        bucket: second_bucket,
        colo,
    })
}

pub(crate) fn verify_stable_exit_with_upstream(
    upstream: &ProxySpec,
    budget: Duration,
) -> Result<(StableExit, Arc<Gateway>), StableExitError> {
    let deadline =
        Instant::now() + remaining_budget(budget).map_err(StableExitError::TraceFailed)?;
    let gateway = Arc::new(Gateway::start().map_err(StableExitError::TraceFailed)?);
    gateway.set_upstream(upstream.clone());
    let remaining = deadline.saturating_duration_since(Instant::now());
    let stable = verify_stable_exit_info_with(remaining, |step_budget| {
        trace_gateway_info(Some(&gateway), step_budget)
    })?;
    Ok((stable, gateway))
}

pub(crate) fn verify_stable_exit(
    config: &Config,
    budget: Duration,
) -> Result<(StableExit, Arc<Gateway>), StableExitError> {
    let deadline =
        Instant::now() + remaining_budget(budget).map_err(StableExitError::TraceFailed)?;
    let spec = proxy_for(config)
        .map_err(StableExitError::TraceFailed)?
        .ok_or_else(|| StableExitError::TraceFailed("no upstream for stability check".into()))?;
    verify_stable_exit_with_upstream(&spec, deadline.saturating_duration_since(Instant::now()))
}

pub(crate) fn trace_report(config: &Config) -> Result<(String, String), String> {
    trace_report_with_budget(config, Duration::from_secs(15))
}

pub(crate) fn wait_warp_verified(
    config: &Config,
    previous_ip: Option<&str>,
    timeout: Duration,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + remaining_budget(timeout)?;
    let upstream = warp_upstream(warp_port(config));
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, warp_port(config)));
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("WARP proxy did not become verified before timeout".into());
        }
        if TcpStream::connect_timeout(&address, remaining.min(Duration::from_millis(500))).is_ok() {
            let trace_budget = remaining.min(Duration::from_secs(3));
            if let Ok((ip, warp)) = trace_with_upstream(&upstream, trace_budget)
                && warp_active(&warp)
                && previous_ip.is_none_or(|previous| previous != ip)
            {
                return Ok((ip, warp));
            }
        }
        let pause = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(400));
        if !pause.is_zero() {
            thread::sleep(pause);
        }
    }
}
