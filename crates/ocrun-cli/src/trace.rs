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
pub(crate) fn trace_ip(config: &Config) -> Result<String, String> {
    trace_report(config).map(|(ip, _)| ip)
}

pub(crate) fn parse_trace(text: &str) -> Result<(String, String), String> {
    let ip = text
        .lines()
        .find_map(|line| line.strip_prefix("ip=").map(str::to_owned))
        .ok_or_else(|| "Cloudflare trace did not return an IP".to_owned())?;
    let warp = text
        .lines()
        .find_map(|line| line.strip_prefix("warp=").map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("Cloudflare trace returned an invalid IP".into());
    }
    Ok((ip, warp))
}

pub(crate) fn trace_gateway(
    gateway: Option<&Arc<Gateway>>,
    budget: Duration,
) -> Result<(String, String), String> {
    trace_gateway_using_proxy(local_proxy(gateway), budget)
}
pub(crate) fn trace_gateway_using_proxy(
    proxy: Option<String>,
    budget: Duration,
) -> Result<(String, String), String> {
    const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
    let deadline = Instant::now() + budget.min(Duration::from_secs(15));
    let mut last_error = "Cloudflare trace request failed".to_owned();
    for attempt in 0..3 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let mut builder =
            with_external_buffers(agent_config_for(TRACE_URL)).timeout_global(Some(remaining));
        if let Some(proxy_url) = proxy.as_deref() {
            let proxy = ureq::Proxy::new(proxy_url)
                .map_err(|_| "invalid HTTP gateway proxy for Cloudflare trace".to_owned())?;
            builder = builder.proxy(Some(proxy));
        }
        let agent = build_agent(builder.build());
        match agent.get(TRACE_URL).call() {
            Ok(mut response) => match response.body_mut().read_to_string() {
                Ok(body) => match parse_trace(&body) {
                    Ok(trace) => return Ok(trace),
                    Err(error) => last_error = error,
                },
                Err(_) => last_error = "could not read Cloudflare trace response".into(),
            },
            Err(_) => last_error = "Cloudflare trace request failed".into(),
        }
        if attempt < 2 {
            let pause = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
    }
    Err(last_error)
}

pub(crate) fn trace_with_upstream(
    upstream: &ProxySpec,
    budget: Duration,
) -> Result<(String, String), String> {
    let gateway = Arc::new(Gateway::start()?);
    gateway.set_upstream(upstream.clone());
    trace_gateway(Some(&gateway), budget)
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
pub(crate) fn trace_report_with_budget(
    config: &Config,
    budget: Duration,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + budget;
    if config.routing && config.backend == Backend::Usque {
        let process = start_usque(&usque_config_path(config), free_loopback_port()?)?;
        let gateway = new_gateway_with_upstream(config, Some(usque_upstream(process.port)))?;
        return trace_gateway(
            gateway.as_ref(),
            deadline.saturating_duration_since(Instant::now()),
        );
    }
    let gateway = if config.routing {
        new_gateway(config)?
    } else {
        None
    };
    trace_gateway(
        gateway.as_ref(),
        deadline.saturating_duration_since(Instant::now()),
    )
}
pub(crate) const STABLE_TRACE_BUDGET: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StableExit {
    pub(crate) ip: String,
    pub(crate) warp: String,
    pub(crate) bucket: String,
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

pub(crate) fn verify_stable_exit_with<F>(
    budget: Duration,
    mut trace: F,
) -> Result<StableExit, StableExitError>
where
    F: FnMut(Duration) -> Result<(String, String), String>,
{
    let deadline = Instant::now() + budget;
    let first_remaining = deadline.saturating_duration_since(Instant::now());
    if first_remaining.is_zero() {
        return Err(StableExitError::TraceFailed(
            "Cloudflare trace budget exhausted".into(),
        ));
    }
    let (first_ip, first_warp) = trace(first_remaining).map_err(StableExitError::TraceFailed)?;
    let first_bucket =
        bucket_key(&first_ip).ok_or_else(|| StableExitError::InvalidIp(first_ip.clone()))?;

    let second_remaining = deadline.saturating_duration_since(Instant::now());
    if second_remaining.is_zero() {
        return Err(StableExitError::TraceFailed(
            "Cloudflare trace budget exhausted before stability check".into(),
        ));
    }
    let (second_ip, second_warp) =
        trace(second_remaining).map_err(StableExitError::TraceFailed)?;
    let second_bucket =
        bucket_key(&second_ip).ok_or_else(|| StableExitError::InvalidIp(second_ip.clone()))?;

    if first_bucket != second_bucket {
        return Err(StableExitError::UnstableBucket {
            first: first_bucket,
            second: second_bucket,
        });
    }
    let warp = if warp_active(&first_warp) {
        second_warp
    } else {
        first_warp
    };
    Ok(StableExit {
        ip: second_ip,
        warp,
        bucket: second_bucket,
    })
}

pub(crate) fn verify_stable_exit_with_upstream(
    upstream: &ProxySpec,
    budget: Duration,
) -> Result<StableExit, StableExitError> {
    let deadline = Instant::now() + budget;
    let gateway = Arc::new(Gateway::start().map_err(StableExitError::TraceFailed)?);
    gateway.set_upstream(upstream.clone());
    let remaining = deadline.saturating_duration_since(Instant::now());
    verify_stable_exit_with(remaining, |step_budget| {
        trace_gateway(Some(&gateway), step_budget)
    })
}

pub(crate) fn verify_stable_exit(
    config: &Config,
    budget: Duration,
) -> Result<StableExit, StableExitError> {
    let deadline = Instant::now() + budget;
    let _usque = if config.routing && config.backend == Backend::Usque {
        let port = free_loopback_port().map_err(StableExitError::TraceFailed)?;
        let process =
            start_usque(&usque_config_path(config), port).map_err(StableExitError::TraceFailed)?;
        Some(process)
    } else {
        None
    };
    let gateway = if config.routing {
        let result = match _usque.as_ref() {
            Some(process) => new_gateway_with_upstream(config, Some(usque_upstream(process.port))),
            None => new_gateway(config),
        };
        result.map_err(StableExitError::TraceFailed)?
    } else {
        None
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    verify_stable_exit_with(remaining, |step_budget| {
        trace_gateway(gateway.as_ref(), step_budget)
    })
}

pub(crate) fn trace_report(config: &Config) -> Result<(String, String), String> {
    trace_report_with_budget(config, Duration::from_secs(15))
}

pub(crate) fn wait_warp_verified(
    config: &Config,
    previous_ip: Option<&str>,
    timeout: Duration,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + timeout;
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
