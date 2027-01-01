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
pub(crate) struct StatusDetails<'a> {
    pub(crate) live: Option<&'a Value>,
    pub(crate) gateway_busy: bool,
    pub(crate) trace: Option<&'a (String, String)>,
    pub(crate) trace_colo: Option<&'a str>,
    pub(crate) trace_v4: Option<&'a TraceInfo>,
    pub(crate) trace_v6: Option<&'a TraceInfo>,
    pub(crate) warp_service: &'a str,
    pub(crate) warp_tunnel: &'a str,
    pub(crate) warp_proxy_owner: Option<&'a str>,
    pub(crate) usque_binary: &'a str,
    pub(crate) usque_config_exists: bool,
    pub(crate) wireproxy_binary: &'a str,
    pub(crate) wireproxy_profiles: &'a [WireproxyProfile],
    pub(crate) tor_owner: Option<&'a str>,
    pub(crate) cooldown: Option<&'a str>,
    pub(crate) ledger_buckets: usize,
    pub(crate) ledger_candidates: usize,
    pub(crate) rotations_last_hour: usize,
    pub(crate) max_rotations_per_hour: u32,
    pub(crate) auto_rotate: &'a AutoLimitSnapshot,
    pub(crate) profiles_enabled: bool,
    pub(crate) profiles_mapped: usize,
    pub(crate) profiles_remote_repo: Option<&'a str>,
    pub(crate) profiles_remote_cached: usize,
}

pub(crate) fn status_outputs(config: &Config, details: &StatusDetails<'_>) -> (Value, String) {
    let scope = details
        .live
        .and_then(|live| live["routeScope"].as_str())
        .and_then(|value| RouteScope::from_str(value, false).ok())
        .unwrap_or(config.route_scope);
    let active_failover = details
        .live
        .and_then(|live| live["activeFailover"].as_str())
        .filter(|value| !value.is_empty());
    let live_bypass = details
        .live
        .and_then(|live| live.get("directBypass"))
        .and_then(|rules| serde_json::from_value::<Vec<String>>(rules.clone()).ok());
    let bypass = live_bypass.as_deref().unwrap_or(&config.direct_bypass);
    let mut data = json!({
        "backend": config.backend.to_string(),
        "activeFailover": active_failover,
        "failoverOrder": config.failover_order,
        "directBypass": bypass,
        "routing": config.routing,
        "routeScope": scope,
        "activeProxy": if config.backend == Backend::Proxy { ProxySpec::parse(&config.proxy_active).ok().map(|spec| spec.redacted()) } else { None },
        "gateway": details.live.cloned().unwrap_or_else(|| {
            if details.gateway_busy {
                json!({"busy": true, "state": "rotating"})
            } else {
                Value::Null
            }
        }),
        "trace": details.trace.map(|(ip, warp)| {
            let mut obj = json!({"ip":ip,"warp":warp});
            if let Some(colo) = details.trace_colo {
                obj["colo"] = json!(colo);
            }
            obj
        }),
        "traceV4": details.trace_v4.map(|t| json!({"ip":t.ip,"warp":t.warp,"colo":t.colo})),
        "traceV6": details.trace_v6.map(|t| json!({"ip":t.ip,"warp":t.warp,"colo":t.colo})),
        "torPortOwner": details.tor_owner,
        "ledger": {"buckets":details.ledger_buckets,"candidates":details.ledger_candidates},
        "autoRotate": {
            "enabled": details.auto_rotate.enabled,
            "lastTriggerMs": details.auto_rotate.last_trigger_ms,
            "lastResult": details.auto_rotate.last_result,
            "lastError": details.auto_rotate.last_error,
            "cooldownUntilMs": details.auto_rotate.cooldown_until_ms,
            "consecutiveFailures": details.auto_rotate.consecutive_failures,
            "rotationsLastHour": details.rotations_last_hour,
            "maxRotationsPerHour": details.max_rotations_per_hour,
        },
        "profilesEnabled": details.profiles_enabled,
        "profilesMapped": details.profiles_mapped,
        "profilesRemote": details.profiles_remote_repo.map(|repo| {
            json!({
                "repo": repo,
                "cached": details.profiles_remote_cached,
            })
        }),
    });
    match config.backend {
        Backend::Warp => {
            data["warpService"] = json!(details.warp_service);
            data["warpTunnel"] = json!(details.warp_tunnel);
            data["warpPortOwner"] = json!(details.warp_proxy_owner);
            if let Some(until) = details.cooldown {
                data["cooldownUntil"] = json!(until);
            }
        }
        Backend::Usque => {
            data["usque"] = json!({
                "binary": details.usque_binary,
                "configExists": details.usque_config_exists,
            });
            data["warpTunnel"] = json!(details.warp_tunnel);
            if let Some(until) = details.cooldown {
                data["cooldownUntil"] = json!(until);
            }
        }
        Backend::Ssh => {
            let redacted_targets: Vec<String> = config
                .ssh_targets
                .iter()
                .map(|raw| {
                    parse_ssh_target(raw)
                        .map(|t| t.redacted())
                        .unwrap_or_else(|_| "invalid".into())
                })
                .collect();
            let active_ssh = ssh_active_target(config).ok().map(|t| t.redacted());
            data["ssh"] = json!({
                "targets": redacted_targets,
                "active": active_ssh,
            });
        }
        Backend::Wireproxy => {
            let active = if !config.wireproxy_active.is_empty() {
                details
                    .wireproxy_profiles
                    .iter()
                    .find(|p| p.name == config.wireproxy_active)
            } else {
                details.wireproxy_profiles.first()
            };
            data["wireproxy"] = json!({
                "binary": details.wireproxy_binary,
                "profiles": details.wireproxy_profiles.iter().map(WireproxyProfile::redacted).collect::<Vec<_>>(),
                "active": active.map(WireproxyProfile::redacted),
                "singleSession": config.wireproxy_single_session,
            });
        }
        Backend::Tor | Backend::Proxy | Backend::Wireguard => {}
    }
    let backend_line = match active_failover {
        Some(target) => format!("backend: {} (active failover: {target})\n", config.backend),
        None => format!("backend: {}\n", config.backend),
    };
    let mut text = format!(
        "{backend_line}routing: {}\nroute scope: {scope}\n",
        if config.routing { "on" } else { "off" }
    );
    if !config.failover_order.is_empty() {
        text.push_str(&format!(
            "failover: {}\n",
            format_failover_order(&config.failover_order)
        ));
    }
    let format_rules = |rules: &[String]| {
        if rules.is_empty() {
            "none".to_owned()
        } else {
            rules.join(", ")
        }
    };
    if !bypass.is_empty() || bypass != config.direct_bypass {
        text.push_str(&format!("direct bypass: {}\n", format_rules(bypass)));
    }
    if bypass != config.direct_bypass {
        data["directBypassPending"] = json!(config.direct_bypass);
        text.push_str(&format!(
            "direct bypass (pending): {}\n",
            format_rules(&config.direct_bypass)
        ));
    }
    if config.backend == Backend::Proxy {
        let active = ProxySpec::parse(&config.proxy_active)
            .map(|spec| spec.redacted())
            .unwrap_or_else(|_| "unavailable".into());
        text.push_str(&format!("active proxy: {active}\n"));
    }
    if let Some(live) = details.live {
        let port = live["port"]
            .as_u64()
            .map_or("inactive".into(), |p| p.to_string());
        text.push_str(&format!(
            "gateway: port={port} generation={} connections={} old={}\n",
            live["generation"], live["connections"], live["oldConnections"]
        ));
        if live["usqueAlive"].as_bool() == Some(false) {
            text.push_str("usque process: exited (will restart on next swap/rotate)\n");
        }
        if live["sshAlive"].as_bool() == Some(false) {
            text.push_str("ssh process: exited (will restart on next swap/rotate)\n");
        }
        if live["wireproxyAlive"].as_bool() == Some(false) {
            text.push_str("wireproxy process: exited (will restart on next swap/rotate)\n");
        }
    } else if details.gateway_busy {
        text.push_str("gateway: busy (rotating)\n");
    } else {
        text.push_str("gateway: inactive\n");
    }
    if let Some((ip, warp)) = details.trace {
        if let Some(colo) = details.trace_colo {
            text.push_str(&format!("Cloudflare trace: {ip} warp={warp} colo={colo}\n"));
        } else {
            text.push_str(&format!("Cloudflare trace: {ip} warp={warp}\n"));
        }
    } else {
        text.push_str("Cloudflare trace: unavailable\n");
    }
    if let Some(v4) = details.trace_v4 {
        let colo = v4
            .colo
            .as_deref()
            .map(|c| format!(" colo={c}"))
            .unwrap_or_default();
        text.push_str(&format!("IPv4 trace: {} warp={}{colo}\n", v4.ip, v4.warp));
    }
    if let Some(v6) = details.trace_v6 {
        let colo = v6
            .colo
            .as_deref()
            .map(|c| format!(" colo={c}"))
            .unwrap_or_default();
        text.push_str(&format!("IPv6 trace: {} warp={}{colo}\n", v6.ip, v6.warp));
    }
    match config.backend {
        Backend::Warp => {
            text.push_str(&format!(
                "WARP service: {}\nWARP tunnel: {}\n",
                details.warp_service, details.warp_tunnel
            ));
            if let Some(owner) = details.warp_proxy_owner {
                text.push_str(&format!("WARP proxy port owner: {owner}\n"));
            }
            if let Some(until) = details.cooldown {
                text.push_str(&format!("WARP cooldown: until {until}\n"));
            }
        }
        Backend::Usque => {
            text.push_str(&format!(
                "usque: {} (usque-config.json: {})\nWARP tunnel: {}\n",
                details.usque_binary,
                if details.usque_config_exists {
                    "exists"
                } else {
                    "missing"
                },
                details.warp_tunnel
            ));
            if let Some(until) = details.cooldown {
                text.push_str(&format!("usque cooldown: until {until}\n"));
            }
        }
        Backend::Ssh => {
            let active = ssh_active_target(config)
                .map(|t| t.redacted())
                .unwrap_or_else(|_| "none".into());
            text.push_str(&format!(
                "ssh: {} target{} configured (active: {active})\n",
                config.ssh_targets.len(),
                if config.ssh_targets.len() == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        Backend::Wireproxy => {
            let active = if !config.wireproxy_active.is_empty() {
                details
                    .wireproxy_profiles
                    .iter()
                    .find(|p| p.name == config.wireproxy_active)
            } else {
                details.wireproxy_profiles.first()
            };
            let active_label = active
                .map(WireproxyProfile::redacted)
                .unwrap_or_else(|| "none".into());
            text.push_str(&format!(
                "wireproxy: {} ({} profile{} configured, active: {active_label}, single-session: {})\n",
                details.wireproxy_binary,
                details.wireproxy_profiles.len(),
                if details.wireproxy_profiles.len() == 1 {
                    ""
                } else {
                    "s"
                },
                if config.wireproxy_single_session {
                    "on"
                } else {
                    "off"
                }
            ));
        }
        Backend::Tor | Backend::Proxy | Backend::Wireguard => {}
    }
    if let Some(owner) = details.tor_owner {
        text.push_str(&format!("Tor SOCKS port owner: {owner}\n"));
    }
    text.push_str(&format!(
        "ledger: {} buckets, {} candidates\n",
        details.ledger_buckets, details.ledger_candidates
    ));
    text.push_str(&format!(
        "auto-rotate: {} ({}/{} in last hour)\n",
        if details.auto_rotate.enabled {
            "on"
        } else {
            "off"
        },
        details.rotations_last_hour,
        details.max_rotations_per_hour,
    ));
    if let Some(ts) = details.auto_rotate.last_trigger_ms {
        let result = details
            .auto_rotate
            .last_result
            .as_deref()
            .unwrap_or("unknown");
        text.push_str(&format!(
            "auto-rotate last: {} ({result})\n",
            local_time(ts)
        ));
    }
    if let Some(error) = details.auto_rotate.last_error.as_deref() {
        text.push_str(&format!("auto-rotate error: {error}\n"));
    }
    if let Some(until) = details
        .auto_rotate
        .cooldown_until_ms
        .filter(|&until| until > now_ms())
    {
        text.push_str(&format!(
            "auto-rotate cooldown: until {}\n",
            local_time(until)
        ));
    }
    let remote_suffix = match details.profiles_remote_repo {
        Some(repo) => format!(
            ", remote: {repo}, {} cached",
            details.profiles_remote_cached
        ),
        None => String::new(),
    };
    text.push_str(&format!(
        "profiles: {} ({} mapped{remote_suffix})\n",
        if details.profiles_enabled {
            "on"
        } else {
            "off"
        },
        details.profiles_mapped,
    ));
    (data, text)
}

pub(crate) fn live_gateway_proxy(live: Option<&Value>) -> Option<String> {
    live.and_then(|response| response["port"].as_u64())
        .filter(|port| (1..=u16::MAX as u64).contains(port))
        .map(|port| format!("http://127.0.0.1:{port}"))
}
pub(crate) fn status(base: &Path, config: &Config, as_json: bool) -> Result<(), String> {
    let (live, ctl_err_kind) = match ctl_request_classified(
        &base.join("ctl.sock"),
        json!({"method":"status"}),
        CTL_TIMEOUT,
    ) {
        Ok(value) => (Some(value), None),
        Err((kind, _)) => (None, Some(kind)),
    };
    let gateway_busy = matches!(ctl_err_kind, Some(CtlErrorKind::Busy));
    let live_proxy = live_gateway_proxy(live.as_ref());
    let (trace_info, trace_v4, trace_v6) = if gateway_busy {
        (None, None, None)
    } else {
        trace_status_info_at(base, config, live_proxy)
    };
    let trace = trace_info
        .as_ref()
        .map(|info| (info.ip.clone(), info.warp.clone()));
    let trace_colo = trace_info.as_ref().and_then(|info| info.colo.as_deref());
    let owner = (config.backend == Backend::Tor)
        .then(|| port_owner(config.tor_socks_port))
        .flatten();
    let (warp, warp_proxy_owner) = if config.backend == Backend::Warp {
        let warp = resolve_warp_cli()
            .ok()
            .and_then(|cli| {
                Command::new(cli)
                    .args(["--no-ansi", "status"])
                    .output()
                    .ok()
            })
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_else(|| "not installed or unavailable".into());
        (warp, port_owner(warp_port(config)))
    } else {
        (String::new(), None)
    };
    let usque_binary = if config.backend == Backend::Usque {
        resolve_usque()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "not found".into())
    } else {
        String::new()
    };
    let usque_config_exists =
        config.backend == Backend::Usque && usque_config_path(config).is_file();
    let wireproxy_binary = if config.backend == Backend::Wireproxy {
        resolve_wireproxy()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "not found".into())
    } else {
        String::new()
    };
    let wireproxy_profiles = if config.backend == Backend::Wireproxy {
        list_wireproxy_profiles(base).unwrap_or_default()
    } else {
        Vec::new()
    };
    let cd_until = read_cooldown(base).unwrap_or(0);
    let cd = (matches!(config.backend, Backend::Warp | Backend::Usque) && cd_until > now_ms())
        .then(|| local_time(cd_until));
    let ledger = Ledger::load(&base.join("egress-ledger.json"));
    let now = now_ms();
    let rotations_last_hour = ledger.rotations_in_last_hour(now);
    let mut auto_rotate = live
        .as_ref()
        .and_then(|resp| resp.get("autoRotate"))
        .and_then(|val| serde_json::from_value::<AutoLimitSnapshot>(val.clone()).ok())
        .unwrap_or_else(|| {
            let raw = load_auto_limit_state_raw(base);
            let owner_alive = raw.owner_pid.is_none_or(is_process_alive);
            let mut persisted = normalize_auto_limit_snapshot(raw, ctl_err_kind, owner_alive);
            CooldownPolicy::restore(&mut persisted, Instant::now(), now);
            persisted.enabled = config.auto_rotate;
            persisted
        });
    if auto_rotate
        .cooldown_until_ms
        .is_some_and(|until| until <= now)
    {
        auto_rotate.cooldown_until_ms = None;
    }
    let warp_tunnel = trace
        .as_ref()
        .map(|(_, state)| state.as_str())
        .unwrap_or("unavailable");
    let profile_state = load_profile_state(base);
    let profiles_remote_repo = profile_state
        .remote
        .as_ref()
        .map(|remote| format!("{}@{}", remote.repo, remote.git_ref));
    let profiles_remote_cached = profile_state
        .remote
        .as_ref()
        .map(|remote| remote.files.len())
        .unwrap_or(0);
    let details = StatusDetails {
        live: live.as_ref(),
        gateway_busy,
        trace: trace.as_ref(),
        trace_colo,
        trace_v4: trace_v4.as_ref(),
        trace_v6: trace_v6.as_ref(),
        warp_service: &warp,
        warp_tunnel,
        warp_proxy_owner: warp_proxy_owner.as_deref(),
        usque_binary: &usque_binary,
        usque_config_exists,
        wireproxy_binary: &wireproxy_binary,
        wireproxy_profiles: &wireproxy_profiles,
        tor_owner: owner.as_deref(),
        cooldown: cd.as_deref(),
        ledger_buckets: ledger.buckets.len(),
        ledger_candidates: ledger.candidates.len(),
        rotations_last_hour,
        max_rotations_per_hour: config.max_rotations_per_hour,
        auto_rotate: &auto_rotate,
        profiles_enabled: profile_state.enabled,
        profiles_mapped: profile_state.mappings.len(),
        profiles_remote_repo: profiles_remote_repo.as_deref(),
        profiles_remote_cached,
    };
    let (data, text) = status_outputs(config, &details);
    if as_json {
        println!("{data}");
    } else {
        print!("{text}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn port_owner(port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    let interface = format!("-iTCP:{port}");
    let out = Command::new("lsof")
        .args(["-nP", interface.as_str(), "-sTCP:LISTEN", "-t"])
        .output()
        .ok()?;
    let pid = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()?
        .trim()
        .to_owned();
    process_name(&pid)
}
#[cfg(target_os = "linux")]
pub(crate) fn port_owner(port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    let filter = format!("sport = :{port}");
    let out = Command::new("ss").args(["-ltnp", &filter]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if let Some(pid) = text
        .split("pid=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .filter(|s| !s.is_empty())
        && let Some(name) = process_name(pid)
    {
        return Some(name);
    }
    let interface = format!("-iTCP:{port}");
    let out = Command::new("lsof")
        .args(["-nP", interface.as_str(), "-sTCP:LISTEN", "-t"])
        .output()
        .ok()?;
    process_name(String::from_utf8_lossy(&out.stdout).lines().next()?.trim())
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn port_owner(_: u16) -> Option<String> {
    None
}
pub(crate) fn process_name(pid: &str) -> Option<String> {
    let output = Command::new("ps")
        .args(["-o", "comm=", "-p", pid])
        .output()
        .ok()?;
    let command = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!command.is_empty()).then_some(command)
}
