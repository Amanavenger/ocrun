#![allow(unused_imports)]
use crate::*;
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{Ledger, bucket_key, now_ms};
use ocrun_egress::proxy::ProxySpec;
use std::cell::Cell;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Backend calls run synchronously on the caller's thread. Never share a rotation's
// deadline with the gateway, watcher, or a later control request.
thread_local! {
    static ROTATION_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

pub(crate) struct RotationDeadline(Option<Instant>);

impl RotationDeadline {
    pub(crate) fn enter(deadline: Instant) -> Self {
        Self(ROTATION_DEADLINE.replace(Some(deadline)))
    }
}

impl Drop for RotationDeadline {
    fn drop(&mut self) {
        ROTATION_DEADLINE.set(self.0);
    }
}

pub(crate) const ROTATION_TIMEOUT: &str = "rotation transport deadline exceeded";

pub(crate) fn remaining_budget(cap: Duration) -> Result<Duration, String> {
    match ROTATION_DEADLINE.get() {
        Some(deadline) => deadline
            .checked_duration_since(Instant::now())
            .map(|left| left.min(cap))
            .filter(|left| !left.is_zero())
            .ok_or_else(|| ROTATION_TIMEOUT.to_owned()),
        None => Ok(cap),
    }
}

pub(crate) mod proxy;
pub(crate) mod ssh;
pub(crate) mod tor;
pub(crate) mod usque;
pub(crate) mod warp;
pub(crate) mod wireguard;
pub(crate) mod wireproxy;
pub(crate) use proxy::*;
pub(crate) use ssh::*;
pub(crate) use tor::*;
pub(crate) use usque::*;
pub(crate) use warp::*;
pub(crate) use wireguard::*;
pub(crate) use wireproxy::*;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RotationOutcome {
    pub(crate) rotated: bool,
    pub(crate) identity_purged: bool,
    pub(crate) warning: Option<String>,
    pub(crate) active_failover: Option<FailoverTarget>,
}

pub(crate) fn rotation_control_response(
    backend: Backend,
    generation: u64,
    outcome: RotationOutcome,
) -> Value {
    json!({
        "ok": true,
        "rotated": outcome.rotated,
        "backend": backend.to_string(),
        "generation": generation,
        "purged": outcome.identity_purged,
        "warning": outcome.warning,
        "activeFailover": outcome.active_failover,
    })
}

pub(crate) fn start_ephemeral_tunnel(config: &Config) -> Result<Option<ManagedTunnel>, String> {
    start_ephemeral_tunnel_at(&base_dir()?, config)
}

pub(crate) fn start_ephemeral_tunnel_at(
    base: &Path,
    config: &Config,
) -> Result<Option<ManagedTunnel>, String> {
    if !config.routing {
        return Ok(None);
    }
    match config.backend {
        Backend::Usque => start_usque(base, &usque_config_path(config), free_loopback_port()?)
            .map(|proc| Some(ManagedTunnel::Usque(proc))),
        Backend::Ssh => {
            let target = ssh_active_target(config)?;
            start_ssh(&target, free_loopback_port()?).map(|proc| Some(ManagedTunnel::Ssh(proc)))
        }
        Backend::Wireproxy => {
            let profile = wireproxy_active_profile(base, config)?;
            start_wireproxy(&profile, free_loopback_port()?)
                .map(|proc| Some(ManagedTunnel::Wireproxy(proc)))
        }
        _ => Ok(None),
    }
}

#[derive(Default)]
pub(crate) struct StartupRoute {
    pub(crate) tunnel: Option<ManagedTunnel>,
    pub(crate) upstream: Option<ProxySpec>,
    pub(crate) failover: Option<FailoverTarget>,
}

pub(crate) fn startup_route(base: &Path, config: &Config) -> Result<StartupRoute, String> {
    let mut route = StartupRoute::default();
    let failure = match start_ephemeral_tunnel_at(base, config) {
        Ok(tunnel) => {
            route.tunnel = tunnel;
            return Ok(route);
        }
        Err(error) => format!("{} startup failed: {error}", config.backend),
    };
    if config.failover_order.is_empty() {
        return Err(failure);
    }
    let exhausted = HashSet::from([FailoverTarget::from_backend(config.backend)]);
    let selected = walk_failover_chain(base, config, &exhausted, now_ms(), |target| {
        let Some(backend) = target.as_backend() else {
            return Ok(());
        };
        let mut trial = config.clone();
        trial.backend = backend;
        let tunnel = start_ephemeral_tunnel_at(base, &trial)?;
        let upstream = match &tunnel {
            Some(process) => socks_upstream(process.port()),
            None => {
                let spec = proxy_for(&trial)?.ok_or("no startup upstream")?;
                trace_with_upstream(&spec, Duration::from_secs(4))?;
                spec
            }
        };
        route.tunnel = tunnel;
        route.upstream = Some(upstream);
        Ok(())
    })
    .map_err(|err| format!("{failure}; {err}"))?;
    eprintln!("ocrun: {failure}; using {selected} for this session");
    route.failover = Some(selected);
    Ok(route)
}

pub(crate) fn is_non_ip_refusal_error(error: &str) -> bool {
    error.contains("non-IP reason")
}

pub(crate) fn failover_target_configured(
    base: &Path,
    config: &Config,
    target: FailoverTarget,
) -> bool {
    match target {
        FailoverTarget::Direct => true,
        FailoverTarget::Usque => resolve_usque().is_ok(),
        FailoverTarget::Ssh => parse_ssh_targets(&config.ssh_targets).is_ok(),
        FailoverTarget::Proxy => !config.proxy_pool.trim().is_empty(),
        FailoverTarget::Tor => config.tor_port != 0 && config.tor_socks_port != 0,
        FailoverTarget::Warp => resolve_warp_cli().is_ok(),
        FailoverTarget::Wireguard => !config.wireguard_conf.is_empty(),
        FailoverTarget::Wireproxy => {
            resolve_wireproxy().is_ok()
                && list_wireproxy_profiles(base).is_ok_and(|profiles| !profiles.is_empty())
        }
    }
}

pub(crate) fn failover_target_cooling(base: &Path, target: FailoverTarget, now: i64) -> bool {
    matches!(target, FailoverTarget::Warp | FailoverTarget::Usque)
        && read_cooldown(base).is_some_and(|until| until > now)
}

pub(crate) fn check_registration(
    base: &Path,
    name: &str,
    output: &CapturedProcess,
) -> Result<(), String> {
    if output.timed_out {
        return Err(format!("{name} registration timed out"));
    }
    if output.status_ok {
        return Ok(());
    }
    let message = output.text.to_ascii_lowercase();
    let throttled = message.lines().any(|line| {
        let words = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let padded = format!(" {words} ");
        matches!(words.as_str(), "429" | "rate limit" | "ratelimit")
            || [
                " http 429 ",
                " http error 429 ",
                " http 1 1 429 ",
                " http 2 429 ",
                " status 429 ",
                " status code 429 ",
                " statuscode 429 ",
                " too many requests ",
                " rate limit exceeded ",
                " ratelimitexceeded ",
                " rate limited ",
                " ratelimited ",
                " rate limit reached ",
                " rate limit error ",
            ]
            .iter()
            .any(|s| padded.contains(s))
    });
    if throttled {
        write_cooldown(base, now_ms().saturating_add(45 * 60_000))?;
        return Err(format!(
            "{name} registration rate limited; cooling down for 45 minutes"
        ));
    }
    let reason = [
        "connection refused",
        "connection reset",
        "network is unreachable",
        "no such host",
        "timed out",
        "permission denied",
        "no space left on device",
    ]
    .into_iter()
    .find(|reason| message.contains(reason))
    .unwrap_or("command exited unsuccessfully");
    Err(format!("{name} registration failed: {reason}"))
}

pub(crate) fn should_skip_failover_target(
    base: &Path,
    config: &Config,
    target: FailoverTarget,
    exhausted: &HashSet<FailoverTarget>,
    now: i64,
) -> Option<&'static str> {
    if exhausted.contains(&target) {
        return Some("already exhausted");
    }
    if target == FailoverTarget::Wireguard {
        return Some("full-tunnel backend cannot hot-swap behind gateway");
    }
    if !failover_target_configured(base, config, target) {
        return Some("not configured");
    }
    if failover_target_cooling(base, target, now) {
        return Some("cooling down");
    }
    None
}

pub(crate) fn walk_failover_chain<F>(
    base: &Path,
    config: &Config,
    exhausted: &HashSet<FailoverTarget>,
    now: i64,
    mut try_target: F,
) -> Result<FailoverTarget, String>
where
    F: FnMut(FailoverTarget) -> Result<(), String>,
{
    let mut notes = Vec::new();
    for &target in &config.failover_order {
        remaining_budget(Duration::MAX)?;
        if let Some(reason) = should_skip_failover_target(base, config, target, exhausted, now) {
            notes.push(format!("{target} skipped ({reason})"));
            continue;
        }
        let result = try_target(target);
        remaining_budget(Duration::MAX)?;
        match result {
            Ok(()) => return Ok(target),
            Err(error) if is_non_ip_refusal_error(&error) || error == ROTATION_TIMEOUT => {
                return Err(error);
            }
            Err(error) => notes.push(format!("{target} failed ({error})")),
        }
    }
    if notes.is_empty() {
        Err("failover chain has no eligible targets".into())
    } else {
        Err(format!("failover chain exhausted: {}", notes.join("; ")))
    }
}

pub(crate) fn failover_probe_works(usage: Usage) -> Result<bool, String> {
    match usage {
        Usage::NonIpRefusal => {
            Err("the provider refused free usage for a non-IP reason; failover stopped".into())
        }
        Usage::Works => Ok(true),
        _ => Ok(false),
    }
}

fn try_failover_target(
    base: &Path,
    config: &Config,
    target: FailoverTarget,
    live: Option<&Arc<Gateway>>,
    managed_tunnels: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<(), String> {
    match target {
        FailoverTarget::Direct => {
            let mut trial = config.clone();
            trial.routing = false;
            let usage = run_probe_with_proxy(base, &trial, None)?.0;
            match usage {
                Usage::Works => {
                    if let Some(gateway) = live {
                        gateway.set_direct();
                        gateway.drain_old(1_000);
                    }
                    if let Some(managed) = managed_tunnels {
                        retire_active_tunnel(managed);
                    }
                    Ok(())
                }
                Usage::NonIpRefusal => Err(
                    "the provider refused free usage for a non-IP reason; failover stopped".into(),
                ),
                other => Err(format!("direct route returned {}", other.label())),
            }
        }
        FailoverTarget::Usque => {
            let mut trial = config.clone();
            trial.backend = Backend::Usque;
            trial.routing = true;
            activate_usque_for_failover(base, &mut trial, live, managed_tunnels)
        }
        FailoverTarget::Ssh => {
            let mut trial = config.clone();
            trial.backend = Backend::Ssh;
            trial.routing = true;
            activate_ssh_for_failover(base, &mut trial, live, managed_tunnels)
        }
        FailoverTarget::Wireproxy => {
            let mut trial = config.clone();
            trial.backend = Backend::Wireproxy;
            trial.routing = true;
            activate_wireproxy_for_failover(base, &mut trial, live, managed_tunnels)
        }
        FailoverTarget::Proxy | FailoverTarget::Tor | FailoverTarget::Warp => {
            let mut trial = config.clone();
            trial.backend = target.as_backend().expect("proxy backend");
            trial.routing = true;
            let existing_ok = match verify_stable_exit(&trial, STABLE_TRACE_BUDGET) {
                Ok((_, gateway)) => failover_probe_works(probe_candidate(base, &trial, &gateway)?)?,
                Err(_) => false,
            };
            if !existing_ok {
                remaining_budget(PROBE_TIMEOUT)?;
                match target {
                    FailoverTarget::Proxy => rotate_proxy_pool(base, &mut trial, false)?,
                    FailoverTarget::Tor => rotate_tor(base, &trial, false)?,
                    FailoverTarget::Warp => rotate_warp(base, &mut trial, false)?,
                    _ => unreachable!(),
                };
            }
            if let Some(gateway) = live
                && let Some(spec) = proxy_for(&trial)?
            {
                remaining_budget(Duration::MAX)?;
                gateway.set_upstream(spec);
                gateway.drain_old(1_000);
            }
            if let Some(managed) = managed_tunnels {
                retire_active_tunnel(managed);
            }
            Ok(())
        }
        FailoverTarget::Wireguard => {
            Err("full-tunnel WireGuard cannot hot-swap behind gateway".into())
        }
    }
}

#[cfg(test)]
pub(crate) fn rotate_impl(
    base: &Path,
    config: &mut Config,
    force: Option<Backend>,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed_tunnels: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<RotationOutcome, String> {
    rotate_impl_with_failover(
        base,
        config,
        force,
        force_rotation,
        live,
        managed_tunnels,
        None,
    )
}

pub(crate) fn persist_rotation(base: &Path, before: &Config, after: &Config) -> Result<(), String> {
    update_config(base, |saved| {
        // A pool/target replacement while probing supersedes our selection.
        match after.backend {
            Backend::Proxy
                if saved.proxy_pool == before.proxy_pool
                    && saved.proxy_active == before.proxy_active =>
            {
                saved.proxy_active.clone_from(&after.proxy_active)
            }
            Backend::Ssh
                if saved.ssh_targets == before.ssh_targets
                    && saved.ssh_active == before.ssh_active =>
            {
                saved.ssh_active.clone_from(&after.ssh_active)
            }
            Backend::Wireproxy if saved.wireproxy_active == before.wireproxy_active => {
                saved.wireproxy_active.clone_from(&after.wireproxy_active)
            }
            Backend::Warp => {
                saved.warp_last_rotation_ms =
                    saved.warp_last_rotation_ms.max(after.warp_last_rotation_ms)
            }
            _ => {}
        }
        Ok(())
    })
}

fn commit_primary_route(
    current: &mut Config,
    trial: Config,
    changed: bool,
    current_failover: Option<FailoverTarget>,
) -> Option<FailoverTarget> {
    if changed {
        *current = trial;
        None
    } else {
        current_failover
    }
}

#[test]
fn unchanged_primary_keeps_session_configuration_and_active_failover() {
    let mut current = Config::default();
    let trial = Config {
        routing: true,
        backend: Backend::Proxy,
        ..current.clone()
    };
    let active = Some(FailoverTarget::Ssh);
    assert_eq!(
        commit_primary_route(&mut current, trial.clone(), false, active),
        active
    );
    assert!(!current.routing);
    assert_eq!(current.backend, Backend::Warp);
    assert_eq!(
        commit_primary_route(&mut current, trial, true, active),
        None
    );
    assert!(current.routing);
    assert_eq!(current.backend, Backend::Proxy);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn rotate_impl_with_failover(
    base: &Path,
    current: &mut Config,
    force: Option<Backend>,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed_tunnels: Option<&Arc<Mutex<ManagedTunnelState>>>,
    current_failover: Option<FailoverTarget>,
) -> Result<RotationOutcome, String> {
    let _deadline = RotationDeadline::enter(Instant::now() + USQUE_ROTATION_BUDGET);
    let mut trial = current.clone();
    let config = &mut trial;
    if !probe_policy_allows_accounting(config) {
        return Err("rotation skipped: the probe or trace may be routed directly".into());
    }
    if let Some(backend) = force {
        config.backend = backend;
    }
    config.routing = true;
    let ledger_path = base.join("egress-ledger.json");
    let now = now_ms();
    if config.backend == Backend::Wireguard && config.failover_order.is_empty() {
        return Err(wireguard::rotation_error());
    }
    Ledger::admit_rotation(
        &ledger_path,
        now,
        (!force_rotation).then_some(config.max_rotations_per_hour),
    )?;
    let primary_result = match config.backend {
        Backend::Proxy => rotate_proxy_pool(base, config, force_rotation),
        Backend::Tor => rotate_tor(base, config, force_rotation),
        Backend::Warp => rotate_warp(base, config, force_rotation),
        Backend::Usque => rotate_usque(base, config, force_rotation, live, managed_tunnels),
        Backend::Ssh => rotate_ssh(base, config, force_rotation, live, managed_tunnels),
        Backend::Wireproxy => rotate_wireproxy(base, config, force_rotation, live, managed_tunnels),
        Backend::Wireguard => Err(wireguard::rotation_error()),
    };
    remaining_budget(Duration::MAX)?;
    let (changed, active_failover) = match primary_result {
        Ok(changed) => {
            config.routing = true;
            if changed {
                persist_rotation(base, current, config)?;
                swap_live_route(base, config, live)?;
            }
            (changed, None)
        }
        Err(primary_err) => {
            if is_non_ip_refusal_error(&primary_err)
                || primary_err == ROTATION_TIMEOUT
                || config.failover_order.is_empty()
            {
                return Err(primary_err);
            }
            let mut exhausted = HashSet::new();
            exhausted.insert(FailoverTarget::from_backend(config.backend));
            if let Some(current) = current_failover {
                exhausted.insert(current);
            }
            let target = walk_failover_chain(base, config, &exhausted, now_ms(), |candidate| {
                try_failover_target(base, config, candidate, live, managed_tunnels)
            })
            .map_err(|failover_err| {
                if failover_err == ROTATION_TIMEOUT {
                    failover_err
                } else {
                    format!("{primary_err}; {failover_err}")
                }
            })?;
            // Intentionally do not overwrite config.backend or config.routing on disk.
            (true, Some(target))
        }
    };
    remaining_budget(Duration::MAX)?;
    let (identity_purged, warning) = match purge_free_identity(base, false) {
        Ok(purged) => (purged, None),
        Err(error) => (false, Some(format!("identity cleanup failed: {error}"))),
    };
    let active_failover =
        active_failover.or_else(|| commit_primary_route(current, trial, changed, current_failover));
    Ok(RotationOutcome {
        rotated: changed,
        identity_purged,
        warning,
        active_failover,
    })
}

pub(crate) fn record_bucket_usage(base: &Path, bucket: &str, usage: Usage) -> Result<(), String> {
    let path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&path);
    match usage {
        Usage::Works => ledger.mark_works(bucket, now_ms()),
        Usage::QuotaLimited => ledger.mark_quota(bucket, now_ms()),
        Usage::IpBlocked => ledger.mark_ip_blocked(bucket, now_ms()),
        Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(bucket, now_ms()),
    }
    ledger.save(&path)
}
