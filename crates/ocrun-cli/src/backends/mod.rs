#![allow(unused_imports)]
use crate::*;
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{Ledger, bucket_key, now_ms};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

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
        Backend::Usque => start_usque(&usque_config_path(config), free_loopback_port()?)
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
        if let Some(reason) = should_skip_failover_target(base, config, target, exhausted, now) {
            notes.push(format!("{target} skipped ({reason})"));
            continue;
        }
        match try_target(target) {
            Ok(()) => return Ok(target),
            Err(error) if is_non_ip_refusal_error(&error) => return Err(error),
            Err(error) => notes.push(format!("{target} failed ({error})")),
        }
    }
    if notes.is_empty() {
        Err("failover chain has no eligible targets".into())
    } else {
        Err(format!("failover chain exhausted: {}", notes.join("; ")))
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
            if let Ok(info) = trace_url_using_proxy(TRACE_URL, None, STABLE_TRACE_BUDGET, 2)
                && let Some(bucket) = bucket_key(&info.ip)
            {
                record_bucket_usage(base, &bucket, usage)?;
            }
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
        FailoverTarget::Proxy => {
            let mut trial = config.clone();
            trial.backend = Backend::Proxy;
            trial.routing = true;
            let existing_ok = if !trial.proxy_active.is_empty() {
                verify_stable_exit(&trial, STABLE_TRACE_BUDGET).is_ok()
                    && run_probe(base, &trial).is_ok_and(|(usage, _)| usage == Usage::Works)
            } else {
                false
            };
            if !existing_ok {
                rotate_proxy_pool(base, &mut trial, false)?;
            }
            if let Some(gateway) = live
                && let Some(spec) = proxy_for(&trial)?
            {
                gateway.set_upstream(spec);
                gateway.drain_old(1_000);
            }
            if let Some(managed) = managed_tunnels {
                retire_active_tunnel(managed);
            }
            Ok(())
        }
        FailoverTarget::Tor => {
            let mut trial = config.clone();
            trial.backend = Backend::Tor;
            trial.routing = true;
            let existing_ok = verify_stable_exit(&trial, STABLE_TRACE_BUDGET).is_ok()
                && run_probe(base, &trial).is_ok_and(|(usage, _)| usage == Usage::Works);
            if !existing_ok {
                rotate_tor(base, &trial, false)?;
            }
            if let Some(gateway) = live
                && let Some(spec) = proxy_for(&trial)?
            {
                gateway.set_upstream(spec);
                gateway.drain_old(1_000);
            }
            if let Some(managed) = managed_tunnels {
                retire_active_tunnel(managed);
            }
            Ok(())
        }
        FailoverTarget::Warp => {
            let mut trial = config.clone();
            trial.backend = Backend::Warp;
            trial.routing = true;
            let existing_ok = verify_stable_exit(&trial, STABLE_TRACE_BUDGET).is_ok()
                && run_probe(base, &trial).is_ok_and(|(usage, _)| usage == Usage::Works);
            if !existing_ok {
                rotate_warp(base, &mut trial, false)?;
            }
            if let Some(gateway) = live
                && let Some(spec) = proxy_for(&trial)?
            {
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn rotate_impl_with_failover(
    base: &Path,
    config: &mut Config,
    force: Option<Backend>,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed_tunnels: Option<&Arc<Mutex<ManagedTunnelState>>>,
    current_failover: Option<FailoverTarget>,
) -> Result<RotationOutcome, String> {
    if let Some(backend) = force {
        config.backend = backend;
    }
    config.routing = true;
    let ledger_path = base.join("egress-ledger.json");
    let now = now_ms();
    if !force_rotation {
        let ledger = Ledger::load(&ledger_path);
        if !ledger.can_rotate(now, config.max_rotations_per_hour) {
            let count = ledger.rotations_in_last_hour(now);
            return Err(format!(
                "hourly rotation limit reached ({count}/{} in last hour); wait for the window to reset or pass --force",
                config.max_rotations_per_hour
            ));
        }
    }
    if config.backend == Backend::Wireguard && config.failover_order.is_empty() {
        return Err(wireguard::rotation_error());
    }
    Ledger::record_rotation_atomic(&ledger_path, now)?;
    let primary_result = match config.backend {
        Backend::Proxy => rotate_proxy_pool(base, config, force_rotation),
        Backend::Tor => rotate_tor(base, config, force_rotation),
        Backend::Warp => rotate_warp(base, config, force_rotation),
        Backend::Usque => rotate_usque(base, config, force_rotation, live, managed_tunnels),
        Backend::Ssh => rotate_ssh(base, config, force_rotation, live, managed_tunnels),
        Backend::Wireproxy => rotate_wireproxy(base, config, force_rotation, live, managed_tunnels),
        Backend::Wireguard => Err(wireguard::rotation_error()),
    };
    let (changed, active_failover) = match primary_result {
        Ok(changed) => {
            config.routing = true;
            save_config(base, config)?;
            if changed {
                swap_live_route(base, config, live)?;
            }
            (changed, None)
        }
        Err(primary_err) => {
            if is_non_ip_refusal_error(&primary_err) || config.failover_order.is_empty() {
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
            .map_err(|failover_err| format!("{primary_err}; {failover_err}"))?;
            // Intentionally do not overwrite config.backend or config.routing on disk.
            (true, Some(target))
        }
    };
    let (identity_purged, warning) = match purge_free_identity(base, false) {
        Ok(purged) => (purged, None),
        Err(error) => (false, Some(format!("identity cleanup failed: {error}"))),
    };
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
