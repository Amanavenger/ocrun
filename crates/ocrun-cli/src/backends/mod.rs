#![allow(unused_imports)]
use crate::*;
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{Ledger, now_ms};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub(crate) mod proxy;
pub(crate) mod tor;
pub(crate) mod usque;
pub(crate) mod warp;
pub(crate) mod wireguard;
pub(crate) use proxy::*;
pub(crate) use tor::*;
pub(crate) use usque::*;
pub(crate) use warp::*;
pub(crate) use wireguard::*;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RotationOutcome {
    pub(crate) rotated: bool,
    pub(crate) identity_purged: bool,
    pub(crate) warning: Option<String>,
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
    })
}

pub(crate) fn rotate_impl(
    base: &Path,
    config: &mut Config,
    force: Option<Backend>,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed_usque: Option<&Arc<Mutex<Option<ManagedUsque>>>>,
) -> Result<RotationOutcome, String> {
    if let Some(backend) = force {
        config.backend = backend;
    }
    config.routing = true;
    if config.backend == Backend::Wireguard {
        return Err(wireguard::rotation_error());
    }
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
    Ledger::record_rotation_atomic(&ledger_path, now)?;
    let changed = match config.backend {
        Backend::Proxy => rotate_proxy_pool(base, config, force_rotation)?,
        Backend::Tor => rotate_tor(base, config, force_rotation)?,
        Backend::Warp => rotate_warp(base, config, force_rotation)?,
        Backend::Usque => rotate_usque(base, config, force_rotation, live, managed_usque)?,
        Backend::Wireguard => return Err(wireguard::rotation_error()),
    };
    config.routing = true;
    save_config(base, config)?;
    if changed {
        swap_live_route(base, config, live)?;
    }
    let (identity_purged, warning) = match purge_free_identity(base, false) {
        Ok(purged) => (purged, None),
        Err(error) => (false, Some(format!("identity cleanup failed: {error}"))),
    };
    Ok(RotationOutcome {
        rotated: changed,
        identity_purged,
        warning,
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
