#![allow(unused_imports)]
use crate::*;
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{Ledger, bucket_key, candidate_key, now_ms};
use ocrun_egress::proxy::ProxySpec;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const SSH_READY_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn resolve_ssh() -> Result<PathBuf, String> {
    if let Some(bin) = std::env::var_os("OCRUN_SSH_BIN") {
        let path = PathBuf::from(bin);
        if path.is_file() {
            return Ok(path);
        }
        return Err("OCRUN_SSH_BIN does not point to a file".into());
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("ssh");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let fallback = PathBuf::from("/usr/bin/ssh");
    if fallback.is_file() {
        return Ok(fallback);
    }
    Err("ssh was not found; set OCRUN_SSH_BIN or add ssh to PATH".into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshTarget {
    pub(crate) raw: String,
    pub(crate) destination: String,
    pub(crate) host: String,
    pub(crate) user: Option<String>,
    pub(crate) port: Option<u16>,
}

impl SshTarget {
    pub(crate) fn redacted(&self) -> String {
        match (&self.user, self.port) {
            (Some(_), Some(port)) => format!("***@{}:{port}", self.host),
            (Some(_), None) => format!("***@{}", self.host),
            (None, Some(port)) => format!("{}:{port}", self.host),
            (None, None) => self.host.clone(),
        }
    }

    pub(crate) fn candidate_id(&self) -> String {
        candidate_key(&format!(
            "ssh://{}:{}",
            self.destination,
            self.port.unwrap_or(22)
        ))
    }
}

/// Strictly validates an SSH target (`alias`, `host`, `host:port`, `user@host`, `user@host:port`,
/// `[ipv6]:port`, or bare IPv6) and rejects option injection, whitespace, control characters, and
/// shell metacharacters.
pub(crate) fn parse_ssh_target(raw: &str) -> Result<SshTarget, String> {
    if raw.is_empty() {
        return Err("SSH target cannot be empty".into());
    }
    if raw.starts_with('-') {
        return Err("SSH target cannot start with '-'".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("SSH target cannot contain whitespace or control characters".into());
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '[' | ']'))
    {
        return Err("SSH target contains unsupported characters".into());
    }
    let (user, host_part) = if let Some((user, rest)) = raw.split_once('@') {
        if user.is_empty() || user.starts_with('-') || rest.is_empty() || rest.contains('@') {
            return Err("SSH target must use valid user@host syntax".into());
        }
        (Some(user.to_owned()), rest)
    } else {
        (None, raw)
    };
    let (host, port) = if let Some(after_bracket) = host_part.strip_prefix('[') {
        let Some((addr, remainder)) = after_bracket.split_once(']') else {
            return Err("SSH IPv6 target is missing closing ']'".into());
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err("SSH bracketed target must contain a valid IPv6 address".into());
        }
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_text) = remainder.strip_prefix(':') {
            Some(parse_ssh_port(port_text)?)
        } else {
            return Err("SSH IPv6 target has invalid trailing characters".into());
        };
        (addr.to_owned(), port)
    } else if host_part.matches(':').count() == 1 {
        let (host, port_text) = host_part.split_once(':').unwrap();
        validate_ssh_host(host)?;
        (host.to_owned(), Some(parse_ssh_port(port_text)?))
    } else if host_part.matches(':').count() > 1 {
        if host_part.parse::<Ipv6Addr>().is_err() {
            return Err("SSH target must contain a valid IPv6 address or host:port".into());
        }
        (host_part.to_owned(), None)
    } else {
        validate_ssh_host(host_part)?;
        (host_part.to_owned(), None)
    };
    let destination = match &user {
        Some(user) => format!("{user}@{host}"),
        None => host.clone(),
    };
    Ok(SshTarget {
        raw: raw.to_owned(),
        destination,
        host,
        user,
        port,
    })
}

fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.starts_with('-') || matches!(host, "." | "..") {
        return Err("SSH host is invalid".into());
    }
    if host.contains('[') || host.contains(']') {
        return Err("SSH host contains stray brackets".into());
    }
    Ok(())
}

fn parse_ssh_port(text: &str) -> Result<u16, String> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return Err("SSH port must be a number between 1 and 65535".into());
    }
    let port = text
        .parse::<u16>()
        .map_err(|_| "SSH port must be a number between 1 and 65535".to_owned())?;
    if port == 0 {
        return Err("SSH port must be a number between 1 and 65535".into());
    }
    Ok(port)
}

pub(crate) fn parse_ssh_targets(raw_targets: &[String]) -> Result<Vec<SshTarget>, String> {
    if raw_targets.is_empty() {
        return Err("no SSH targets are configured; use `ocrun ssh set <hosts...>` first".into());
    }
    let mut seen = HashSet::new();
    let mut parsed = Vec::with_capacity(raw_targets.len());
    for raw in raw_targets {
        let target = parse_ssh_target(raw)?;
        let dedup_key = (target.destination.clone(), target.port);
        if seen.insert(dedup_key) {
            parsed.push(target);
        }
    }
    Ok(parsed)
}

pub(crate) fn apply_ssh_set(
    config: &mut Config,
    hosts: &[String],
) -> Result<(Vec<SshTarget>, SshTarget), String> {
    let targets = parse_ssh_targets(hosts)?;
    let active = targets[0].clone();
    config.ssh_targets = targets.iter().map(|t| t.raw.clone()).collect();
    config.ssh_active = active.raw.clone();
    config.ssh_port = 0;
    Ok((targets, active))
}

pub(crate) fn ssh_active_target(config: &Config) -> Result<SshTarget, String> {
    let targets = parse_ssh_targets(&config.ssh_targets)?;
    if !config.ssh_active.is_empty()
        && let Ok(active) = parse_ssh_target(&config.ssh_active)
        && let Some(found) = targets
            .iter()
            .find(|t| t.destination == active.destination && t.port == active.port)
    {
        return Ok(found.clone());
    }
    Ok(targets[0].clone())
}

pub(crate) fn build_ssh_args(target: &SshTarget, local_port: u16) -> Vec<String> {
    let mut args = vec![
        "-N".into(),
        "-D".into(),
        format!("127.0.0.1:{local_port}"),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "ConnectTimeout=10".into(),
    ];
    if let Some(port) = target.port {
        args.push("-p".into());
        args.push(port.to_string());
    }
    args.push("--".into());
    args.push(target.destination.clone());
    args
}

pub(crate) struct ManagedSsh {
    pub(crate) child: Child,
    pub(crate) port: u16,
}

impl ManagedSsh {
    pub(crate) fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for ManagedSsh {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

pub(crate) fn socks_upstream(port: u16) -> ProxySpec {
    ProxySpec::parse(&format!("socks5h://127.0.0.1:{port}")).expect("loopback SOCKS URL is valid")
}

pub(crate) fn start_ssh(target: &SshTarget, port: u16) -> Result<ManagedSsh, String> {
    let binary = resolve_ssh()?;
    let args = build_ssh_args(target, port);
    let child = Command::new(binary)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start SSH tunnel to {}: {e}", target.redacted()))?;
    let mut process = ManagedSsh { child, port };
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + SSH_READY_TIMEOUT;
    loop {
        if usque_socks_ready(address) {
            return Ok(process);
        }
        if let Some(status) = process
            .child
            .try_wait()
            .map_err(|e| format!("could not check SSH process: {e}"))?
        {
            return Err(format!(
                "SSH tunnel to {} exited before listening ({status})",
                target.redacted()
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "SSH tunnel to {} did not listen within {} seconds",
                target.redacted(),
                SSH_READY_TIMEOUT.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub(crate) fn swap_live_ssh_route(
    gateway: &Gateway,
    managed: &mut ManagedTunnelState,
    candidate: ManagedSsh,
) -> u16 {
    swap_live_tunnel_route(gateway, managed, ManagedTunnel::Ssh(candidate))
}

pub(crate) fn ssh_single_host_rotation_error(target: &SshTarget) -> String {
    format!(
        "SSH backend has only one target ({}); single-host SSH cannot rotate in place without additional targets or a failover chain",
        target.redacted()
    )
}

pub(crate) fn ssh_rotation_candidates<'a>(
    targets: &'a [SshTarget],
    active: &SshTarget,
) -> Vec<&'a SshTarget> {
    if targets.len() <= 1 {
        return Vec::new();
    }
    let start = targets
        .iter()
        .position(|t| t.destination == active.destination && t.port == active.port)
        .map_or(0, |idx| (idx + 1) % targets.len());
    (0..targets.len())
        .map(|offset| &targets[(start + offset) % targets.len()])
        .filter(|t| !(t.destination == active.destination && t.port == active.port))
        .collect()
}

pub(crate) fn rotate_ssh(
    base: &Path,
    config: &mut Config,
    force_rotation: bool,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<bool, String> {
    if live.is_some() && managed.is_none() {
        return Err("live SSH rotation requires ownership of its managed process".into());
    }
    let targets = parse_ssh_targets(&config.ssh_targets)?;
    let active = ssh_active_target(config)?;
    let current_usage = match live {
        Some(gateway) => run_probe_via_live_gateway(base, config, gateway)?.0,
        None => run_probe(base, config)?.0,
    };
    if current_usage == Usage::NonIpRefusal {
        return Err(
            "the provider refused free usage for a non-IP reason; SSH rotation stopped".into(),
        );
    }
    let current_trace = match live {
        Some(gateway) => trace_gateway_info(Some(gateway), Duration::from_secs(15)).ok(),
        None => trace_report_info(config).ok(),
    };
    let old_bucket = current_trace.as_ref().and_then(|info| bucket_key(&info.ip));
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    if let Some(bucket) = old_bucket.as_deref() {
        match current_usage {
            Usage::Works => ledger.mark_works(bucket, now_ms()),
            Usage::QuotaLimited => ledger.mark_quota(bucket, now_ms()),
            Usage::IpBlocked => ledger.mark_ip_blocked(bucket, now_ms()),
            Usage::NonIpRefusal | Usage::Unverified => ledger.mark_seen(bucket, now_ms()),
        }
        ledger.save(&ledger_path)?;
    }
    if current_usage == Usage::Works && !force_rotation {
        return Ok(false);
    }
    if targets.len() == 1 {
        return Err(ssh_single_host_rotation_error(&active));
    }
    if force_rotation && old_bucket.is_none() {
        return Err("could not determine the current IP bucket; forced rotation requires a different IP bucket".into());
    }
    let candidates = ssh_rotation_candidates(&targets, &active);
    let mut last_error = format!(
        "SSH rotation tried {} other target(s) without finding a verified free-usage exit",
        candidates.len()
    );
    for target in candidates {
        match try_ssh_candidate(
            base,
            config,
            target,
            old_bucket.as_deref(),
            force_rotation,
            &mut ledger,
            &ledger_path,
            live,
            managed,
        ) {
            Ok(Some(new_port)) => {
                config.ssh_active = target.raw.clone();
                if let Some(port) = new_port {
                    config.ssh_port = port;
                }
                return Ok(true);
            }
            Ok(None) => continue,
            Err(error) if is_non_ip_refusal_error(&error) => return Err(error),
            Err(error) => {
                last_error = error;
            }
        }
    }
    Err(last_error)
}

pub(crate) fn activate_ssh_for_failover(
    base: &Path,
    config: &mut Config,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<(), String> {
    if live.is_some() && managed.is_none() {
        return Err("live SSH failover requires ownership of its managed process".into());
    }
    let targets = parse_ssh_targets(&config.ssh_targets)?;
    let active = ssh_active_target(config)?;
    let mut ordered = vec![active.clone()];
    for candidate in ssh_rotation_candidates(&targets, &active) {
        ordered.push(candidate.clone());
    }
    let ledger_path = base.join("egress-ledger.json");
    let mut ledger = Ledger::load(&ledger_path);
    let mut last_error = format!(
        "SSH failover tried {} target(s) without finding a verified free-usage exit",
        ordered.len()
    );
    for target in &ordered {
        match try_ssh_candidate(
            base,
            config,
            target,
            None,
            false,
            &mut ledger,
            &ledger_path,
            live,
            managed,
        ) {
            Ok(Some(new_port)) => {
                config.ssh_active = target.raw.clone();
                if let Some(port) = new_port {
                    config.ssh_port = port;
                }
                return Ok(());
            }
            Ok(None) => continue,
            Err(error) if is_non_ip_refusal_error(&error) => return Err(error),
            Err(error) => {
                last_error = error;
            }
        }
    }
    Err(last_error)
}

#[allow(clippy::too_many_arguments)]
fn try_ssh_candidate(
    base: &Path,
    config: &Config,
    target: &SshTarget,
    old_bucket: Option<&str>,
    force_rotation: bool,
    ledger: &mut Ledger,
    ledger_path: &Path,
    live: Option<&Arc<Gateway>>,
    managed: Option<&Arc<Mutex<ManagedTunnelState>>>,
) -> Result<Option<Option<u16>>, String> {
    let key = target.candidate_id();
    let now = now_ms();
    if ledger.candidate_cooling(&key, now) {
        return Ok(None);
    }
    let port = free_loopback_port()?;
    let candidate = match start_ssh(target, port) {
        Ok(process) => process,
        Err(error) => {
            ledger.mark_candidate_failure(&key, now);
            ledger.save(ledger_path)?;
            return Err(error);
        }
    };
    let upstream = socks_upstream(candidate.port);
    let stable = match verify_stable_exit_with_upstream(&upstream, STABLE_TRACE_BUDGET) {
        Ok(stable) => stable,
        Err(error) => {
            cool_candidate_for_stability_error(ledger, &key, now, &error);
            ledger.save(ledger_path)?;
            return Err(format!(
                "SSH target {} failed trace: {error}",
                target.redacted()
            ));
        }
    };
    if (force_rotation && old_bucket == Some(stable.bucket.as_str()))
        || ledger.bucket_cooling_reason(&stable.bucket, now).is_some()
    {
        return Ok(None);
    }
    let mut trial = config.clone();
    trial.backend = Backend::Ssh;
    trial.routing = true;
    trial.ssh_active = target.raw.clone();
    trial.ssh_port = candidate.port;
    let usage = run_probe_with_upstream(base, &trial, Some(upstream))?.0;
    match usage {
        Usage::Works => {
            ledger.mark_candidate_ok(&key);
            ledger.mark_works(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            let promoted_port = match (live, managed) {
                (Some(gateway), Some(owner)) => {
                    let mut guard = owner
                        .lock()
                        .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
                    Some(swap_live_ssh_route(gateway, &mut guard, candidate))
                }
                (None, Some(owner)) => {
                    let mut guard = owner
                        .lock()
                        .map_err(|_| "managed tunnel lock is poisoned".to_owned())?;
                    let port = candidate.port;
                    guard.active = Some(ManagedTunnel::Ssh(candidate));
                    Some(port)
                }
                (None, None) => {
                    drop(candidate);
                    None
                }
                (Some(_), None) => unreachable!("checked by caller"),
            };
            Ok(Some(promoted_port))
        }
        Usage::QuotaLimited => {
            ledger.mark_candidate_ok(&key);
            ledger.mark_quota(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            Err(format!(
                "SSH target {} ({}) is QuotaLimited",
                target.redacted(),
                stable.ip
            ))
        }
        Usage::IpBlocked => {
            ledger.mark_candidate_ok(&key);
            ledger.mark_ip_blocked(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            Err(format!(
                "SSH target {} ({}) is IpBlocked",
                target.redacted(),
                stable.ip
            ))
        }
        Usage::NonIpRefusal => {
            Err("the provider refused free usage for a non-IP reason; SSH rotation stopped".into())
        }
        Usage::Unverified => {
            ledger.mark_candidate_failure(&key, now_ms());
            ledger.mark_seen(&stable.bucket, now_ms());
            ledger.save(ledger_path)?;
            Err(format!(
                "SSH target {} ({}) returned Unverified",
                target.redacted(),
                stable.ip
            ))
        }
    }
}
