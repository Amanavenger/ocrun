#![allow(unused_imports)]

mod auto_limit;
mod backends;
mod bench;
mod cli;
mod config;
mod control;
mod engine;
mod models;
mod probe;
mod profiles;
mod purge;
mod status;
mod trace;

pub(crate) use auto_limit::*;
pub(crate) use backends::*;
pub(crate) use bench::*;
pub(crate) use cli::*;
pub(crate) use config::*;
pub(crate) use control::*;
pub(crate) use engine::*;
pub(crate) use models::*;
pub(crate) use probe::*;
pub(crate) use profiles::*;
pub(crate) use purge::*;
pub(crate) use status::*;
pub(crate) use trace::*;

use clap::Parser;
use ocrun_egress::pool::ProxyPool;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn print_rotation_messages(purged: bool, warning: Option<&str>) {
    if purged {
        println!("isolated OpenCode free identity purged (backup saved)");
    }
    if let Some(warning) = warning {
        eprintln!("ocrun: rotation succeeded but {warning}");
    }
}

pub(crate) fn apply_bypass_command(
    base: &Path,
    config: &mut Config,
    command: BypassCommand,
    timeout: std::time::Duration,
) -> Result<String, String> {
    match command {
        BypassCommand::Add { pattern } => {
            let normalized = ocrun_egress::bypass::normalize_bypass_pattern(&pattern)?;
            config.direct_bypass = update_config(base, |saved| {
                saved.direct_bypass.push(normalized.clone());
                let bypass = ocrun_egress::bypass::BypassList::from_patterns(std::mem::take(
                    &mut saved.direct_bypass,
                ))?;
                saved.direct_bypass = bypass.patterns().to_vec();
                Ok(saved.direct_bypass.clone())
            })?;
            Ok(
                match push_live_bypass_with_timeout(base, &config.direct_bypass, timeout)? {
                    LiveBypassSync::Applied => {
                        format!("direct bypass added (applied live): {normalized}")
                    }
                    LiveBypassSync::Offline => format!("direct bypass added: {normalized}"),
                    LiveBypassSync::Busy => format!(
                        "direct bypass added: {normalized} (saved; live session busy, retry after rotation or restart to apply live)"
                    ),
                },
            )
        }
        BypassCommand::Remove { pattern } => {
            let normalized = ocrun_egress::bypass::normalize_bypass_pattern(&pattern)?;
            let removed = update_config(base, |saved| {
                let before = saved.direct_bypass.len();
                saved.direct_bypass.retain(|entry| entry != &normalized);
                config.direct_bypass.clone_from(&saved.direct_bypass);
                Ok(saved.direct_bypass.len() != before)
            })?;
            let sync = push_live_bypass_with_timeout(base, &config.direct_bypass, timeout)?;
            if !removed {
                return Ok(format!("direct bypass not found: {normalized}"));
            }
            Ok(match sync {
                LiveBypassSync::Applied => {
                    format!("direct bypass removed (applied live): {normalized}")
                }
                LiveBypassSync::Offline => format!("direct bypass removed: {normalized}"),
                LiveBypassSync::Busy => format!(
                    "direct bypass removed: {normalized} (saved; live session busy, retry after rotation or restart to apply live)"
                ),
            })
        }
        BypassCommand::Clear => {
            config.direct_bypass.clear();
            update_config(base, |saved| {
                saved.direct_bypass.clear();
                Ok(())
            })?;
            Ok(
                match push_live_bypass_with_timeout(base, &config.direct_bypass, timeout)? {
                    LiveBypassSync::Applied => "direct bypass cleared (applied live)".to_owned(),
                    LiveBypassSync::Offline => "direct bypass cleared".to_owned(),
                    LiveBypassSync::Busy => {
                        "direct bypass cleared (saved; live session busy, retry after rotation or restart to apply live)".to_owned()
                    }
                },
            )
        }
        BypassCommand::Show => {
            if config.direct_bypass.is_empty() {
                Ok("direct bypass: none".to_owned())
            } else {
                Ok(format!(
                    "direct bypass: {}",
                    config.direct_bypass.join(", ")
                ))
            }
        }
    }
}

pub(crate) fn print_rotation_result_with_failover(
    backend: Backend,
    rotated: bool,
    generation: Option<u64>,
    active_failover: Option<FailoverTarget>,
) {
    if let Some(target) = active_failover {
        if let Some(generation) = generation {
            println!(
                "primary {backend} exhausted; failed over to {target} (generation {generation})"
            );
        } else {
            println!("primary {backend} exhausted; failover verified through {target}");
            println!("note: primary backend remains {backend} in egress.json");
        }
        return;
    }
    if backend == Backend::Usque {
        if rotated {
            if let Some(generation) = generation {
                println!("rotated and verified through usque (generation {generation})");
            } else {
                println!("rotated and verified through usque");
                println!(
                    "note: usque-config.json was refreshed; the temporary verified tunnel closed on exit, and the next ocrun launch will open a new connection that may land on a different IP"
                );
            }
        } else {
            println!("current route is already verified through usque");
        }
    } else if rotated {
        println!("rotated and verified through {backend}");
    } else {
        println!("current route is already verified through {backend}");
    }
}

fn print_profile_sync_report(report: &RemoteSyncReport) -> Result<(), String> {
    println!(
        "profile sync ({}@{}): {} updated, {} unchanged, {} failed ({} mapped, {} cached)",
        report.repo,
        report.git_ref,
        report.updated,
        report.unchanged,
        report.failed,
        report.mappings,
        report.cached
    );
    if report.failed > 0 {
        if !report.last_error.is_empty() {
            println!("last error: {}", report.last_error);
        }
        return Err(format!("profile sync incomplete: {} failed", report.failed));
    }
    Ok(())
}

fn main() {
    if let Err(err) = execute(Cli::parse()) {
        eprintln!("ocrun: {err}");
        std::process::exit(1);
    }
}

fn execute(cli: Cli) -> Result<(), String> {
    let base = base_dir()?;
    ensure_dirs(&base)?;
    let mut config = if config_path(&base).exists() {
        load_config(&base)?
    } else {
        update_config(&base, |saved| Ok(saved.clone()))?
    };
    let direct = cli.direct;
    match cli
        .command
        .unwrap_or(Commands::Run(RunArgs { args: Vec::new() }))
    {
        Commands::Run(args) => {
            if cli.auto_rotate {
                config.auto_rotate = true;
            } else if cli.no_auto_rotate {
                config.auto_rotate = false;
            }
            run(&base, &config, direct, args)
        }
        Commands::Rotate {
            force_backend,
            force,
        } => rotate_with_force(&base, &mut config, force_backend, force),
        Commands::Status { json } => status(&base, &config, json),
        Commands::Probe { model, set_model } => {
            if let Some(model) = set_model {
                update_config(&base, |saved| {
                    saved.probe_model = model.clone();
                    Ok(())
                })?;
                println!("probe model saved: {model}");
                return Ok(());
            }
            let report = probe_with_model_report(&base, &config, model.as_deref())?;
            if !report.fallback_model.is_empty() {
                println!("probe model fallback: {}", report.fallback_model);
            }
            for (label, info) in [("IPv4", report.trace_v4), ("IPv6", report.trace_v6)] {
                if let Some(info) = info {
                    let colo = info
                        .colo
                        .as_deref()
                        .map(|c| format!(" colo={c}"))
                        .unwrap_or_default();
                    println!("{label} trace: {} warp={}{colo}", info.ip, info.warp);
                }
            }
            println!("{}", report.usage.label());
            std::process::exit(report.usage.exit_code());
        }
        Commands::Models {
            provider,
            all,
            free,
            refresh,
            json,
            action,
        } => models_command(
            &base,
            &config,
            ModelsOptions {
                provider,
                all,
                free,
                refresh,
                as_json: json,
                action,
            },
        ),
        Commands::Bench {
            models,
            all_free,
            timeout,
            json,
            verbose,
        } => bench_command(&base, &config, models, all_free, timeout, json, verbose),
        Commands::Backend { backend } => {
            update_config(&base, |saved| {
                saved.backend = backend;
                Ok(())
            })?;
            println!("backend: {backend}");
            Ok(())
        }
        Commands::Routing { command } => match command {
            RoutingCommand::On => routing(&base, &mut config, RoutingMode::On),
            RoutingCommand::Off => routing(&base, &mut config, RoutingMode::Off),
            RoutingCommand::Scope { scope } => {
                update_config(&base, |saved| {
                    saved.route_scope = scope;
                    Ok(())
                })?;
                let sync = push_live_policy(
                    &base,
                    json!({"method":"set_scope","routeScope":scope}),
                    CTL_TIMEOUT,
                )?;
                println!("route scope: {scope}");
                if sync == LiveBypassSync::Busy {
                    eprintln!("ocrun: scope saved; live session busy, retry or restart to apply");
                }
                Ok(())
            }
        },
        Commands::AutoRotate { mode } => {
            config.auto_rotate = matches!(mode, RoutingMode::On);
            update_config(&base, |saved| {
                saved.auto_rotate = config.auto_rotate;
                Ok(())
            })?;
            println!(
                "auto-rotate: {}",
                if config.auto_rotate { "on" } else { "off" }
            );
            Ok(())
        }
        Commands::Proxy {
            command: ProxyCommand::Set { url_or_file },
        } => {
            let data = if Path::new(&url_or_file).is_file() {
                fs::read_to_string(&url_or_file)
                    .map_err(|e| format!("could not read proxy pool file: {e}"))?
            } else {
                url_or_file
            };
            let pool = ProxyPool::parse(&data)?;
            update_config(&base, |config| {
                config.proxy_pool = data.trim().to_owned();
                config.proxy_active = pool.initial(
                    Some(&config.proxy_active),
                    &ocrun_egress::pool::new_session_token(),
                );
                config.backend = Backend::Proxy;
                Ok(())
            })?;
            println!(
                "proxy pool saved ({} candidate{})",
                pool.len(),
                if pool.len() == 1 { "" } else { "s" }
            );
            Ok(())
        }
        Commands::Ssh { command } => match command {
            SshCommand::Set { hosts } => {
                let (targets, next_active) =
                    update_config(&base, |saved| apply_ssh_set(saved, &hosts))?;
                println!(
                    "ssh targets saved ({} host{}; active: {})",
                    targets.len(),
                    if targets.len() == 1 { "" } else { "s" },
                    next_active.redacted()
                );
                Ok(())
            }
            SshCommand::Clear => {
                update_config(&base, |config| {
                    config.ssh_targets.clear();
                    config.ssh_active.clear();
                    config.ssh_port = 0;
                    Ok(())
                })?;
                println!("ssh targets cleared");
                Ok(())
            }
            SshCommand::Show => {
                if config.ssh_targets.is_empty() {
                    println!("ssh targets: none configured");
                    return Ok(());
                }
                let targets = parse_ssh_targets(&config.ssh_targets)?;
                let active = ssh_active_target(&config)?;
                println!(
                    "ssh targets ({}): {}",
                    targets.len(),
                    targets
                        .iter()
                        .map(SshTarget::redacted)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                println!("ssh active: {}", active.redacted());
                Ok(())
            }
        },
        Commands::Wireproxy { command } => match command {
            WireproxyCommand::Add { paths } => {
                let imported =
                    update_config(&base, |saved| apply_wireproxy_add(&base, saved, &paths))?;
                println!(
                    "wireproxy profile{} added ({}): {}",
                    if imported.len() == 1 { "" } else { "s" },
                    imported.len(),
                    imported
                        .iter()
                        .map(WireproxyProfile::redacted)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                Ok(())
            }
            WireproxyCommand::Remove { name } => {
                update_config(&base, |config| {
                    remove_wireproxy_profile(&base, &name)?;
                    if config.wireproxy_active == name {
                        let remaining = list_wireproxy_profiles(&base)?;
                        config.wireproxy_active = remaining
                            .first()
                            .map(|p| p.name.clone())
                            .unwrap_or_default();
                        config.wireproxy_port = 0;
                    }
                    Ok(())
                })?;
                println!("wireproxy profile removed: {name}");
                Ok(())
            }
            WireproxyCommand::Clear => {
                let removed = update_config(&base, |config| {
                    let removed = clear_wireproxy_profiles(&base)?;
                    config.wireproxy_active.clear();
                    config.wireproxy_port = 0;
                    Ok(removed)
                })?;
                println!("wireproxy profiles cleared ({removed} removed)");
                Ok(())
            }
            WireproxyCommand::Show => {
                let profiles = list_wireproxy_profiles(&base)?;
                if profiles.is_empty() {
                    println!("wireproxy profiles: none configured");
                } else {
                    let active = wireproxy_active_profile(&base, &config)?;
                    println!(
                        "wireproxy profiles ({}): {}",
                        profiles.len(),
                        profiles
                            .iter()
                            .map(WireproxyProfile::redacted)
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    println!("wireproxy active: {}", active.redacted());
                }
                println!(
                    "wireproxy single-session: {}",
                    if config.wireproxy_single_session {
                        "on"
                    } else {
                        "off"
                    }
                );
                Ok(())
            }
            WireproxyCommand::SingleSession { mode } => {
                config.wireproxy_single_session = matches!(mode, RoutingMode::On);
                update_config(&base, |saved| {
                    saved.wireproxy_single_session = config.wireproxy_single_session;
                    Ok(())
                })?;
                println!(
                    "wireproxy single-session: {}",
                    if config.wireproxy_single_session {
                        "on"
                    } else {
                        "off"
                    }
                );
                Ok(())
            }
        },
        Commands::Failover { command } => match command {
            FailoverCommand::Set { targets } => {
                let order = parse_failover_order(&targets)?;
                update_config(&base, |saved| {
                    saved.failover_order = order.clone();
                    Ok(())
                })?;
                println!("failover order: {}", format_failover_order(&order));
                Ok(())
            }
            FailoverCommand::Off => {
                update_config(&base, |saved| {
                    saved.failover_order.clear();
                    Ok(())
                })?;
                println!("failover: off");
                Ok(())
            }
            FailoverCommand::Show => {
                if config.failover_order.is_empty() {
                    println!("failover: off");
                } else {
                    println!(
                        "failover: {}",
                        format_failover_order(&config.failover_order)
                    );
                }
                Ok(())
            }
        },
        Commands::Bypass { command } => {
            println!(
                "{}",
                apply_bypass_command(&base, &mut config, command, CTL_TIMEOUT)?
            );
            Ok(())
        }
        Commands::Profile { command } => match command {
            ProfileCommand::On => {
                set_profiles_enabled(&base, true)?;
                println!("profiles: on");
                Ok(())
            }
            ProfileCommand::Off => {
                set_profiles_enabled(&base, false)?;
                println!("profiles: off");
                Ok(())
            }
            ProfileCommand::Add { path, model_prefix } => {
                let (prefix, name, bytes) =
                    add_profile_mapping(&base, &path, model_prefix.as_deref())?;
                println!("profile mapped: {prefix} -> {name} ({bytes} bytes)");
                Ok(())
            }
            ProfileCommand::Set { model_prefix, path } => {
                let (prefix, name, bytes) = set_profile_mapping(&base, &model_prefix, &path)?;
                println!("profile mapped: {prefix} -> {name} ({bytes} bytes)");
                Ok(())
            }
            ProfileCommand::Unset { model_prefix } => {
                let prefix = unset_profile_mapping(&base, &model_prefix)?;
                println!("profile unmapped: {prefix}");
                Ok(())
            }
            ProfileCommand::Clear => {
                let removed = clear_profiles(&base)?;
                println!("profiles cleared ({removed} removed)");
                Ok(())
            }
            ProfileCommand::Show => {
                print!("{}", format_profiles_summary(&base));
                Ok(())
            }
            ProfileCommand::Repo { command } => match command {
                ProfileRepoCommand::Set {
                    repo,
                    git_ref,
                    manifest_path,
                } => {
                    let saved = set_profile_repo(&base, &repo, &git_ref, &manifest_path)?;
                    println!(
                        "profile repo saved: {}@{} (manifest: {})",
                        saved.repo, saved.git_ref, saved.manifest_path
                    );
                    Ok(())
                }
                ProfileRepoCommand::Show => {
                    print!("{}", format_profile_repo_summary(&base));
                    Ok(())
                }
                ProfileRepoCommand::Clear => {
                    let removed = clear_profile_repo(&base)?;
                    if removed {
                        println!("profile repo cleared");
                    } else {
                        println!("profile repo: none configured");
                    }
                    Ok(())
                }
                ProfileRepoCommand::Pin {
                    model_prefix,
                    repo_path,
                } => {
                    let (prefix, rel) = pin_remote_profile(&base, &model_prefix, &repo_path)?;
                    println!("profile repo pinned: {prefix} -> {rel}");
                    Ok(())
                }
                ProfileRepoCommand::Unpin { model_prefix } => {
                    let prefix = unpin_remote_profile(&base, &model_prefix)?;
                    println!("profile repo unpinned: {prefix}");
                    Ok(())
                }
            },
            ProfileCommand::Sync => print_profile_sync_report(&sync_remote_profiles(&base)?),
        },
        Commands::Tor {
            port,
            control_port,
            password,
        } => {
            let tor_port = update_config(&base, |config| {
                config.tor_socks_port = port;
                config.tor_port = control_port.unwrap_or_else(|| tor_control_port(port));
                config.tor_password = password;
                config.backend = Backend::Tor;
                Ok(config.tor_port)
            })?;
            println!(
                "Tor SOCKS port configured on 127.0.0.1:{port} (control port {})",
                tor_port
            );
            Ok(())
        }
        Commands::Wg { conf_path } => {
            let canonical = wireguard::validate_and_canonicalize(&conf_path)?;
            update_config(&base, |config| {
                config.wireguard_conf = canonical.to_string_lossy().into_owned();
                config.backend = Backend::Wireguard;
                Ok(())
            })?;
            println!("WireGuard config validated and saved");
            Ok(())
        }
        Commands::Repair => repair_warp(&base),
        Commands::Ledger { action } => ledger_command(&base, action),
        Commands::InitCommand => init_command(&base),
        Commands::Purge { include_global } => {
            let n = purge_free_identity(&base, include_global)?;
            println!(
                "{}",
                if n {
                    "isolated OpenCode free identity removed; backup saved"
                } else {
                    "no OpenCode free identity found"
                }
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
