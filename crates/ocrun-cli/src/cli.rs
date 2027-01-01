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
#[derive(Parser)]
#[command(
    name = "ocrun",
    version,
    about = "Isolated macOS and Linux wrapper for the system OpenCode v2 CLI"
)]
pub(crate) struct Cli {
    #[arg(long, global = true)]
    pub(crate) direct: bool,
    #[arg(long, global = true, conflicts_with = "no_auto_rotate")]
    pub(crate) auto_rotate: bool,
    #[arg(long, global = true, conflicts_with = "auto_rotate")]
    pub(crate) no_auto_rotate: bool,
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}
#[derive(Subcommand)]
pub(crate) enum Commands {
    Run(RunArgs),
    Rotate {
        #[arg(long, value_enum)]
        force_backend: Option<Backend>,
        #[arg(long)]
        force: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Probe {
        #[arg(long, conflicts_with = "set_model")]
        model: Option<String>,
        #[arg(long = "set-model", value_name = "MODEL", conflicts_with = "model")]
        set_model: Option<String>,
    },
    Models {
        #[arg(
            long,
            global = true,
            default_value = "opencode",
            value_name = "PROVIDER"
        )]
        provider: String,
        #[arg(long, conflicts_with = "free")]
        all: bool,
        #[arg(long)]
        free: bool,
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<ModelsAction>,
    },
    Bench {
        #[arg(long, value_name = "ID,...")]
        models: Option<String>,
        #[arg(long)]
        all_free: bool,
        #[arg(long, default_value_t = 30, value_name = "SECS")]
        timeout: u64,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        verbose: bool,
    },
    Backend {
        backend: Backend,
    },
    Routing {
        #[command(subcommand)]
        command: RoutingCommand,
    },
    AutoRotate {
        mode: RoutingMode,
    },
    Proxy {
        #[command(subcommand)]
        command: ProxyCommand,
    },
    Ssh {
        #[command(subcommand)]
        command: SshCommand,
    },
    Wireproxy {
        #[command(subcommand)]
        command: WireproxyCommand,
    },
    Failover {
        #[command(subcommand)]
        command: FailoverCommand,
    },
    Bypass {
        #[command(subcommand)]
        command: BypassCommand,
    },
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    Tor {
        #[arg(long, default_value_t = 9050)]
        port: u16,
        #[arg(long)]
        control_port: Option<u16>,
        #[arg(long, default_value = "")]
        password: String,
    },
    Wg {
        conf_path: PathBuf,
    },
    Repair,
    Ledger {
        #[arg(value_enum)]
        action: Option<LedgerAction>,
    },
    InitCommand,
    Purge {
        #[arg(long)]
        include_global: bool,
    },
}
#[derive(Args)]
pub(crate) struct RunArgs {
    #[arg(last = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}
#[derive(Clone, Subcommand)]
pub(crate) enum ModelsAction {
    Keep {
        #[arg(required = true, value_name = "MODEL_ID")]
        model_ids: Vec<String>,
    },
    Hide {
        #[arg(required = true, value_name = "MODEL_ID")]
        model_ids: Vec<String>,
    },
    Show {
        #[arg(required = true, value_name = "MODEL_ID")]
        model_ids: Vec<String>,
    },
    Tag {
        model_id: String,
        label: String,
    },
    Reset,
    HideProvider {
        provider: String,
    },
    ShowProvider {
        provider: String,
    },
}
#[derive(Subcommand)]
pub(crate) enum ProxyCommand {
    Set { url_or_file: String },
}
#[derive(Subcommand)]
pub(crate) enum SshCommand {
    Set {
        #[arg(required = true, allow_hyphen_values = true)]
        hosts: Vec<String>,
    },
    Clear,
    Show,
}
#[derive(Subcommand)]
pub(crate) enum WireproxyCommand {
    Add {
        #[arg(required = true, allow_hyphen_values = true)]
        paths: Vec<String>,
    },
    Remove {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    Clear,
    Show,
    SingleSession {
        mode: RoutingMode,
    },
}
#[derive(Subcommand)]
pub(crate) enum FailoverCommand {
    Set { targets: String },
    Off,
    Show,
}
#[derive(Subcommand)]
pub(crate) enum BypassCommand {
    Add {
        #[arg(allow_hyphen_values = true)]
        pattern: String,
    },
    Remove {
        #[arg(allow_hyphen_values = true)]
        pattern: String,
    },
    Clear,
    Show,
}
#[derive(Subcommand)]
pub(crate) enum ProfileCommand {
    On,
    Off,
    /// Import a Markdown profile, defaulting the model prefix to its filename stem.
    Add {
        #[arg(value_name = "FILE.md", allow_hyphen_values = true)]
        path: String,
        #[arg(allow_hyphen_values = true)]
        model_prefix: Option<String>,
    },
    Set {
        #[arg(allow_hyphen_values = true)]
        model_prefix: String,
        #[arg(allow_hyphen_values = true)]
        path: String,
    },
    Unset {
        #[arg(allow_hyphen_values = true)]
        model_prefix: String,
    },
    Clear,
    Show,
    Repo {
        #[command(subcommand)]
        command: ProfileRepoCommand,
    },
    Sync,
}
#[derive(Subcommand)]
pub(crate) enum ProfileRepoCommand {
    Set {
        #[arg(allow_hyphen_values = true)]
        repo: String,
        #[arg(long = "ref", default_value = "main", allow_hyphen_values = true)]
        git_ref: String,
        #[arg(
            long = "manifest",
            default_value = "manifest.json",
            allow_hyphen_values = true
        )]
        manifest_path: String,
    },
    Show,
    Clear,
    Pin {
        #[arg(allow_hyphen_values = true)]
        model_prefix: String,
        #[arg(allow_hyphen_values = true)]
        repo_path: String,
    },
    Unpin {
        #[arg(allow_hyphen_values = true)]
        model_prefix: String,
    },
}
#[derive(Subcommand)]
pub(crate) enum RoutingCommand {
    On,
    Off,
    Scope { scope: RouteScope },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum RoutingMode {
    On,
    Off,
}
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum LedgerAction {
    Clear,
}
