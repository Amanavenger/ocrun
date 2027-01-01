use super::*;
use clap::ValueEnum;
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{Ledger, candidate_key, now_ms};
use ocrun_egress::proxy::ProxySpec;
use rusqlite::Connection;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static OPENCODE_CONTRACT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
struct OpenCodeContractProfile {
    base: PathBuf,
    cleaned: bool,
}

#[cfg(unix)]
impl OpenCodeContractProfile {
    fn new() -> Self {
        let sequence = OPENCODE_CONTRACT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let base = PathBuf::from("/tmp").join(format!("oc{:x}{:x}", std::process::id(), sequence));
        ensure_dirs(&base).expect("create temporary isolated OpenCode profile");
        ensure_isolated_service_port(&base).expect("assign an isolated service port");
        Self {
            base,
            cleaned: false,
        }
    }

    fn run(&self, binary: &Path, args: &[&str]) -> CapturedProcess {
        let mut command = Command::new(binary);
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.base)
            .env("OCRUN_HOME", &self.base)
            .env("XDG_CONFIG_HOME", engine_dir(&self.base, "config"))
            .env("XDG_DATA_HOME", engine_dir(&self.base, "data"))
            .env("XDG_STATE_HOME", engine_dir(&self.base, "state"))
            .env("XDG_CACHE_HOME", engine_dir(&self.base, "cache"))
            .env("TERM", "dumb")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        run_timed_output(&mut command, Duration::from_secs(90))
            .expect("run isolated OpenCode contract command")
    }

    fn cleanup(&mut self) {
        let state = engine_dir(&self.base, "state").join("opencode");
        let pids = ["service.json", "service-local.json"]
            .iter()
            .filter_map(|name| isolated_service_pid(&state.join(name)))
            .collect::<Vec<_>>();
        stop_isolated_engine(&self.base);
        for pid in pids {
            assert!(
                process_name(&pid.to_string()).is_none(),
                "temporary OpenCode service process remained after cleanup"
            );
        }
        self.cleaned = true;
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[cfg(unix)]
impl Drop for OpenCodeContractProfile {
    fn drop(&mut self) {
        if !self.cleaned {
            stop_isolated_engine(&self.base);
            let _ = fs::remove_dir_all(&self.base);
        }
    }
}

#[cfg(unix)]
fn opencode_contract_binary() -> PathBuf {
    resolve_opencode().expect("the ignored live contract tests require opencode")
}

#[cfg(unix)]
fn isolated_test_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, SYSTEM_OPENCODE_SERVICE_PORT);
    drop(listener);
    port
}

#[test]
fn models_and_bench_cli_options_parse() {
    let models = Cli::try_parse_from(["ocrun", "models", "--all", "--refresh", "--json"]).unwrap();
    assert!(matches!(
        models.command,
        Some(Commands::Models {
            provider,
            all: true,
            free: false,
            refresh: true,
            json: true,
            action: None,
        }) if provider == "opencode"
    ));

    let keep = Cli::try_parse_from(["ocrun", "models", "keep", "one", "two"]).unwrap();
    assert!(matches!(
        keep.command,
        Some(Commands::Models {
            provider,
            action: Some(ModelsAction::Keep { model_ids }),
            ..
        }) if provider == "opencode" && model_ids == ["one", "two"]
    ));

    let provider_flag = Cli::try_parse_from([
        "ocrun",
        "models",
        "--provider",
        "kilo",
        "keep",
        "kilo/model-a",
    ])
    .unwrap();
    assert!(matches!(
        provider_flag.command,
        Some(Commands::Models {
            provider,
            action: Some(ModelsAction::Keep { model_ids }),
            ..
        }) if provider == "kilo" && model_ids == ["kilo/model-a"]
    ));

    let provider_after =
        Cli::try_parse_from(["ocrun", "models", "keep", "model-a", "--provider", "kilo"]).unwrap();
    assert!(matches!(
        provider_after.command,
        Some(Commands::Models { provider, .. }) if provider == "kilo"
    ));

    assert!(matches!(
        Cli::try_parse_from(["ocrun", "models", "--provider", "custom", "--free"])
            .unwrap().command,
        Some(Commands::Models { provider, free: true, all: false, .. }) if provider == "custom"
    ));

    assert!(matches!(
        Cli::try_parse_from(["ocrun", "models", "hide-provider", "kilo"])
            .unwrap().command,
        Some(Commands::Models { action: Some(ModelsAction::HideProvider { provider }), .. })
            if provider == "kilo"
    ));

    let bench = Cli::try_parse_from([
        "ocrun",
        "bench",
        "--models",
        "one,two",
        "--timeout",
        "17",
        "--json",
    ])
    .unwrap();
    assert!(matches!(
        bench.command,
        Some(Commands::Bench {
            models: Some(models),
            all_free: false,
            timeout: 17,
            json: true,
            verbose: false,
        }) if models == "one,two"
    ));
}

#[test]
fn bench_discriminating_graders_accept_exact_answers_and_reject_near_misses() {
    let json = r#"{"activeNames":["pear","fig"],"totalQty":10,"activeCount":2,"hasInactive":true,"summary":{"firstActive":"pear","maxQty":5}}"#;

    assert!(grade_bug_trace("```text\n1,4\n```"));
    assert!(!grade_bug_trace("1,5"));
    assert!(grade_strict_json(json));
    assert!(grade_strict_json(&format!("```json\n{json}\n```")));
    assert!(!grade_strict_json(
        r#"{"activeNames":["pear","fig"],"totalQty":10,"activeCount":2,"hasInactive":true,"summary":{"firstActive":"pear","maxQty":4}}"#
    ));
    assert!(grade_logic("Reasoning omitted\n c, d, e | 0! "));
    assert!(!grade_logic("C,D,E|1"));
}

#[cfg(unix)]
#[test]
#[ignore = "requires the real OpenCode CLI; uses isolated temporary XDG state"]
fn live_opencode_models_standalone_outputs_parseable_provider_model_ids() {
    let binary = opencode_contract_binary();
    let mut profile = OpenCodeContractProfile::new();
    let output = profile.run(&binary, &["models", "--standalone"]);
    assert!(!output.timed_out, "OpenCode model catalog timed out");
    assert!(output.status_ok, "OpenCode model catalog command failed");
    let models = parse_catalog_output(&output.text);
    assert!(
        !models.is_empty(),
        "OpenCode emitted no parseable model IDs"
    );
    assert!(models.iter().all(|model| {
        model
            .id
            .split_once('/')
            .is_some_and(|(provider, model_id)| !provider.is_empty() && !model_id.is_empty())
    }));
    profile.cleanup();
}

#[cfg(unix)]
#[test]
#[ignore = "requires the real OpenCode CLI; uses isolated temporary XDG state"]
fn live_opencode_run_help_documents_format_and_standalone() {
    let binary = opencode_contract_binary();
    let mut profile = OpenCodeContractProfile::new();
    let output = profile.run(&binary, &["run", "--help"]);
    assert!(!output.timed_out, "OpenCode run help timed out");
    assert!(output.status_ok, "OpenCode run help command failed");
    assert!(output.text.contains("--format"));
    assert!(output.text.contains("--standalone"));
    profile.cleanup();
}

#[cfg(unix)]
#[test]
#[ignore = "requires the real OpenCode CLI; uses isolated temporary XDG state"]
fn live_opencode_service_port_set_and_get_use_isolated_config() {
    let binary = opencode_contract_binary();
    let mut profile = OpenCodeContractProfile::new();
    let port = isolated_test_port().to_string();
    let set = profile.run(&binary, &["service", "set", "port", &port]);
    assert!(!set.timed_out, "OpenCode service set port timed out");
    assert!(set.status_ok, "OpenCode service set port failed");
    let get = profile.run(&binary, &["service", "get", "port"]);
    assert!(!get.timed_out, "OpenCode service get port timed out");
    assert!(get.status_ok, "OpenCode service get port failed");
    assert!(get.text.split_whitespace().any(|token| {
        token.trim_matches(|character: char| !character.is_ascii_digit()) == port.as_str()
    }));
    profile.cleanup();
}

#[test]
fn kilo_nested_model_ids_preserve_slashes_and_free_suffixes() {
    let output = [
        "kilo/particle-ai/particle-1:free",
        "kilo/~recursive/flint-latest:free",
        "kilo/nvidia/nemotron-3-ultra-550b-a55b:free",
        "kilo/upstage/solar-mini-4-5-free",
        "kilo/kilo-auto/free",
        "kilo/paid/model-v2",
    ]
    .join("\n");
    let catalog = parse_catalog_output(&output)
        .into_iter()
        .filter(|model| model.id.starts_with("kilo/"))
        .collect::<Vec<_>>();

    assert_eq!(catalog[0].id, "kilo/particle-ai/particle-1:free");
    assert_eq!(catalog[1].id, "kilo/~recursive/flint-latest:free");
    assert_eq!(catalog[2].id, "kilo/nvidia/nemotron-3-ultra-550b-a55b:free");
    assert_eq!(catalog[3].id, "kilo/upstage/solar-mini-4-5-free");
    assert_eq!(catalog[4].id, "kilo/kilo-auto/free");
    assert!(catalog[..5].iter().all(CatalogModel::is_free));
    assert!(!catalog[5].is_free());
}

#[test]
fn kilo_keep_disables_paid_and_unkept_free_nested_models_only() {
    let base = std::env::temp_dir().join(format!("ockeep-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_path = engine_dir(&base, "config")
        .join("opencode")
        .join("opencode.jsonc");
    fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    fs::write(
        &config_path,
        r#"{"providers":{"opencode":{"models":{"keep":{"name":"OpenCode tag"}}},"kilo":{}}}"#,
    )
    .unwrap();
    let catalog = parse_catalog_output(
        "kilo/particle-ai/particle-1:free\nkilo/~recursive/flint-latest:free\nkilo/kilo-auto/free\nkilo/paid/model-v2",
    )
    .into_iter()
    .filter(|model| model.id.starts_with("kilo/"))
    .collect::<Vec<_>>();

    apply_model_action(
        &base,
        "kilo",
        ModelsAction::Keep {
            model_ids: vec!["particle-ai/particle-1:free".into()],
        },
        &catalog,
    )
    .unwrap();
    let text = fs::read_to_string(&config_path).unwrap();
    let config: Value = serde_json::from_str(&text).unwrap();
    let models = &config["providers"]["kilo"]["models"];
    assert!(
        models["particle-ai/particle-1:free"]
            .get("disabled")
            .is_none()
    );
    assert_eq!(models["~recursive/flint-latest:free"]["disabled"], true);
    assert_eq!(models["kilo-auto/free"]["disabled"], true);
    assert_eq!(models["paid/model-v2"]["disabled"], true);
    assert_eq!(
        config["providers"]["opencode"]["models"]["keep"]["name"],
        "OpenCode tag"
    );

    let before_bad_keep = fs::read(&config_path).unwrap();
    let error = apply_model_action(
        &base,
        "kilo",
        ModelsAction::Keep {
            model_ids: vec!["typo/model".into()],
        },
        &catalog,
    )
    .unwrap_err();
    assert!(error.contains("not in the kilo catalog"));
    assert_eq!(fs::read(&config_path).unwrap(), before_bad_keep);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn probe_missing_model_detector_matches_retirement_errors_only() {
    assert!(is_missing_model_output(
        "Error: model not found: opencode/retired"
    ));
    assert!(is_missing_model_output("The model has been retired"));
    assert!(!is_missing_model_output("free usage limit reached"));
}

#[test]
fn force_rotate_and_probe_model_options_parse() {
    let rotate = Cli::try_parse_from(["ocrun", "rotate", "--force"]).unwrap();
    assert!(matches!(
        rotate.command,
        Some(Commands::Rotate { force: true, .. })
    ));

    let one_off = Cli::try_parse_from(["ocrun", "probe", "--model", "example/model"]).unwrap();
    assert!(matches!(
        one_off.command,
        Some(Commands::Probe {
            model: Some(model),
            set_model: None
        }) if model == "example/model"
    ));

    let persistent =
        Cli::try_parse_from(["ocrun", "probe", "--set-model", "example/model"]).unwrap();
    assert!(matches!(
        persistent.command,
        Some(Commands::Probe {
            model: None,
            set_model: Some(model)
        }) if model == "example/model"
    ));
}

#[test]
fn tor_control_port_defaults_follow_socks_port() {
    assert_eq!(tor_control_port(9050), 9051);
    assert_eq!(tor_control_port(9150), 9151);
}
#[test]
fn warp_port_defaults_to_40000_and_supports_configuration() {
    assert_eq!(warp_port(&Config::default()), 40000);
    let config = Config {
        warp_port: 41000,
        ..Config::default()
    };
    assert_eq!(warp_port(&config), 41000);
}

#[test]
fn usque_port_defaults_to_40000_and_zero_uses_the_default() {
    assert_eq!(usque_port(&Config::default()), 40000);
    let config = Config {
        usque_port: 0,
        ..Config::default()
    };
    assert_eq!(usque_port(&config), 40000);
    assert_eq!(
        default_usque_config_path(),
        base_dir().unwrap().join("usque-config.json")
    );
}

#[test]
fn usque_backend_serializes_with_the_expected_name() {
    assert_eq!(
        serde_json::to_value(Backend::Usque).unwrap(),
        json!("usque")
    );
    assert_eq!(Backend::from_str("usque", true).unwrap(), Backend::Usque);
}

#[test]
fn status_trace_proxy_uses_the_live_gateway_port() {
    let live = json!({"ok":true,"port":45678});
    assert_eq!(
        live_gateway_proxy(Some(&live)).as_deref(),
        Some("http://127.0.0.1:45678")
    );
    assert_eq!(live_gateway_proxy(Some(&json!({"port":null}))), None);
}

#[test]
fn rotation_ctl_response_carries_purge_status_and_warning() {
    let response = rotation_control_response(
        Backend::Usque,
        2,
        RotationOutcome {
            rotated: true,
            identity_purged: true,
            warning: Some("identity cleanup failed".into()),
            active_failover: None,
        },
    );
    assert_eq!(response["ok"], true);
    assert_eq!(response["rotated"], true);
    assert_eq!(response["backend"], "usque");
    assert_eq!(response["generation"], 2);
    assert_eq!(response["purged"], true);
    assert_eq!(response["warning"], "identity cleanup failed");
}

#[cfg(unix)]
#[test]
fn ctl_rotate_and_probe_are_forwarded_to_the_live_session() {
    use std::os::unix::net::UnixListener;

    let base = PathBuf::from("/tmp").join(format!("occtlr-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let mut rotate_requests = 0;
        for expected in ["rotate", "status", "rotate", "probe"] {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["method"], expected);
            if expected == "rotate" {
                assert_eq!(request["force"], rotate_requests == 1);
                rotate_requests += 1;
            }
            if expected == "probe" {
                assert_eq!(request["model"], "one-off-model");
            }
            let response = match expected {
                "status" => json!({"ok":true,"backend":"usque"}),
                "probe" => json!({"ok":true,"verdict":"Works"}),
                "rotate" => json!({"ok":true,"rotated":true,"backend":"usque","generation":2}),
                _ => unreachable!(),
            };
            writeln!(reader.get_mut(), "{response}").unwrap();
        }
    });

    let mut config = Config {
        backend: Backend::Usque,
        ..Config::default()
    };
    rotate(&base, &mut config, None).unwrap();
    rotate_with_force(&base, &mut config, Some(Backend::Usque), true).unwrap();
    assert_eq!(
        probe_with_model_report(&base, &config, Some("one-off-model"))
            .unwrap()
            .usage,
        Usage::Works
    );
    server.join().unwrap();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn isolated_service_port_skips_default_and_rotates_when_saved_port_is_occupied() {
    let base = std::env::temp_dir().join(format!("ocport-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let config_path = engine_dir(&base, "config").join("opencode/service.json");
    fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    fs::write(
        &config_path,
        json!({"port": SYSTEM_OPENCODE_SERVICE_PORT, "marker": "preserve"}).to_string(),
    )
    .unwrap();

    let selected = ensure_isolated_service_port(&base).unwrap();
    assert_ne!(selected, SYSTEM_OPENCODE_SERVICE_PORT);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, selected)).is_ok());

    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    fs::write(
        &config_path,
        json!({"port": occupied_port, "marker": "preserve"}).to_string(),
    )
    .unwrap();
    let rotated = ensure_isolated_service_port(&base).unwrap();
    assert_ne!(rotated, occupied_port);
    assert_ne!(rotated, SYSTEM_OPENCODE_SERVICE_PORT);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, rotated)).is_ok());
    assert_eq!(occupied.local_addr().unwrap().port(), occupied_port);
    let saved: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(saved["port"], rotated);
    assert_eq!(saved["marker"], "preserve");

    drop(occupied);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn stop_isolated_engine_never_targets_external_service_on_default_port() {
    let external_opencode = "/opt/homebrew/bin/opencode";
    assert_eq!(
        isolated_service_stop_target(4242, SYSTEM_OPENCODE_SERVICE_PORT, external_opencode, true,),
        None
    );
    assert_eq!(
        isolated_service_stop_target(4242, 49375, external_opencode, true),
        Some(4242)
    );
}

#[cfg(unix)]
#[test]
fn concurrent_config_edits_and_rotation_preserve_persistent_policy() {
    let home = OpenCodeContractProfile::new();
    let base = &home.base;
    let before = Config {
        backend: Backend::Ssh,
        routing: true,
        ssh_targets: vec!["a".into(), "b".into()],
        ssh_active: "a".into(),
        ..Config::default()
    };
    save_config(base, &before).unwrap();
    let mut session = before.clone();
    session.ssh_active = "b".into();
    session.auto_rotate = true;
    session.ssh_port = 41234;
    session.wireproxy_port = 41235;
    session.usque_port = 41236;
    thread::scope(|s| {
        for n in 0..8 {
            s.spawn(move || {
                update_config(base, |c| {
                    c.direct_bypass.push(format!("{n}.example"));
                    c.backend = Backend::Tor;
                    c.routing = false;
                    c.route_scope = RouteScope::All;
                    c.probe_model = "changed".into();
                    c.failover_order = vec![FailoverTarget::Ssh];
                    Ok(())
                })
                .unwrap()
            });
        }
        s.spawn(|| persist_rotation(base, &before, &session).unwrap());
    });
    let saved = load_config(base).unwrap();
    assert_eq!(saved.direct_bypass.len(), 8);
    assert_eq!(saved.backend, Backend::Tor);
    assert!(!saved.routing && !saved.auto_rotate);
    assert_eq!(saved.route_scope, RouteScope::All);
    assert_eq!(saved.probe_model, "changed");
    assert_eq!(saved.failover_order, [FailoverTarget::Ssh]);
    assert_eq!(saved.ssh_active, "b");
    assert_eq!(
        (saved.ssh_port, saved.wireproxy_port, saved.usque_port),
        (0, 0, before.usque_port)
    );
    update_config(base, |c| {
        c.ssh_targets.clear();
        c.ssh_active.clear();
        Ok(())
    })
    .unwrap();
    persist_rotation(base, &before, &session).unwrap();
    assert!(load_config(base).unwrap().ssh_active.is_empty());
}

#[cfg(unix)]
#[test]
fn control_owner_is_exclusive_even_without_a_listener_and_cleans_only_its_socket() {
    let home = OpenCodeContractProfile::new();
    let socket = home.base.join("ctl.sock");
    let direct = claim_session(&socket).unwrap();
    assert!(claim_session(&socket).is_err());
    assert!(bind_control_listener(&socket).is_err());
    drop(direct);
    let listener = bind_control_listener(&socket).unwrap();
    assert!(claim_session(&socket).is_err());
    fs::remove_file(&socket).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(listener);
    assert!(socket.exists());
    drop(replacement);
    drop(bind_control_listener(&socket).unwrap());
    assert!(!socket.exists());
}

#[cfg(unix)]
#[test]
fn stalled_or_oversized_control_clients_and_failed_swaps_leave_session_usable() {
    use std::os::unix::net::UnixStream;
    let home = OpenCodeContractProfile::new();
    let socket = home.base.join("ctl.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let config = Config {
        backend: Backend::Wireguard,
        ..Config::default()
    };
    let worker = start_control_with_listener(
        home.base.clone(),
        socket.clone(),
        stop.clone(),
        Some(Arc::new(Gateway::start().unwrap())),
        config,
        Some(FailoverTarget::Direct),
        Arc::new(Mutex::new(ManagedTunnelState::default())),
        Arc::new(Mutex::new(AutoLimitSnapshot::default())),
        bind_control_listener(&socket).unwrap(),
    )
    .unwrap();
    let mut stalled = UnixStream::connect(&socket).unwrap();
    stalled.write_all(b"{").unwrap();
    assert!(
        live_status(&socket, Duration::from_millis(60))
            .unwrap_err()
            .contains("busy")
    );
    let mut large = UnixStream::connect(&socket).unwrap();
    let _ = large.write_all(&vec![b' '; 65537]);
    let _ = large.write_all(b"{\"method\":\"set_scope\",\"routeScope\":\"all\"}\n");
    for method in ["swap", "rotate"] {
        let response = ctl_request_with_timeout(&socket, json!({"method":method,"config":{"backend":"proxy","routing":true},"upstream":"invalid://host"}), Duration::from_secs(3)).unwrap();
        assert_eq!(response["ok"], false);
    }
    let status = live_status(&socket, Duration::from_secs(1))
        .unwrap()
        .unwrap();
    assert_eq!(status["backend"], "wireguard");
    assert_eq!(status["routing"], false);
    assert_eq!(status["activeFailover"], "direct");
    assert_ne!(status["routeScope"], "all");
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert!(
        live_status(&socket, Duration::from_millis(60))
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn shutdown_waits_for_managed_owner_and_reaps_child() {
    let child = Command::new("sleep").arg("30").spawn().unwrap();
    let pid = child.id();
    let state = Arc::new(Mutex::new(ManagedTunnelState::new(Some(
        ManagedTunnel::Usque(ManagedUsque { child, port: 12345 }),
    ))));
    let guard = state.lock().unwrap();
    let owner = state.clone();
    let worker = thread::spawn(move || shutdown_managed_tunnels(&owner));
    thread::sleep(Duration::from_millis(550));
    drop(guard);
    worker.join().unwrap();
    assert!(!is_process_alive(pid));
}

#[cfg(unix)]
#[test]
fn second_run_refuses_live_control_owner_before_stopping_or_touching_service_file() {
    use std::os::unix::net::UnixListener;

    let base = std::env::temp_dir().join(format!("ocs{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let state = engine_dir(&base, "state").join("opencode");
    fs::create_dir_all(&state).unwrap();
    let service = state.join("service.json");
    let original = br#"{"pid":123456789,"sentinel":"keep"}"#;
    fs::write(&service, original).unwrap();
    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    let mut termination_invoked = false;
    let result = claim_control_before_stop(&socket, || termination_invoked = true);
    assert!(
        result
            .unwrap_err()
            .contains("another ocrun session already owns ctl.sock")
    );
    assert!(!termination_invoked);
    assert_eq!(fs::read(&service).unwrap(), original);

    drop(listener);
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn ctl_request_timeout_is_configurable_and_rotate_probe_timeouts_are_long() {
    use std::os::unix::net::UnixListener;

    assert_eq!(CTL_TIMEOUT, Duration::from_secs(8));
    assert_eq!(CTL_LONG_TIMEOUT, Duration::from_secs(300));
    let base = PathBuf::from("/tmp").join(format!("occtlt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        thread::sleep(Duration::from_millis(100));
        let _ = writeln!(reader.get_mut(), "{{\"ok\":true}}");
    });
    let result = ctl_request_with_timeout(
        &socket,
        json!({"method":"rotate"}),
        Duration::from_millis(20),
    );
    assert!(result.is_err());
    server.join().unwrap();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn usque_live_upstream_swap_increments_gateway_generation() {
    let gateway = Gateway::start().unwrap();
    assert_eq!(gateway.set_upstream(usque_upstream(41000)), 1);
    let generation = gateway.set_upstream(usque_upstream(41001));
    assert_eq!(generation, 2);
    assert_eq!(gateway.generation(), 2);
    gateway.drain_old(0);
    gateway.shutdown();
}

#[cfg(unix)]
#[test]
fn managed_usque_reconnect_swaps_live_route_once_before_replacing_child() {
    let gateway = Gateway::start().unwrap();
    let old_child = Command::new("sleep").arg("30").spawn().unwrap();
    let old_pid = old_child.id();
    let candidate_child = Command::new("sleep").arg("30").spawn().unwrap();
    let mut managed = ManagedTunnelState::new(Some(ManagedTunnel::Usque(ManagedUsque {
        child: old_child,
        port: 41000,
    })));
    let candidate = ManagedUsque {
        child: candidate_child,
        port: 41002,
    };

    let port = swap_live_usque_route(&gateway, &mut managed, candidate);
    assert_eq!(port, 41002);
    assert_eq!(gateway.generation(), 1);
    assert_eq!(
        gateway.upstream_redacted().as_deref(),
        Some("socks5h://127.0.0.1:41002")
    );
    assert_eq!(managed.active.as_ref().unwrap().port(), 41002);
    assert_eq!(managed.retired.len(), 1);
    assert_eq!(managed.retired[0].process.port(), 41000);
    assert!(managed.retired[0].process.is_alive());
    assert!(is_process_alive(old_pid));

    gateway.shutdown();
    drop(managed);
    assert!(!is_process_alive(old_pid));
}

#[cfg(unix)]
#[test]
fn registered_usque_candidate_is_promoted_directly_without_respawn() {
    let base = std::env::temp_dir().join(format!("ocusq-prom-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let target = base.join("usque-config.json");
    let temp = base.join(".usque-rotation-temp.json");
    let cooldown = base.join("rotation-cooldown.json");
    fs::write(&target, r#"{"id":"old"}"#).unwrap();
    fs::write(&temp, r#"{"id":"new"}"#).unwrap();
    fs::write(&cooldown, "{}").unwrap();

    // Live + managed: swaps gateway directly to the verified candidate PID/port and installs config.
    let gateway = Gateway::start().unwrap();
    let old_child = Command::new("sleep").arg("30").spawn().unwrap();
    let candidate_child = Command::new("sleep").arg("30").spawn().unwrap();
    let candidate_pid = candidate_child.id();
    let managed = Mutex::new(ManagedTunnelState::new(Some(ManagedTunnel::Usque(
        ManagedUsque {
            child: old_child,
            port: 41000,
        },
    ))));
    let candidate = ManagedUsque {
        child: candidate_child,
        port: 41007,
    };

    let promoted = promote_registered_usque_candidate(
        &base,
        &temp,
        &target,
        candidate,
        Some(&gateway),
        Some(&managed),
    )
    .unwrap();
    assert_eq!(promoted, Some(41007));
    assert_eq!(gateway.generation(), 1);
    assert_eq!(
        gateway.upstream_redacted().as_deref(),
        Some("socks5h://127.0.0.1:41007")
    );
    let active = managed.lock().unwrap();
    assert_eq!(active.active.as_ref().unwrap().port(), 41007);
    match active.active.as_ref().unwrap() {
        ManagedTunnel::Usque(proc) => assert_eq!(proc.child.id(), candidate_pid),
        ManagedTunnel::Ssh(_) | ManagedTunnel::Wireproxy(_) => panic!("expected usque tunnel"),
    }
    assert_eq!(active.retired.len(), 1);
    drop(active);
    assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"id":"new"}"#);
    assert!(!temp.exists());
    assert!(!cooldown.exists());
    gateway.shutdown();
    drop(managed);

    // Poisoned lock must not overwrite target_config.
    let temp_poison = base.join(".usque-rotation-poison.json");
    fs::write(&temp_poison, r#"{"id":"should-not-install"}"#).unwrap();
    let poisoned = Arc::new(Mutex::new(ManagedTunnelState::default()));
    let poisoned_clone = Arc::clone(&poisoned);
    let _ = thread::spawn(move || {
        let _guard = poisoned_clone.lock().unwrap();
        panic!("poison lock");
    })
    .join();
    let candidate = ManagedUsque {
        child: Command::new("sleep").arg("30").spawn().unwrap(),
        port: 41008,
    };
    let err = promote_registered_usque_candidate(
        &base,
        &temp_poison,
        &target,
        candidate,
        None,
        Some(&poisoned),
    )
    .unwrap_err();
    assert!(err.contains("poisoned"));
    assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"id":"new"}"#);
    assert!(temp_poison.exists());

    // Offline (live = None, managed = None): installs config and drops candidate cleanly.
    fs::write(&cooldown, "{}").unwrap();
    let offline_child = Command::new("sleep").arg("30").spawn().unwrap();
    let offline_candidate = ManagedUsque {
        child: offline_child,
        port: 41009,
    };
    let offline = promote_registered_usque_candidate(
        &base,
        &temp_poison,
        &target,
        offline_candidate,
        None,
        None,
    )
    .unwrap();
    assert_eq!(offline, None);
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        r#"{"id":"should-not-install"}"#
    );
    assert!(!cooldown.exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn usque_rotation_prefers_verified_reconnect_before_registration() {
    assert!(usque_reconnect_eligible(
        "old-bucket",
        "new-bucket",
        "on",
        false,
        Usage::Works,
    ));
    assert!(usque_reconnect_eligible(
        "old-bucket",
        "new-bucket",
        "plus",
        false,
        Usage::Works,
    ));
    assert!(!usque_reconnect_eligible(
        "old-bucket",
        "old-bucket",
        "on",
        false,
        Usage::Works,
    ));
    assert!(!usque_reconnect_eligible(
        "old-bucket",
        "new-bucket",
        "on",
        true,
        Usage::Works,
    ));
    assert!(!usque_reconnect_eligible(
        "old-bucket",
        "new-bucket",
        "off",
        false,
        Usage::Works,
    ));
    assert!(!usque_reconnect_eligible(
        "old-bucket",
        "new-bucket",
        "on",
        false,
        Usage::QuotaLimited,
    ));
}

#[test]
fn swap_live_route_does_not_select_an_unstarted_usque_port() {
    let base = PathBuf::from("/tmp").join(format!("ocroute-{}", std::process::id()));
    let gateway = Arc::new(Gateway::start().unwrap());
    let config = Config {
        backend: Backend::Usque,
        routing: true,
        usque_port: 40000,
        ..Config::default()
    };
    swap_live_route(&base, &config, Some(&gateway)).unwrap();
    assert_eq!(gateway.generation(), 0);
    gateway.shutdown();
}

#[cfg(unix)]
#[test]
fn routing_off_hot_switches_live_usque_gateway_to_direct() {
    let base = PathBuf::from("/tmp").join(format!("ocroff-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let gateway = Arc::new(Gateway::start().unwrap());
    gateway.set_upstream(usque_upstream(41234));
    assert_eq!(gateway.generation(), 1);
    assert!(gateway.upstream_redacted().is_some());

    let stop = Arc::new(AtomicBool::new(false));
    let mut config = Config {
        backend: Backend::Usque,
        routing: true,
        usque_port: 41234,
        ..Config::default()
    };
    let handle = start_control(
        base.clone(),
        base.join("ctl.sock"),
        Arc::clone(&stop),
        Some(Arc::clone(&gateway)),
        config.clone(),
        Arc::new(Mutex::new(ManagedTunnelState::default())),
    )
    .unwrap();

    routing(&base, &mut config, RoutingMode::Off).unwrap();
    assert!(!config.routing);
    assert_eq!(gateway.generation(), 2);
    assert!(gateway.upstream_redacted().is_none());

    let status_resp = ctl_request(&base.join("ctl.sock"), json!({"method":"status"})).unwrap();
    assert_eq!(status_resp["routing"], false);
    assert_eq!(status_resp["generation"], 2);

    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(base.join("ctl.sock"));
    gateway.shutdown();
    let _ = handle.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn busy_gateway_status_reports_rotating_instead_of_inactive() {
    let config = Config {
        backend: Backend::Usque,
        routing: true,
        ..Config::default()
    };
    let auto_rotate = AutoLimitSnapshot {
        enabled: true,
        owner_pid: Some(std::process::id()),
        last_result: Some("rotating".into()),
        ..AutoLimitSnapshot::default()
    };
    let details = StatusDetails {
        live: None,
        gateway_busy: true,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "/usr/local/bin/usque",
        usque_config_exists: true,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 1,
        max_rotations_per_hour: 30,
        auto_rotate: &auto_rotate,
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&config, &details);
    assert!(text.contains("gateway: busy (rotating)"), "{text}");
    assert!(!text.contains("gateway: inactive"), "{text}");
    assert_eq!(data["gateway"]["busy"], true);
    assert_eq!(data["gateway"]["state"], "rotating");
    assert!(data["trace"].is_null());
}

#[test]
fn macos_comm_paths_match_only_isolated_engine_basenames() {
    let comm = ["/Users", "example", ".opencode", "bin", "opencode"].join("/");
    assert!(is_isolated_engine_comm(&comm));
    assert!(is_isolated_engine_comm("/opt/homebrew/bin/OPENCODE-CLI"));
    assert!(is_isolated_engine_comm("/usr/local/bin/bun"));
    assert!(!is_isolated_engine_comm("/usr/bin/python3"));
}

#[test]
fn status_outputs_redact_credentials() {
    let config = Config {
        backend: Backend::Proxy,
        routing: true,
        proxy_active: "http://user:SUPERSECRET@proxy.example:8080".into(),
        tor_password: "TORSECRET".into(),
        ..Config::default()
    };
    let auto_rotate = AutoLimitSnapshot::default();
    let details = StatusDetails {
        live: None,
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "unavailable",
        warp_tunnel: "off",
        warp_proxy_owner: None,
        usque_binary: "not found",
        usque_config_exists: false,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: DEFAULT_MAX_ROTATIONS_PER_HOUR,
        auto_rotate: &auto_rotate,
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&config, &details);
    let json_text = data.to_string();
    for secret in ["SUPERSECRET", "TORSECRET"] {
        assert!(!text.contains(secret));
        assert!(!json_text.contains(secret));
    }
    assert!(text.contains("user:***@proxy.example:8080"));
    assert!(json_text.contains("user:***@proxy.example:8080"));
    assert!(!text.contains("WARP service:"));
    assert!(data.get("warpService").is_none());
}

#[test]
fn usque_status_shows_binary_config_warp_and_cooldown_without_warp_cli_fields() {
    let config = Config {
        backend: Backend::Usque,
        routing: true,
        ..Config::default()
    };
    let auto_rotate = AutoLimitSnapshot {
        enabled: true,
        ..AutoLimitSnapshot::default()
    };
    let trace_pair = ("2a09:bac5:40e6:a82::1".to_owned(), "on".to_owned());
    let trace_v4 = TraceInfo {
        ip: "104.28.247.83".into(),
        warp: "on".into(),
        colo: Some("DEL".into()),
    };
    let trace_v6 = TraceInfo {
        ip: "2a09:bac5:40e6:a82::1".into(),
        warp: "on".into(),
        colo: Some("DEL".into()),
    };
    let details = StatusDetails {
        live: None,
        gateway_busy: false,
        trace: Some(&trace_pair),
        trace_colo: Some("DEL"),
        trace_v4: Some(&trace_v4),
        trace_v6: Some(&trace_v6),
        warp_service: "should not appear",
        warp_tunnel: "on",
        warp_proxy_owner: Some("warp-cli"),
        usque_binary: "/opt/homebrew/bin/usque",
        usque_config_exists: true,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: Some("12:34"),
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 4,
        max_rotations_per_hour: 30,
        auto_rotate: &auto_rotate,
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&config, &details);
    assert!(text.contains("Cloudflare trace: 2a09:bac5:40e6:a82::1 warp=on colo=DEL"));
    assert!(text.contains("IPv4 trace: 104.28.247.83 warp=on colo=DEL"));
    assert!(text.contains("IPv6 trace: 2a09:bac5:40e6:a82::1 warp=on colo=DEL"));
    assert_eq!(data["trace"]["colo"], "DEL");
    assert_eq!(data["traceV4"]["ip"], "104.28.247.83");
    assert_eq!(data["traceV6"]["ip"], "2a09:bac5:40e6:a82::1");
    assert!(text.contains("auto-rotate: on (4/30 in last hour)"));
    assert_eq!(data["autoRotate"]["enabled"], true);
    assert_eq!(data["autoRotate"]["rotationsLastHour"], 4);
    assert_eq!(data["autoRotate"]["maxRotationsPerHour"], 30);
    assert!(text.contains("usque: /opt/homebrew/bin/usque (usque-config.json: exists)"));
    assert!(text.contains("WARP tunnel: on"));
    assert!(text.contains("usque cooldown: until 12:34"));
    assert!(!text.contains("WARP service:"));
    assert!(!text.contains("WARP proxy port owner:"));
    assert!(data.get("usque").is_some());
    assert_eq!(data["warpTunnel"], "on");
    assert!(data.get("warpService").is_none());
    assert!(data.get("warpPortOwner").is_none());
}

#[test]
fn v2_console_markers_classify_correctly() {
    assert_eq!(classify(false, "Free usage exceeded"), Usage::QuotaLimited);
    assert_eq!(
        classify(false, "You have used today's free messages"),
        Usage::QuotaLimited
    );
    assert_eq!(
        classify(false, "not available from your current network"),
        Usage::IpBlocked
    );
    assert_eq!(
        classify(false, "aren't available from your current network"),
        Usage::IpBlocked
    );
    assert_eq!(
        classify(false, "can only be used from within OpenCode"),
        Usage::NonIpRefusal
    );
}

#[test]
fn content_policy_and_safety_filter_refusals_classify_as_non_ip_refusal() {
    for sample in [
        "429 FreeTierError: free usage limit reached",
        "HTTP 429 free quota: account is suspended",
        "HTTP 429 free usage: unsupported region",
        "HTTP 429 free usage: blocked by safety policy",
        "Upstream request failed: [invalid_request_error] Request blocked by content filter: Request blocked by safety: Blocked",
        "Request blocked by content filter",
        "request blocked by safety: Blocked",
        "content_filter: ResponsibleAIPolicyViolation",
        r#"{"error":{"code":"content_filter","message":"response filtered"}}"#,
        "content_policy_violation: Your request was rejected as a result of our safety system.",
        "The response was filtered due to the prompt triggering Azure OpenAI's content management policy",
        "Blocked by safety filter (description contained prohibited content)",
        "Your script was blocked due to content-policy violation",
        "Anthropic API error: content moderation policy triggered",
        "Error: safety_filter triggered",
        "prompt was flagged as unsafe content",
        "The model declined because this request violates our usage policy",
        "Responsible AI policy violation",
        "This response contains harmful content",
        "This request may contain inappropriate content",
    ] {
        let classified = classify(false, sample);
        assert_eq!(
            classified,
            Usage::NonIpRefusal,
            "expected NonIpRefusal for: {sample}"
        );
        assert_ne!(
            classified,
            Usage::QuotaLimited,
            "must never classify as QuotaLimited for: {sample}"
        );
    }

    assert_eq!(
        classify(false, "FreeTierError: free tier is not available"),
        Usage::NonIpRefusal
    );
    assert_eq!(
        classify(false, "FreeUsageLimitError: daily free limit"),
        Usage::QuotaLimited
    );
    assert_eq!(
        classify(false, "Your IP address has been blocked (abuse detected)"),
        Usage::IpBlocked
    );
    assert_eq!(classify(true, "WC_OK"), Usage::Works);
    assert_eq!(classify(false, "script blocked"), Usage::Unverified);
    assert_eq!(classify(false, "subscription banned"), Usage::Unverified);
    assert!(is_non_ip_refusal_error(
        &failover_probe_works(Usage::NonIpRefusal).unwrap_err()
    ));
    assert!(!failover_probe_works(Usage::Unverified).unwrap());
    assert!(failover_probe_works(Usage::Works).unwrap());
}

#[cfg(unix)]
#[test]
fn managed_start_rejects_a_greeting_only_socks_listener_and_reaps_child() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        drop(listener.accept().unwrap()); // local bind check
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut hello = [0; 3];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        socket.write_all(&[5, 0]).unwrap();
        let mut connect = [0; 5];
        socket.read_exact(&mut connect).unwrap();
        assert_eq!(&connect[..4], &[5, 1, 0, 3]);
        let mut target = vec![0; connect[4] as usize];
        socket.read_exact(&mut target).unwrap();
        assert_eq!(target, b"www.cloudflare.com");
        socket.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    });
    let child = Command::new("sleep").arg("30").spawn().unwrap();
    let pid = child.id();
    let mut process = ManagedUsque { child, port };
    let start = Instant::now();
    let error =
        wait_for_tunnel(&mut process.child, port, "test", Duration::from_secs(1)).unwrap_err();
    drop(process);
    assert!(error.contains("transport verification failed"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!is_process_alive(pid));
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn startup_requires_explicit_direct_and_leaves_rotation_state_untouched() {
    let profile = OpenCodeContractProfile::new();
    let base = &profile.base;
    let mut config = Config {
        backend: Backend::Ssh,
        routing: true,
        ..Config::default()
    };
    let auth = engine_dir(base, "data").join("opencode/auth.json");
    fs::create_dir_all(auth.parent().unwrap()).unwrap();
    fs::write(&auth, r#"{"opencode":{"token":"test"}}"#).unwrap();
    assert!(
        startup_route(base, &config)
            .err()
            .unwrap()
            .contains("startup failed")
    );
    config.failover_order = vec![FailoverTarget::Ssh, FailoverTarget::Wireguard];
    assert!(
        startup_route(base, &config)
            .err()
            .unwrap()
            .contains("exhausted")
    );
    config.failover_order.push(FailoverTarget::Direct);
    let route = startup_route(base, &config).unwrap();
    assert_eq!(route.failover, Some(FailoverTarget::Direct));
    assert!(route.upstream.is_none() && route.tunnel.is_none());
    let socket = base.join("ctl.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let gateway = Arc::new(Gateway::start().unwrap());
    let generation = gateway.set_direct();
    let control = start_control_with_listener(
        base.clone(),
        socket.clone(),
        stop.clone(),
        Some(gateway),
        config,
        route.failover,
        Arc::new(Mutex::new(ManagedTunnelState::default())),
        Arc::new(Mutex::new(AutoLimitSnapshot::default())),
        bind_control_listener(&socket).unwrap(),
    )
    .unwrap();
    let status = ctl_request(&socket, json!({"method":"status"})).unwrap();
    assert_eq!(status["activeFailover"], "direct");
    assert!(!auto_rotate_allowed(&status));
    let response = ctl_request(
        &socket,
        json!({"method":"rotate","automatic":true,"generation":generation}),
    )
    .unwrap();
    assert!(response["error"].as_str().unwrap().contains("skipped"));
    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&socket);
    control.join().unwrap();
    assert!(auth.is_file());
    assert!(!base.join("egress-ledger.json").exists());
    assert!(read_cooldown(base).is_none());
}

#[cfg(unix)]
#[test]
fn rotation_deadline_bounds_subprocess_trace_registration_and_further_attempts() {
    let profile = OpenCodeContractProfile::new();
    let base = &profile.base;
    let start = Instant::now();
    let guard = RotationDeadline::enter(start + Duration::from_millis(250));
    verify_stable_exit_with(STABLE_TRACE_BUDGET, |left| {
        assert!(left <= Duration::from_millis(250));
        Ok(("192.0.2.1".into(), "on".into()))
    })
    .unwrap();
    let mut command = Command::new("sleep");
    command
        .arg("30")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    assert!(
        run_timed_output(&mut command, PROBE_TIMEOUT)
            .unwrap()
            .timed_out
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(
        register_usque(base, &base.join("never.json")).unwrap_err(),
        ROTATION_TIMEOUT
    );
    assert_eq!(
        run_timed_output(&mut command, PROBE_TIMEOUT).unwrap_err(),
        ROTATION_TIMEOUT
    );
    let mut stats = UsqueRotationStats::default();
    assert_eq!(
        run_usque_draw_loop(&mut stats, start, |_, _| panic!("late draw")).unwrap_err(),
        ROTATION_TIMEOUT
    );
    assert!(verify_stable_exit_with(STABLE_TRACE_BUDGET, |_| panic!("late trace")).is_err());
    assert!(!base.join("egress-ledger.json").exists());
    assert!(read_cooldown(base).is_none());
    drop(guard);
    assert_eq!(remaining_budget(PROBE_TIMEOUT).unwrap(), PROBE_TIMEOUT);
}

#[cfg(unix)]
#[test]
fn shared_cooldown_requires_explicit_registration_throttling() {
    let profile = OpenCodeContractProfile::new();
    let base = &profile.base;
    for name in ["usque", "WARP"] {
        for text in [
            "connection refused",
            "network is unreachable",
            "permission denied",
            "missing file /tmp/429",
            "HTTP 4290",
            "HTTP 500",
            "no space left on device",
        ] {
            let output = CapturedProcess {
                text: text.into(),
                ..Default::default()
            };
            assert!(check_registration(base, name, &output).is_err());
            assert!(read_cooldown(base).is_none());
        }
        let timeout = CapturedProcess {
            timed_out: true,
            text: "HTTP 429".into(),
            ..Default::default()
        };
        assert!(
            check_registration(base, name, &timeout)
                .unwrap_err()
                .contains("timed out")
        );
        assert!(read_cooldown(base).is_none());
        for text in [
            "HTTP 429",
            "status code: 429",
            "Too Many Requests",
            "rate-limit exceeded",
        ] {
            let before = now_ms();
            let output = CapturedProcess {
                text: text.into(),
                ..Default::default()
            };
            assert!(
                check_registration(base, name, &output)
                    .unwrap_err()
                    .contains("rate limited")
            );
            let until = read_cooldown(base).unwrap();
            assert!((before..=now_ms()).contains(&(until - 45 * 60_000)));
            for backend in [FailoverTarget::Usque, FailoverTarget::Warp] {
                assert!(failover_target_cooling(base, backend, before));
            }
            fs::remove_file(base.join("rotation-cooldown.json")).unwrap();
        }
    }
}

#[test]
fn direct_custom_or_bypassed_probes_cannot_update_tunnel_buckets() {
    let mut config = Config {
        routing: true,
        backend: Backend::Ssh,
        ..Config::default()
    };
    let gateway = new_gateway_with_upstream(&config, Some(socks_upstream(43210)))
        .unwrap()
        .unwrap();
    assert!(probe_routed(&config, &gateway));
    gateway.set_direct_bypass(vec![".cloudflare.com".into()]);
    assert!(!probe_routed(&config, &gateway));
    gateway.set_direct_bypass(vec![]);
    for rule in [
        "opencode.ai",
        "*.opencode.ai",
        "api.opencode.ai",
        "www.cloudflare.com",
    ] {
        config.direct_bypass = vec![rule.into()];
        assert!(!probe_routed(&config, &gateway));
    }
    config.direct_bypass = vec![".bypassed.sh".into()];
    assert!(probe_routed(&config, &gateway));
    config.probe_model = "openai/custom".into();
    assert!(!probe_routed(&config, &gateway));
    config.probe_model = DEFAULT_MODEL.into();
    gateway.set_direct();
    assert!(!probe_routed(&config, &gateway));
}

#[test]
fn watcher_skips_routing_off_direct_failover_and_bypassed_probes() {
    let mut status = json!({"ok":true,"routing":true,"port":10000,"activeFailover":"ssh"});
    assert!(auto_rotate_allowed(&status));
    status["activeFailover"] = json!("direct");
    assert!(!auto_rotate_allowed(&status));
    status["activeFailover"] = Value::Null;
    status["routing"] = json!(false);
    assert!(!auto_rotate_allowed(&status));
    status["routing"] = json!(true);
    status["probeRouted"] = json!(false);
    assert!(!auto_rotate_allowed(&status));
}

#[test]
fn double_trace_succeeds_for_matching_ipv4_and_ipv6_buckets() {
    let mut v4 = vec![("203.0.113.9", "off"), ("203.0.113.9", "off")].into_iter();
    let result = verify_stable_exit_with(Duration::from_secs(5), |_| {
        let (ip, warp) = v4.next().unwrap();
        Ok((ip.to_owned(), warp.to_owned()))
    })
    .unwrap();
    assert_eq!(
        result,
        StableExit {
            ip: "203.0.113.9".into(),
            warp: "off".into(),
            bucket: "203.0.113.9".into(),
            colo: None,
        }
    );

    let mut v6 = vec![
        ("2001:db8:1:2::1", "on"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "plus"),
    ]
    .into_iter();
    let result = verify_stable_exit_with(Duration::from_secs(5), |_| {
        let (ip, warp) = v6.next().unwrap();
        Ok((ip.to_owned(), warp.to_owned()))
    })
    .unwrap();
    assert_eq!(result.bucket, "2001:db8:1:2::/64");
    assert_eq!(result.ip, "2001:db8:1:2:aaaa:bbbb:cccc:dddd");
    assert_eq!(result.warp, "plus");
}

#[test]
fn double_trace_preserves_inactive_warp_if_first_trace_was_not_active() {
    let mut traces = vec![("203.0.113.9", "off"), ("203.0.113.9", "on")].into_iter();
    let result = verify_stable_exit_with(Duration::from_secs(5), |_| {
        let (ip, warp) = traces.next().unwrap();
        Ok((ip.to_owned(), warp.to_owned()))
    })
    .unwrap();
    assert!(!warp_active(&result.warp));
}

#[test]
fn double_trace_mismatch_fails_and_cools_candidate_without_bucket_quarantine() {
    let mut v4 = vec![("203.0.113.1", "on"), ("203.0.113.2", "on")].into_iter();
    let err = verify_stable_exit_with(Duration::from_secs(5), |_| {
        let (ip, warp) = v4.next().unwrap();
        Ok((ip.to_owned(), warp.to_owned()))
    })
    .unwrap_err();
    assert_eq!(
        err,
        StableExitError::UnstableBucket {
            first: "203.0.113.1".into(),
            second: "203.0.113.2".into(),
        }
    );

    let mut ledger = Ledger::default();
    let key = candidate_key("http://rotating.example:8080");
    let now = now_ms();
    cool_candidate_for_stability_error(&mut ledger, &key, now, &err);
    assert!(ledger.candidate_cooling(&key, now + 1_000));
    assert!(ledger.buckets.is_empty());
    assert!(
        ledger
            .bucket_cooling_reason("203.0.113.1", now + 1_000)
            .is_none()
    );
    assert!(
        ledger
            .bucket_cooling_reason("203.0.113.2", now + 1_000)
            .is_none()
    );

    let mut v6 = vec![("2001:db8:1:2::1", "on"), ("2001:db8:1:3::1", "on")].into_iter();
    let err = verify_stable_exit_with(Duration::from_secs(5), |_| {
        let (ip, warp) = v6.next().unwrap();
        Ok((ip.to_owned(), warp.to_owned()))
    })
    .unwrap_err();
    assert_eq!(
        err,
        StableExitError::UnstableBucket {
            first: "2001:db8:1:2::/64".into(),
            second: "2001:db8:1:3::/64".into(),
        }
    );

    let trace_err = StableExitError::TraceFailed("timeout".into());
    let key2 = candidate_key("http://flaky.example:8080");
    cool_candidate_for_stability_error(&mut ledger, &key2, now, &trace_err);
    assert!(ledger.candidate_cooling(&key2, now + 1_000));
    assert!(ledger.buckets.is_empty());
}

#[test]
fn double_trace_enforces_one_shared_timeout_budget() {
    let budget = Duration::from_millis(250);
    let mut budgets_seen = Vec::new();
    let mut call = 0;
    let result = verify_stable_exit_with(budget, |remaining| {
        budgets_seen.push(remaining);
        call += 1;
        if call == 1 {
            thread::sleep(Duration::from_millis(120));
        }
        Ok(("203.0.113.9".into(), "on".into()))
    });
    assert!(result.is_ok());
    assert_eq!(budgets_seen.len(), 2);
    assert!(budgets_seen[1] < budgets_seen[0]);
    assert!(budgets_seen[1] <= Duration::from_millis(150));

    let mut second_called = false;
    let exhausted = verify_stable_exit_with(Duration::from_millis(60), |_| {
        if second_called {
            panic!("second trace should not run after budget is exhausted");
        }
        thread::sleep(Duration::from_millis(90));
        second_called = true;
        Ok(("203.0.113.9".into(), "on".into()))
    });
    assert!(matches!(exhausted, Err(StableExitError::TraceFailed(_))));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(400));
        }
    });
    let upstream = ProxySpec::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let started = Instant::now();
    let result = verify_stable_exit_with_upstream(&upstream, Duration::from_millis(120));
    assert!(matches!(result, Err(StableExitError::TraceFailed(_))));
    assert!(started.elapsed() < Duration::from_secs(2));
    server.join().unwrap();
}
#[test]
fn cloudflare_trace_request_respects_a_short_global_timeout() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            thread::sleep(Duration::from_millis(300));
        }
    });

    let started = Instant::now();
    let result = trace_gateway_using_proxy(
        Some(format!("http://127.0.0.1:{port}")),
        Duration::from_millis(80),
    );
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    server.join().unwrap();
}

#[test]
fn local_rotation_clock_is_hhmm() {
    assert_eq!(local_time(1_700_000_000_000).len(), 5);
    assert!(local_datetime(1_700_000_000_000).contains(", "));
}
#[test]
fn ctl_swap_advances_route_without_dropping_an_active_connection() {
    let base = PathBuf::from("/tmp").join(format!("ocrct-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let target = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_port = target.local_addr().unwrap().port();
    let echo = thread::spawn(move || {
        let (mut stream, _) = target.accept().unwrap();
        let mut first = [0u8; 6];
        stream.read_exact(&mut first).unwrap();
        stream.write_all(&first).unwrap();
        let mut second = [0u8; 5];
        stream.read_exact(&mut second).unwrap();
        stream.write_all(&second).unwrap();
    });
    let gateway = Arc::new(Gateway::start().unwrap());
    gateway.set_direct();
    let stop = Arc::new(AtomicBool::new(false));
    let thread = start_control(
        base.clone(),
        base.join("ctl.sock"),
        Arc::clone(&stop),
        Some(Arc::clone(&gateway)),
        Config::default(),
        Arc::new(Mutex::new(ManagedTunnelState::default())),
    )
    .unwrap();
    let mut client = TcpStream::connect(gateway.local_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
    )
    .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("200"));
    while !line.trim().is_empty() {
        line.clear();
        reader.read_line(&mut line).unwrap();
    }
    let mut client = reader.into_inner();
    client.write_all(b"before").unwrap();
    let mut first = [0u8; 6];
    client.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"before");
    let response = ctl_request(
        &base.join("ctl.sock"),
        json!({"method":"swap","upstream":"http://127.0.0.1:18082"}),
    )
    .unwrap();
    assert!(response["ok"].as_bool().unwrap_or(false));
    assert_eq!(gateway.generation(), 2);
    assert_eq!(gateway.old_connection_count(), 0);
    client.write_all(b"after").unwrap();
    let mut second = [0u8; 5];
    client.read_exact(&mut second).unwrap();
    assert_eq!(&second, b"after");
    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(base.join("ctl.sock"));
    drop(client);
    gateway.shutdown();
    let _ = thread.join();
    echo.join().unwrap();
    let _ = fs::remove_dir_all(base);
}
#[test]
fn purge_isolated_identity_keeps_paid_provider_keys_and_global_state() {
    let root = std::env::temp_dir().join(format!("ocrun-purge-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let data = root.join("engine/data/opencode");
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("auth.json"),
        r#"{"opencode":{"token":"free"},"anthropic":{"key":"a"},"openai":{"key":"o"}}"#,
    )
    .unwrap();
    let db = Connection::open(data.join("opencode.db")).unwrap();
    db.execute_batch("CREATE TABLE credential(id TEXT, integration_id TEXT, value TEXT); INSERT INTO credential VALUES ('1','opencode','free'),('2','anthropic','paid'),('3','openai','paid');").unwrap();
    drop(db);
    let global = root.join(".local/share/opencode");
    fs::create_dir_all(&global).unwrap();
    fs::write(
        global.join("auth.json"),
        r#"{"opencode":{"token":"global"}}"#,
    )
    .unwrap();
    let base = root;
    assert!(purge_free_identity_at(&base, false, Some(&base)).unwrap());
    let auth: Value =
        serde_json::from_slice(&fs::read(base.join("engine/data/opencode/auth.json")).unwrap())
            .unwrap();
    assert!(auth.get("opencode").is_none());
    assert!(auth.get("anthropic").is_some());
    assert!(auth.get("openai").is_some());
    let conn = Connection::open(base.join("engine/data/opencode/opencode.db")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM credential WHERE integration_id='opencode'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    let paid: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM credential WHERE integration_id IN ('anthropic','openai')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(paid, 2);
    assert!(base.join("backups").read_dir().unwrap().next().is_some());
    assert!(
        fs::read_to_string(base.join(".local/share/opencode/auth.json"))
            .unwrap()
            .contains("global")
    );
    let _ = fs::remove_dir_all(base);
}

#[test]
fn quota_log_matcher_matches_real_v2_fixtures_and_rejects_false_positives() {
    let tp1 = r#"timestamp=2026-12-27T06:00:40.078Z level=ERROR run=065d6799 message="Failed to drain Session" cause="AI.Error: Free usage limit reached. ... [cause]: AI.Error.QuotaExceeded: Free usage limit reached..." role=server sessionID=ses_1"#;
    let tp2 = r#"timestamp=2026-12-27T10:30:07.444Z level=WARN run=eea50e21 message="background compaction failed" cause="Cause([Fail({\"error\":{\"type\":\"provider.free-limit\",\"status\":429,\"response\":{\"body\":\"{\\\"error\\\":{\\\"type\\\":\\\"FreeUsageLimitError\\\"}}\"}}})])" role=server"#;
    let tp_ansi = "\u{1b}[31mtimestamp=2026-12-27T10:30:07.444Z \u{1b}[1mlevel=ERROR\u{1b}[0m providerID=opencode message=\"failed\" cause=\"\u{1b}[33mAI.Error.QuotaExceeded\u{1b}[0m\"";
    let tp_unescaped = r#"timestamp=2026-12-27T10:30:07.444Z level=ERROR cause='{"error":{"type":"provider.free-limit"}}'"#;
    let tp_free_usage_unescaped = r#"timestamp=2026-12-27T10:30:07.444Z level=WARN cause='{"error":{"type":"FreeUsageLimitError"}}'"#;

    for line in [tp1, tp2, tp_ansi, tp_unescaped, tp_free_usage_unescaped] {
        assert!(is_quota_limit_log_line(line), "expected match: {line}");
    }

    let fp1 = r#"timestamp=2026-12-26T18:47:32.939Z level=INFO run=251c8acc message="watcher stopped" path=/Users/aman/.local/share/ocrun type=entries http.span=429 role=server"#;
    let fp2 = r#"timestamp=2026-12-27T13:47:49.035Z level=WARN run=eea50e21 message="mcp reconnect failed" server=context7 error="Version negotiation probe failed: Proxy refused to open a tunnel: 502 Bad Gateway" http.span=4290 role=server"#;
    let fp3 = r#"timestamp=2026-12-27T13:48:00.000Z level=ERROR run=eea50e21 message="request failed" cause="FreeTierError: free tier is not available in your region" role=server"#;
    let fp4 = r#"timestamp=2026-12-27T13:48:01.000Z level=ERROR run=eea50e21 message="request failed" cause="content_policy_violation: blocked by safety filter" role=server"#;
    let fp_bare_429 = r#"timestamp=2026-12-27T13:48:02.000Z level=ERROR message="upstream returned 429" http.span=429"#;
    let fp_info_quota =
        r#"timestamp=2026-12-27T13:48:03.000Z level=INFO message="AI.Error.QuotaExceeded""#;
    let fp_free_tier_with_quota = r#"timestamp=2026-12-27T13:48:04.000Z level=ERROR message="FreeTierError: Free usage limit reached (FreeUsageLimitError)" role=server"#;

    for line in [
        "level=ERROR AI.Error.QuotaExceeded",
        "level=WARN free usage limit reached",
        "level=ERROR providerID=bypassed FreeUsageLimitError",
        "level=WARN providerID=openai AI.Error.QuotaExceeded: free usage limit reached",
        "level=ERROR providerID=opencode-custom provider.free-limit",
        "level=ERROR providerID=opencode provider=openai FreeUsageLimitError",
        r#"level=ERROR cause='{"providerID" : "openai", "error":"FreeUsageLimitError"}'"#,
        r#"level=ERROR cause="{\"providerID\":\"openai\",\"type\":\"FreeUsageLimitError\"}""#,
        "level=WARN providerID=opencode 429 free usage limit reached content policy",
        fp1,
        fp2,
        fp3,
        fp4,
        fp_bare_429,
        fp_info_quota,
        fp_free_tier_with_quota,
    ] {
        assert!(!is_quota_limit_log_line(line), "expected no match: {line}");
    }
}

#[test]
fn log_cursor_skips_history_handles_creation_truncation_inode_change_and_partials() {
    let base = std::env::temp_dir().join(format!("ocrun-log-cursor-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let log = isolated_log_path(&base);
    assert!(log.ends_with("engine/data/opencode/log/opencode.log"));
    fs::create_dir_all(log.parent().unwrap()).unwrap();

    let quota_a = "timestamp=1 level=ERROR providerID=opencode message=\"AI.Error.QuotaExceeded\"";
    let quota_b = "timestamp=2 level=WARN providerID=opencode message=\"Free usage limit reached\"";

    // File does not exist at startup -> reads from byte 0 once created.
    let mut created_cursor = LogCursor::at_eof(&log).unwrap();
    assert!(created_cursor.poll(&log).is_empty());
    fs::write(&log, format!("{quota_a}\n")).unwrap();
    assert_eq!(created_cursor.poll(&log), vec![quota_a.to_owned()]);

    // Existing historical lines before startup are skipped (start at EOF).
    let mut eof_cursor = LogCursor::at_eof(&log).unwrap();
    assert!(eof_cursor.poll(&log).is_empty());

    // Partial line without trailing newline waits until completed.
    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    write!(file, "{quota_a}").unwrap();
    file.flush().unwrap();
    assert!(eof_cursor.poll(&log).is_empty());
    // A transient open failure must not replay history or discard a pending line.
    let moved = log.with_extension("away");
    fs::rename(&log, &moved).unwrap();
    assert!(eof_cursor.poll(&log).is_empty());
    eof_cursor.advance_to_eof(&log);
    fs::rename(&moved, &log).unwrap();
    writeln!(file).unwrap();
    file.flush().unwrap();
    assert_eq!(eof_cursor.poll(&log), vec![quota_a.to_owned()]);

    // Burst of multiple quota lines in one poll returns both lines (caller coalesces to one hit).
    writeln!(file, "{quota_a}\n{quota_b}").unwrap();
    file.flush().unwrap();
    let burst = eof_cursor.poll(&log);
    assert_eq!(burst.len(), 2);
    assert_eq!(
        burst.iter().filter(|l| is_quota_limit_log_line(l)).count(),
        2
    );

    // Advance to EOF skips stale lines written during an in-flight rotation.
    writeln!(file, "{quota_a}").unwrap();
    file.flush().unwrap();
    eof_cursor.advance_to_eof(&log);
    assert!(eof_cursor.poll(&log).is_empty());

    // Truncation (len < offset) resets offset to 0.
    fs::write(&log, format!("{quota_b}\n")).unwrap();
    assert_eq!(eof_cursor.poll(&log), vec![quota_b.to_owned()]);
    // Same inode, already longer than the previous offset at the next poll.
    fs::write(&log, format!("{quota_a}\n{quota_b}\n")).unwrap();
    assert_eq!(eof_cursor.poll(&log), [quota_a, quota_b]);

    // Inode replacement (rename new file over log, even if longer than previous offset) resets to 0.
    let replacement = log.with_extension("log.new");
    let padded = format!("{quota_a} padding={}\n", "x".repeat(128));
    fs::write(&replacement, &padded).unwrap();
    fs::rename(&replacement, &log).unwrap();
    assert_eq!(eof_cursor.poll(&log), vec![padded.trim_end().to_owned()]);

    // Per-poll read cap splits large appends cleanly.
    fs::write(&log, "line1\nline2\nline3\n").unwrap();
    let mut capped = LogCursor::default();
    assert_eq!(capped.poll_with_limit(&log, 8), vec!["line1".to_owned()]);
    assert_eq!(
        capped.poll_with_limit(&log, 20),
        vec!["line2".to_owned(), "line3".to_owned()]
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn auto_limit_cooldown_and_exponential_failure_backoff() {
    let mut policy = CooldownPolicy::default();
    let t0 = Instant::now();
    assert!(policy.can_trigger(t0));

    assert_eq!(policy.record_success(t0), Duration::from_secs(20));
    assert!(!policy.can_trigger(t0 + Duration::from_secs(19)));
    assert!(policy.can_trigger(t0 + Duration::from_secs(20)));

    let t1 = t0 + Duration::from_secs(100);
    assert_eq!(policy.record_failure(t1), Duration::from_secs(30));
    assert!(!policy.can_trigger(t1 + Duration::from_secs(29)));
    assert!(policy.can_trigger(t1 + Duration::from_secs(30)));
    assert_eq!(policy.record_failure(t1), Duration::from_secs(60));
    assert_eq!(policy.record_failure(t1), Duration::from_secs(120));
    assert_eq!(policy.record_failure(t1), Duration::from_secs(300));
    assert_eq!(policy.record_failure(t1), Duration::from_secs(600));
    assert_eq!(policy.record_failure(t1), Duration::from_secs(600));
    assert_eq!(policy.consecutive_failures(), 6);

    assert_eq!(policy.record_success(t1), Duration::from_secs(20));
    assert_eq!(policy.consecutive_failures(), 0);
}

#[test]
fn auto_rotate_config_defaults_and_cli_flags_parse() {
    let default_cfg = Config::default();
    assert!(!default_cfg.auto_rotate);
    assert_eq!(default_cfg.max_rotations_per_hour, 30);

    let legacy: Config = serde_json::from_str(r#"{"backend":"warp","routing":true}"#).unwrap();
    assert!(!legacy.auto_rotate);
    assert_eq!(legacy.max_rotations_per_hour, 30);

    let flag_on = Cli::try_parse_from(["ocrun", "--auto-rotate"]).unwrap();
    assert!(flag_on.auto_rotate);
    assert!(!flag_on.no_auto_rotate);

    let flag_off = Cli::try_parse_from(["ocrun", "--no-auto-rotate"]).unwrap();
    assert!(!flag_off.auto_rotate);
    assert!(flag_off.no_auto_rotate);

    assert!(Cli::try_parse_from(["ocrun", "--auto-rotate", "--no-auto-rotate"]).is_err());

    let sub_on = Cli::try_parse_from(["ocrun", "auto-rotate", "on"]).unwrap();
    assert!(matches!(
        sub_on.command,
        Some(Commands::AutoRotate {
            mode: RoutingMode::On
        })
    ));
    let sub_off = Cli::try_parse_from(["ocrun", "auto-rotate", "off"]).unwrap();
    assert!(matches!(
        sub_off.command,
        Some(Commands::AutoRotate {
            mode: RoutingMode::Off
        })
    ));
}

#[test]
fn rotate_impl_enforces_hourly_cap_and_force_bypasses_while_recording() {
    let base = std::env::temp_dir().join(format!("ocrun-rotate-cap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let ledger_path = base.join("egress-ledger.json");
    let now = now_ms();
    let mut ledger = Ledger::default();
    ledger.record_rotation(now);
    ledger.record_rotation(now);
    ledger.save(&ledger_path).unwrap();

    let mut config = Config {
        backend: Backend::Proxy,
        proxy_pool: String::new(),
        max_rotations_per_hour: 2,
        ..Config::default()
    };

    let err = rotate_impl(&base, &mut config, None, false, None, None).unwrap_err();
    assert!(err.contains("hourly rotation limit reached (2/2 in last hour)"));
    assert_eq!(Ledger::load(&ledger_path).rotations_in_last_hour(now), 2);

    // force=true bypasses the hourly cap and still records the attempt before running the backend.
    let err = rotate_impl(&base, &mut config, None, true, None, None).unwrap_err();
    assert!(!err.contains("hourly rotation limit reached"));
    assert_eq!(Ledger::load(&ledger_path).rotations_in_last_hour(now), 3);

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn auto_limit_watcher_coalesces_burst_and_exits_quickly_when_stopped() {
    use std::os::unix::net::UnixListener;

    let base = PathBuf::from("/tmp").join(format!("ocwatch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let log = isolated_log_path(&base);
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let quota_line = r#"timestamp=2026-12-27T06:00:40.078Z level=ERROR run=065d6799 message="Failed" cause="AI.Error.QuotaExceeded: Free usage limit reached" role=server"#;
    // Historical line written before watcher starts must be ignored.
    fs::write(&log, format!("{quota_line}\n")).unwrap();

    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let rotate_count = Arc::new(AtomicU64::new(0));
    let rotate_count_srv = Arc::clone(&rotate_count);
    let server = thread::spawn(move || {
        // First two connections: status + rotate (completes cleanly).
        for expected in ["status", "rotate"] {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["method"], expected);
            let resp = if expected == "status" {
                json!({"ok":true,"backend":"proxy","routing":true,"port":45678})
            } else {
                assert_eq!(req["force"], false);
                rotate_count_srv.fetch_add(1, Ordering::Relaxed);
                json!({"ok":true,"rotated":true,"backend":"proxy","generation":2})
            };
            writeln!(reader.get_mut(), "{resp}").unwrap();
        }
    });

    let stop = Arc::new(StopSignal::new());
    let runtime = Arc::new(Mutex::new(AutoLimitSnapshot {
        enabled: true,
        ..AutoLimitSnapshot::default()
    }));
    let handle = spawn_auto_limit_watcher(
        base.clone(),
        socket.clone(),
        Arc::clone(&stop),
        Arc::clone(&runtime),
        CooldownPolicy::default(),
    )
    .unwrap();

    // The initial cursor is ready before the caller writes its first startup lines.
    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    writeln!(file, "{quota_line}\n{quota_line}\n{quota_line}").unwrap();
    file.flush().unwrap();

    server.join().unwrap();
    // Let the watcher record the completed result and enter cooldown.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if runtime.lock().unwrap().last_result.as_deref() == Some("rotated") {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(rotate_count.load(Ordering::Relaxed), 1);
    assert_eq!(
        runtime.lock().unwrap().last_result.as_deref(),
        Some("rotated")
    );
    assert!(runtime.lock().unwrap().cooldown_until_ms.is_some());

    let stop_started = Instant::now();
    stop.stop();
    handle.join().unwrap();
    assert!(stop_started.elapsed() < Duration::from_millis(500));

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn interruptible_ctl_request_exits_quickly_when_stopped_mid_flight() {
    use std::os::unix::net::UnixListener;

    let base = PathBuf::from("/tmp").join(format!("ocint-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let release = Arc::new(AtomicBool::new(false));
    let release_srv = Arc::clone(&release);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !release_srv.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
    });

    let stop = Arc::new(StopSignal::new());
    let stop_trigger = Arc::clone(&stop);
    let killer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        stop_trigger.stop();
    });

    let started = Instant::now();
    let err = ctl_request_interruptible(
        &socket,
        json!({"method":"rotate","force":false}),
        CTL_LONG_TIMEOUT,
        &stop,
    )
    .unwrap_err();
    assert!(err.contains("stopped"));
    assert!(started.elapsed() < Duration::from_secs(2));

    release.store(true, Ordering::Release);
    killer.join().unwrap();
    server.join().unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn auto_limit_normalizes_and_records_interrupted_rotating_state() {
    use std::os::unix::net::UnixListener;

    let base = PathBuf::from("/tmp").join(format!("ocintr-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let log = isolated_log_path(&base);
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::write(&log, "").unwrap();

    // Persisted stale "rotating" state normalizes to "interrupted" on load.
    fs::write(
        auto_limit_state_path(&base),
        r#"{"enabled":true,"lastResult":"rotating"}"#,
    )
    .unwrap();
    assert_eq!(
        load_auto_limit_state(&base).last_result.as_deref(),
        Some("interrupted")
    );
    fs::write(
        auto_limit_state_path(&base),
        r#"{"enabled":true,"lastResult":"rotated"}"#,
    )
    .unwrap();
    assert_eq!(
        load_auto_limit_state(&base).last_result.as_deref(),
        Some("rotated")
    );

    // Stopping while rotate is mid-flight transitions both runtime and persisted state to "interrupted".
    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let rotate_started = Arc::new(AtomicBool::new(false));
    let rotate_started_srv = Arc::clone(&rotate_started);
    let release = Arc::new(AtomicBool::new(false));
    let release_srv = Arc::clone(&release);
    let server = thread::spawn(move || {
        for expected in ["status", "rotate"] {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["method"], expected);
            if expected == "status" {
                let _ = writeln!(
                    reader.get_mut(),
                    "{}",
                    json!({"ok":true,"backend":"proxy","routing":true,"port":45678})
                );
            } else {
                rotate_started_srv.store(true, Ordering::Release);
                let deadline = Instant::now() + Duration::from_secs(2);
                while !release_srv.load(Ordering::Acquire) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    });

    let stop = Arc::new(StopSignal::new());
    let runtime = Arc::new(Mutex::new(AutoLimitSnapshot {
        enabled: true,
        ..AutoLimitSnapshot::default()
    }));
    let handle = spawn_auto_limit_watcher(
        base.clone(),
        socket.clone(),
        Arc::clone(&stop),
        Arc::clone(&runtime),
        CooldownPolicy::default(),
    )
    .unwrap();

    thread::sleep(Duration::from_millis(100));
    let quota_line = r#"timestamp=2026-12-27T06:00:40.078Z level=ERROR providerID=opencode message="AI.Error.QuotaExceeded""#;
    fs::write(&log, format!("{quota_line}\n")).unwrap();

    let deadline = Instant::now() + Duration::from_secs(4);
    while !rotate_started.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(rotate_started.load(Ordering::Acquire));

    stop.stop();
    handle.join().unwrap();
    release.store(true, Ordering::Release);
    server.join().unwrap();

    assert_eq!(
        runtime.lock().unwrap().last_result.as_deref(),
        Some("interrupted")
    );
    let persisted: Value =
        serde_json::from_slice(&fs::read(auto_limit_state_path(&base)).unwrap()).unwrap();
    assert_eq!(persisted["lastResult"], "interrupted");

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn status_distinguishes_busy_ctl_socket_from_refused_and_dead_owner_pid() {
    use std::os::unix::net::UnixListener;

    // Older auto-rotate.json without ownerPid deserializes cleanly.
    let legacy: AutoLimitSnapshot =
        serde_json::from_str(r#"{"enabled":true,"lastResult":"rotating"}"#).unwrap();
    assert_eq!(legacy.owner_pid, None);
    assert_eq!(legacy.last_result.as_deref(), Some("rotating"));

    // Busy socket + live owner keeps "rotating".
    let rotating = AutoLimitSnapshot {
        enabled: true,
        owner_pid: Some(std::process::id()),
        last_result: Some("rotating".into()),
        ..AutoLimitSnapshot::default()
    };
    assert_eq!(
        normalize_auto_limit_snapshot(rotating.clone(), Some(CtlErrorKind::Busy), true)
            .last_result
            .as_deref(),
        Some("rotating")
    );
    // Refused / missing socket marks "interrupted" even if owner PID is alive.
    assert_eq!(
        normalize_auto_limit_snapshot(rotating.clone(), Some(CtlErrorKind::Unavailable), true)
            .last_result
            .as_deref(),
        Some("interrupted")
    );
    // Dead owner PID (ESRCH) marks "interrupted" even if the socket appears busy.
    assert_eq!(
        normalize_auto_limit_snapshot(rotating, Some(CtlErrorKind::Busy), false)
            .last_result
            .as_deref(),
        Some("interrupted")
    );

    // Spawn a child that exits immediately and confirm is_process_alive returns false.
    let mut exited = Command::new("true").spawn().unwrap();
    let dead_pid = exited.id();
    let _ = exited.wait();
    assert!(is_process_alive(std::process::id()));
    assert!(!is_process_alive(dead_pid));

    // Real Unix socket checks: missing socket => Unavailable, unresponsive listener => Busy.
    let base = PathBuf::from("/tmp").join(format!("ocbusy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let missing = base.join("missing.sock");
    let err = ctl_request_classified(
        &missing,
        json!({"method":"status"}),
        Duration::from_millis(80),
    )
    .unwrap_err();
    assert_eq!(err.0, CtlErrorKind::Unavailable);

    let busy_sock = base.join("busy.sock");
    let listener = UnixListener::bind(&busy_sock).unwrap();
    let release = Arc::new(AtomicBool::new(false));
    let release_srv = Arc::clone(&release);
    let server = thread::spawn(move || {
        let _conn = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !release_srv.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
    });
    let err = ctl_request_classified(
        &busy_sock,
        json!({"method":"status"}),
        Duration::from_millis(80),
    )
    .unwrap_err();
    assert_eq!(err.0, CtlErrorKind::Busy);
    release.store(true, Ordering::Release);
    server.join().unwrap();

    // Closed listener with stale socket file => Unavailable (ConnectionRefused).
    let err = ctl_request_classified(
        &busy_sock,
        json!({"method":"status"}),
        Duration::from_millis(80),
    )
    .unwrap_err();
    assert_eq!(err.0, CtlErrorKind::Unavailable);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn usque_draw_loop_decouples_skips_from_probes_and_enforces_hard_caps() {
    // 5 skipped duplicate/cooling draws still allow all 3 actual usage probes (hits 8/8 draws and 3/3 probes).
    let mut stats = UsqueRotationStats::default();
    let err = run_usque_draw_loop(&mut stats, Instant::now(), |attempt, _| {
        if attempt < 5 {
            Ok(UsqueDrawOutcome::Skipped {
                colo: Some("DEL".into()),
                reason: "cooling bucket".into(),
            })
        } else {
            Ok(UsqueDrawOutcome::ProbeFailed {
                usage: Usage::QuotaLimited,
                colo: Some("DEL".into()),
                error: "QuotaLimited".into(),
            })
        }
    })
    .unwrap_err();
    assert_eq!(stats.draws, USQUE_MAX_CANDIDATE_DRAWS);
    assert_eq!(stats.probes, USQUE_MAX_USAGE_PROBES);
    assert_eq!(stats.skipped_duplicate_or_cooling, 5);
    assert_eq!(stats.quota_limited, 3);
    assert!(err.contains("8 draws/8"), "{err}");
    assert!(err.contains("3 probes/3"), "{err}");
    assert!(err.contains("3 QuotaLimited"), "{err}");
    assert!(err.contains("5 skipped duplicate/cooling"), "{err}");
    assert!(err.contains("colo=DEL"), "{err}");

    // Pure duplicate/cooling stream stops at the 8-draw cap with 0 probes.
    let mut stats = UsqueRotationStats::default();
    let err = run_usque_draw_loop(&mut stats, Instant::now(), |_, _| {
        Ok(UsqueDrawOutcome::Skipped {
            colo: Some("DEL".into()),
            reason: "duplicate".into(),
        })
    })
    .unwrap_err();
    assert_eq!(stats.draws, USQUE_MAX_CANDIDATE_DRAWS);
    assert_eq!(stats.probes, 0);
    assert_eq!(
        stats.skipped_duplicate_or_cooling,
        USQUE_MAX_CANDIDATE_DRAWS
    );
    assert!(err.contains("8 draws/8"), "{err}");
    assert!(err.contains("0 probes/3"), "{err}");
    assert!(err.contains("8 skipped duplicate/cooling"), "{err}");

    // 3 consecutive QuotaLimited probes stop at probe cap even with draws remaining.
    let mut stats = UsqueRotationStats::default();
    let err = run_usque_draw_loop(&mut stats, Instant::now(), |_, _| {
        Ok(UsqueDrawOutcome::ProbeFailed {
            usage: Usage::QuotaLimited,
            colo: Some("DEL".into()),
            error: "QuotaLimited".into(),
        })
    })
    .unwrap_err();
    assert_eq!(stats.draws, 3);
    assert_eq!(stats.probes, 3);
    assert!(err.contains("3 draws/8"), "{err}");
    assert!(err.contains("3 probes/3"), "{err}");

    // Hard 60-second wall-clock cap prevents further draws.
    assert!(!stats.can_continue(Duration::from_secs(0))); // probes already at cap
    let fresh = UsqueRotationStats::default();
    assert!(fresh.can_continue(Duration::from_secs(59)));
    assert!(!fresh.can_continue(USQUE_ROTATION_BUDGET));
}

#[test]
fn parse_trace_info_extracts_colo_and_stable_exit_preserves_it() {
    let body = "fl=1f\nh=www.cloudflare.com\nip=2a09:bac5:40e6:a82::1\ncolo=DEL\nwarp=on\n";
    let info = parse_trace_info(body).unwrap();
    assert_eq!(info.ip, "2a09:bac5:40e6:a82::1");
    assert_eq!(info.warp, "on");
    assert_eq!(info.colo.as_deref(), Some("DEL"));

    let mut calls = vec![info.clone(), info].into_iter();
    let stable =
        verify_stable_exit_info_with(Duration::from_secs(5), |_| Ok(calls.next().unwrap()))
            .unwrap();
    assert_eq!(stable.colo.as_deref(), Some("DEL"));
    assert_eq!(stable.bucket, "2a09:bac5:40e6:a82::/64");
}

#[cfg(unix)]
#[test]
fn retired_usque_grace_retention_early_reap_and_shutdown_cleanup() {
    let t0 = Instant::now();
    let grace = Duration::from_secs(30);
    let min_grace = Duration::from_secs(2);

    let live_old = Command::new("sleep").arg("30").spawn().unwrap();
    let live_old_pid = live_old.id();
    let mut state = ManagedTunnelState::default();
    state.retire(
        ManagedTunnel::Usque(ManagedUsque {
            child: live_old,
            port: 42001,
        }),
        t0,
    );

    // Entry retired after sample_time is retained.
    assert!(
        take_expired_retired_tunnels(
            &mut state,
            0,
            t0 - Duration::from_millis(10),
            grace,
            min_grace
        )
        .is_empty()
    );
    // Retained before min_grace even with zero old connections.
    assert!(
        take_expired_retired_tunnels(&mut state, 0, t0 + Duration::from_secs(1), grace, min_grace)
            .is_empty()
    );
    // Retained after min_grace while old connections remain active.
    assert!(
        take_expired_retired_tunnels(
            &mut state,
            1,
            t0 + Duration::from_secs(10),
            grace,
            min_grace
        )
        .is_empty()
    );
    assert!(is_process_alive(live_old_pid));

    // Reaped early once min_grace passes and zero old connections remain.
    let reaped =
        take_expired_retired_tunnels(&mut state, 0, t0 + Duration::from_secs(2), grace, min_grace);
    assert_eq!(reaped.len(), 1);
    drop(reaped);
    assert!(!is_process_alive(live_old_pid));

    // Forced reap after full grace even if old_connections > 0.
    let sticky = Command::new("sleep").arg("30").spawn().unwrap();
    let sticky_pid = sticky.id();
    state.retire(
        ManagedTunnel::Usque(ManagedUsque {
            child: sticky,
            port: 42002,
        }),
        t0,
    );
    let reaped = take_expired_retired_tunnels(&mut state, 3, t0 + grace, grace, min_grace);
    assert_eq!(reaped.len(), 1);
    drop(reaped);
    assert!(!is_process_alive(sticky_pid));

    // Shutdown immediately kills and reaps both active and retired processes.
    let active = Command::new("sleep").arg("30").spawn().unwrap();
    let active_pid = active.id();
    let retired = Command::new("sleep").arg("30").spawn().unwrap();
    let retired_pid = retired.id();
    let mut shutdown_state = ManagedTunnelState::new(Some(ManagedTunnel::Usque(ManagedUsque {
        child: active,
        port: 42003,
    })));
    shutdown_state.retire(
        ManagedTunnel::Usque(ManagedUsque {
            child: retired,
            port: 42004,
        }),
        t0,
    );
    let shared = Arc::new(Mutex::new(shutdown_state));
    let gateway = Arc::new(Gateway::start().unwrap());
    let reaper = spawn_retired_tunnel_reaper(Arc::clone(&gateway), Arc::clone(&shared)).unwrap();
    assert!(is_process_alive(active_pid));
    assert!(is_process_alive(retired_pid));
    gateway.shutdown();
    reaper.stop_and_join();
    shutdown_managed_tunnels(&shared);
    assert!(shared.lock().unwrap().active.is_none());
    assert!(shared.lock().unwrap().retired.is_empty());
    assert!(!is_process_alive(active_pid));
    assert!(!is_process_alive(retired_pid));
}

#[cfg(unix)]
#[test]
fn auto_limit_restores_persisted_cooldown_and_backoff_across_restarts() {
    let t0 = Instant::now();
    let epoch = now_ms();

    // Active cooldown is honored and consecutive_failures continues escalating.
    let active_snap = AutoLimitSnapshot {
        enabled: true,
        cooldown_until_ms: Some(epoch + 45_000),
        consecutive_failures: 2,
        ..AutoLimitSnapshot::default()
    };
    let mut active = CooldownPolicy::from_snapshot(&active_snap, t0, epoch);
    assert!(!active.can_trigger(t0));
    assert!(!active.can_trigger(t0 + Duration::from_secs(44)));
    assert!(active.can_trigger(t0 + Duration::from_secs(45)));
    assert_eq!(active.consecutive_failures(), 2);
    assert_eq!(active.record_failure(t0), Duration::from_secs(120));
    assert_eq!(active.consecutive_failures(), 3);

    // Huge corrupt future cooldown is clamped to max backoff (600s).
    let clamped_snap = AutoLimitSnapshot {
        cooldown_until_ms: Some(i64::MAX),
        consecutive_failures: 5,
        ..AutoLimitSnapshot::default()
    };
    let clamped = CooldownPolicy::from_snapshot(&clamped_snap, t0, epoch);
    assert!(!clamped.can_trigger(t0 + Duration::from_secs(599)));
    assert!(clamped.can_trigger(t0 + Duration::from_secs(600)));

    // Brief restart right after expiry preserves failure count while clearing next_allowed.
    let expired_snap = AutoLimitSnapshot {
        cooldown_until_ms: Some(epoch - 10_000),
        consecutive_failures: 2,
        ..AutoLimitSnapshot::default()
    };
    let mut expired = CooldownPolicy::from_snapshot(&expired_snap, t0, epoch);
    assert!(expired.can_trigger(t0));
    assert_eq!(expired.consecutive_failures(), 2);
    assert_eq!(expired.record_failure(t0), Duration::from_secs(120));

    // Stale expiry (> 600s) and missing cooldown reset consecutive_failures to 0.
    let stale_snap = AutoLimitSnapshot {
        cooldown_until_ms: Some(epoch - 600_001),
        consecutive_failures: 4,
        ..AutoLimitSnapshot::default()
    };
    let mut stale = CooldownPolicy::from_snapshot(&stale_snap, t0, epoch);
    assert!(stale.can_trigger(t0));
    assert_eq!(stale.consecutive_failures(), 0);
    assert_eq!(stale.record_failure(t0), Duration::from_secs(30));

    let missing_ts_snap = AutoLimitSnapshot {
        cooldown_until_ms: None,
        consecutive_failures: 3,
        ..AutoLimitSnapshot::default()
    };
    let missing_ts = CooldownPolicy::from_snapshot(&missing_ts_snap, t0, epoch);
    assert!(missing_ts.can_trigger(t0));
    assert_eq!(missing_ts.consecutive_failures(), 0);

    // Corrupt auto-rotate.json falls back cleanly to default policy.
    let base = PathBuf::from("/tmp").join(format!("occd-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let log_dir = engine_dir(&base, "data").join("opencode/log");
    fs::create_dir_all(&log_dir).unwrap();
    fs::write(auto_limit_state_path(&base), "{not json").unwrap();
    let corrupt = CooldownPolicy::from_snapshot(&load_auto_limit_state(&base), t0, epoch);
    assert!(corrupt.can_trigger(t0));
    assert_eq!(corrupt.consecutive_failures(), 0);

    // Watcher honors persisted active cooldown on startup without sending rotate.
    use std::os::unix::net::UnixListener;
    let socket = base.join("ctl.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let rotate_calls = Arc::new(AtomicU64::new(0));
    let rotate_calls_srv = Arc::clone(&rotate_calls);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_flag = Arc::clone(&stop_srv);
    let server = thread::spawn(move || {
        while !stop_srv_flag.load(Ordering::Acquire) {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv_flag.load(Ordering::Acquire) {
                break;
            }
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                if req["method"] == "rotate" {
                    rotate_calls_srv.fetch_add(1, Ordering::AcqRel);
                    let _ = writeln!(reader.get_mut(), "{}", json!({"ok":true,"rotated":true}));
                } else {
                    let _ = writeln!(
                        reader.get_mut(),
                        "{}",
                        json!({"ok":true,"backend":"usque","routing":true,"port":45678})
                    );
                }
            }
        }
    });

    let persisted = AutoLimitSnapshot {
        enabled: true,
        cooldown_until_ms: Some(now_ms() + 60_000),
        consecutive_failures: 1,
        ..AutoLimitSnapshot::default()
    };
    fs::write(
        auto_limit_state_path(&base),
        serde_json::to_vec(&persisted).unwrap(),
    )
    .unwrap();
    let log = isolated_log_path(&base);
    fs::write(&log, "").unwrap();
    let stop = Arc::new(StopSignal::new());
    let mut snapshot = load_auto_limit_state(&base);
    let policy = CooldownPolicy::restore(&mut snapshot, Instant::now(), now_ms());
    let runtime = Arc::new(Mutex::new(snapshot));
    let handle = spawn_auto_limit_watcher(
        base.clone(),
        socket.clone(),
        Arc::clone(&stop),
        Arc::clone(&runtime),
        policy,
    )
    .unwrap();

    fs::write(
        &log,
        "timestamp=2026-12-27T06:00:40.078Z level=ERROR providerID=opencode message=\"AI.Error.QuotaExceeded\"\n",
    )
    .unwrap();
    thread::sleep(Duration::from_millis(2400));
    stop.stop();
    handle.join().unwrap();
    stop_srv.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&socket);
    server.join().unwrap();

    assert_eq!(rotate_calls.load(Ordering::Acquire), 0);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn status_outputs_reports_exited_live_usque_process() {
    let config = Config {
        backend: Backend::Usque,
        routing: true,
        ..Config::default()
    };
    let live = json!({
        "ok": true,
        "port": 43210,
        "generation": 1,
        "connections": 0,
        "oldConnections": 0,
        "usqueAlive": false
    });
    let details = StatusDetails {
        live: Some(&live),
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "/usr/local/bin/usque",
        usque_config_exists: true,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (_, text) = status_outputs(&config, &details);
    assert!(text.contains("usque process: exited (will restart on next swap/rotate)"));
}

#[test]
fn ssh_target_parsing_validation_redaction_and_argv() {
    let alias = parse_ssh_target("arm").unwrap();
    assert_eq!(alias.destination, "arm");
    assert_eq!(alias.port, None);
    assert_eq!(alias.redacted(), "arm");
    assert_eq!(
        build_ssh_args(&alias, 43123),
        vec![
            "-N",
            "-D",
            "127.0.0.1:43123",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "ConnectTimeout=10",
            "--",
            "arm",
        ]
    );

    let full = parse_ssh_target("ubuntu@box.example.com:2222").unwrap();
    assert_eq!(full.destination, "ubuntu@box.example.com");
    assert_eq!(full.port, Some(2222));
    assert_eq!(full.redacted(), "***@box.example.com:2222");
    assert!(!full.redacted().contains("ubuntu"));
    assert_eq!(
        build_ssh_args(&full, 43124),
        vec![
            "-N",
            "-D",
            "127.0.0.1:43124",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "ConnectTimeout=10",
            "-p",
            "2222",
            "--",
            "ubuntu@box.example.com",
        ]
    );

    let v6_port = parse_ssh_target("ops@[2001:db8::1]:2202").unwrap();
    assert_eq!(v6_port.destination, "ops@2001:db8::1");
    assert_eq!(v6_port.port, Some(2202));
    assert_eq!(v6_port.redacted(), "***@2001:db8::1:2202");

    let bare_v6 = parse_ssh_target("2001:db8::5").unwrap();
    assert_eq!(bare_v6.destination, "2001:db8::5");
    assert_eq!(bare_v6.port, None);

    for bad in [
        "",
        "-oProxyCommand=id",
        "-v",
        "user@-evil",
        "user@host;id",
        "host with space",
        "host\nline",
        "host:0",
        "host:99999",
        "host:abc",
        "a@b@c",
        "[not-v6]",
        "[::1]:",
        "user@",
        "@host",
        "..",
    ] {
        assert!(
            parse_ssh_target(bad).is_err(),
            "expected reject for {bad:?}"
        );
    }

    // Deduplicates while preserving order.
    let targets = parse_ssh_targets(&["arm".into(), "arm".into(), "backup:2222".into()]).unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].raw, "arm");
    assert_eq!(targets[1].raw, "backup:2222");

    // CLI parses hyphenated values into SshCommand::Set so parse_ssh_target rejects them explicitly.
    let cli = Cli::try_parse_from(["ocrun", "ssh", "set", "-oProxyCommand=id"]).unwrap();
    assert!(matches!(
        cli.command,
        Some(Commands::Ssh {
            command: SshCommand::Set { ref hosts }
        }) if hosts == &["-oProxyCommand=id".to_owned()]
    ));
    assert!(Cli::try_parse_from(["ocrun", "backend", "ssh"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "ssh", "clear"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "ssh", "show"]).is_ok());
}

#[cfg(unix)]
#[test]
fn ssh_rotation_single_vs_multi_and_grace_retirement() {
    let single = parse_ssh_targets(&["ubuntu@arm".into()]).unwrap();
    assert!(ssh_rotation_candidates(&single, &single[0]).is_empty());
    let single_err = ssh_single_host_rotation_error(&single[0]);
    assert!(single_err.contains("only one target"));
    assert!(single_err.contains("***@arm"));
    assert!(!single_err.contains("ubuntu"));

    let multi = parse_ssh_targets(&["a".into(), "b".into(), "c".into()]).unwrap();
    let from_b: Vec<&str> = ssh_rotation_candidates(&multi, &multi[1])
        .into_iter()
        .map(|t| t.raw.as_str())
        .collect();
    assert_eq!(from_b, vec!["c", "a"]);

    // Cross-backend swap (usque -> ssh -> usque) retires the previous live child gracefully.
    let gateway = Gateway::start().unwrap();
    let usque_child = Command::new("sleep").arg("30").spawn().unwrap();
    let usque_pid = usque_child.id();
    let ssh_child = Command::new("sleep").arg("30").spawn().unwrap();
    let ssh_pid = ssh_child.id();
    let mut state = ManagedTunnelState::new(Some(ManagedTunnel::Usque(ManagedUsque {
        child: usque_child,
        port: 44001,
    })));
    let ssh_port = swap_live_ssh_route(
        &gateway,
        &mut state,
        ManagedSsh {
            child: ssh_child,
            port: 44002,
        },
    );
    assert_eq!(ssh_port, 44002);
    assert_eq!(
        gateway.upstream_redacted().as_deref(),
        Some("socks5h://127.0.0.1:44002")
    );
    assert_eq!(state.retired.len(), 1);
    assert!(is_process_alive(usque_pid));
    assert!(is_process_alive(ssh_pid));

    let shared = Arc::new(Mutex::new(state));
    gateway.shutdown();
    shutdown_managed_tunnels(&shared);
    assert!(!is_process_alive(usque_pid));
    assert!(!is_process_alive(ssh_pid));

    // Status surfaces dead ssh child and redacts username.
    let config = Config {
        backend: Backend::Ssh,
        routing: true,
        ssh_targets: vec!["ubuntu@arm:2222".into()],
        ssh_active: "ubuntu@arm:2222".into(),
        ..Config::default()
    };
    let live = json!({
        "ok": true,
        "port": 44005,
        "generation": 2,
        "connections": 0,
        "oldConnections": 0,
        "sshAlive": false
    });
    let details = StatusDetails {
        live: Some(&live),
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "",
        usque_config_exists: false,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&config, &details);
    assert!(text.contains("ssh process: exited (will restart on next swap/rotate)"));
    assert!(text.contains("***@arm:2222"));
    assert!(!text.contains("ubuntu"));
    assert_eq!(data["ssh"]["active"], "***@arm:2222");
}

#[test]
fn failover_chain_parsing_skipping_direct_and_primary_persistence() {
    // Parsing deduplicates while preserving order and rejects bad entries.
    let order = parse_failover_order("usque, ssh, tor, direct, ssh").unwrap();
    assert_eq!(
        order,
        vec![
            FailoverTarget::Usque,
            FailoverTarget::Ssh,
            FailoverTarget::Tor,
            FailoverTarget::Direct,
        ]
    );
    assert_eq!(format_failover_order(&order), "usque,ssh,tor,direct");
    assert!(parse_failover_order("").is_err());
    assert!(parse_failover_order("usque,,direct").is_err());
    assert!(parse_failover_order("usque,nope").is_err());

    // CLI subcommands parse cleanly.
    assert!(Cli::try_parse_from(["ocrun", "failover", "set", "usque,ssh,tor,direct"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "failover", "off"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "failover", "show"]).is_ok());

    // Legacy egress.json without failoverOrder / sshTargets defaults cleanly.
    let legacy: Config = serde_json::from_str(r#"{"backend":"usque","routing":true}"#).unwrap();
    assert!(legacy.failover_order.is_empty());
    assert!(legacy.ssh_targets.is_empty());

    let base = std::env::temp_dir().join(format!("ocfo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let now = now_ms();
    write_cooldown(&base, now + 60_000).unwrap();

    let config = Config {
        backend: Backend::Proxy,
        routing: true,
        failover_order: vec![
            FailoverTarget::Proxy,
            FailoverTarget::Wireguard,
            FailoverTarget::Usque,
            FailoverTarget::Ssh,
            FailoverTarget::Direct,
        ],
        ..Config::default()
    };
    let mut exhausted = std::collections::HashSet::new();
    exhausted.insert(FailoverTarget::Proxy);
    let mut tried = Vec::new();
    let chosen = walk_failover_chain(&base, &config, &exhausted, now, |target| {
        tried.push(target);
        Ok(())
    })
    .unwrap();
    // Proxy exhausted, Wireguard non-hot-swappable, Usque cooling, Ssh unconfigured => Direct.
    assert_eq!(chosen, FailoverTarget::Direct);
    assert_eq!(tried, vec![FailoverTarget::Direct]);

    // Non-IP refusal stops failover immediately without probing later entries.
    let mut tried_refusal = Vec::new();
    let refusal_config = Config {
        backend: Backend::Usque,
        routing: true,
        ssh_targets: vec!["arm".into()],
        failover_order: vec![FailoverTarget::Ssh, FailoverTarget::Direct],
        ..Config::default()
    };
    let err = walk_failover_chain(
        &base,
        &refusal_config,
        &std::collections::HashSet::new(),
        now,
        |target| {
            tried_refusal.push(target);
            Err("the provider refused free usage for a non-IP reason; SSH failover stopped".into())
        },
    )
    .unwrap_err();
    assert!(is_non_ip_refusal_error(&err));
    assert_eq!(tried_refusal, vec![FailoverTarget::Ssh]);

    // rotate_impl_with_failover never overwrites primary backend on disk when failing over.
    let primary_cfg = Config {
        backend: Backend::Wireguard,
        routing: true,
        failover_order: vec![FailoverTarget::Wireguard, FailoverTarget::Ssh],
        ..Config::default()
    };
    save_config(&base, &primary_cfg).unwrap();
    let mut runtime_cfg = primary_cfg.clone();
    let err = rotate_impl_with_failover(&base, &mut runtime_cfg, None, false, None, None, None)
        .unwrap_err();
    assert!(err.contains("failover chain exhausted"));
    let reloaded = load_config(&base).unwrap();
    assert_eq!(reloaded.backend, Backend::Wireguard);
    assert!(reloaded.routing);

    // Status renders active failover clearly in text and JSON.
    let live = json!({
        "ok": true,
        "port": 44010,
        "generation": 3,
        "connections": 0,
        "oldConnections": 0,
        "activeFailover": "direct"
    });
    let details = StatusDetails {
        live: Some(&live),
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "",
        usque_config_exists: false,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 1,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&refusal_config, &details);
    assert!(text.contains("backend: usque (active failover: direct)"));
    assert!(text.contains("failover: ssh,direct"));
    assert_eq!(data["activeFailover"], "direct");
    assert_eq!(data["failoverOrder"], json!(["ssh", "direct"]));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn ssh_offline_routing_and_ephemeral_gateway_do_not_require_preset_ssh_port() {
    let base = std::env::temp_dir().join(format!("ocssh-off-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let mut config = Config {
        backend: Backend::Ssh,
        routing: true,
        ssh_targets: vec!["arm".into()],
        ssh_active: "arm".into(),
        ssh_port: 0,
        ..Config::default()
    };

    // Offline routing on/off must not require an active ssh_port when no ctl.sock exists.
    assert!(swap_live_route(&base, &config, None).is_ok());
    routing(&base, &mut config, RoutingMode::Off).unwrap();
    assert!(!config.routing);

    // Ephemeral tunnel override must not eagerly call proxy_for(config) when ssh_port == 0.
    config.routing = true;
    let gateway = new_gateway_with_upstream(&config, Some(socks_upstream(43999)))
        .unwrap()
        .unwrap();
    assert_eq!(
        gateway.upstream_redacted().as_deref(),
        Some("socks5h://127.0.0.1:43999")
    );
    gateway.shutdown();

    // Without an override, proxy_for still rejects ssh_port == 0.
    let err = match new_gateway_with_upstream(&config, None) {
        Err(err) => err,
        Ok(_) => panic!("expected ssh_port == 0 without override to fail"),
    };
    assert!(err.contains("SSH local SOCKS port is not active"), "{err}");

    // Offline routed status trace must never fall back to a direct trace on tunnel/gateway failure.
    let broken_ssh = Config {
        backend: Backend::Ssh,
        routing: true,
        ssh_targets: Vec::new(),
        ssh_active: String::new(),
        ssh_port: 0,
        ..Config::default()
    };
    assert_eq!(trace_status_info(&broken_ssh, None), (None, None, None));

    let broken_proxy = Config {
        backend: Backend::Proxy,
        routing: true,
        proxy_active: String::new(),
        ..Config::default()
    };
    assert_eq!(trace_status_info(&broken_proxy, None), (None, None, None));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn ssh_set_reordering_resets_active_to_first_host() {
    let mut config = Config {
        backend: Backend::Usque,
        ssh_targets: vec!["arm".into()],
        ssh_active: "arm".into(),
        ssh_port: 44123,
        ..Config::default()
    };
    let (targets, active) = apply_ssh_set(&mut config, &["altare".into(), "arm".into()]).unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(active.raw, "altare");
    assert_eq!(config.ssh_active, "altare");
    assert_eq!(config.ssh_targets, vec!["altare", "arm"]);
    assert_eq!(config.ssh_port, 0);
    assert_eq!(config.backend, Backend::Usque);
}

#[cfg(unix)]
#[test]
fn wireproxy_profile_validation_permissions_and_redaction() {
    use std::os::unix::fs::PermissionsExt;

    let priv_key = "c3VwZXItc2VjcmV0LXByaXZhdGUta2V5LXRlc3Q=";
    let psk = "c3VwZXItc2VjcmV0LXByZXNoYXJlZC1rZXk=";
    let sample_conf = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.14.0.2/16\n\n[Peer]\nPublicKey = cGVlci1wdWJsaWMta2V5\nPresharedKey = {psk}\nEndpoint = 198.51.100.42:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
    );

    assert!(validate_wireproxy_profile_name("in-mum.prod.surfshark.com_wireguard_udp").is_ok());
    assert!(validate_wireproxy_profile_name("proton_free-1").is_ok());
    let too_long = "a".repeat(49);
    for bad in [
        "",
        "-evil",
        ".hidden",
        "trailing.",
        "a..b",
        "a/b",
        "a\\b",
        "bad name",
        "bad\nname",
        "bad\rname",
        too_long.as_str(),
    ] {
        assert!(
            validate_wireproxy_profile_name(bad).is_err(),
            "expected reject for {bad:?}"
        );
    }

    let base = std::env::temp_dir().join(format!("ocwp-val-{}", std::process::id()));
    let src_dir = base.join("src");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&src_dir).unwrap();

    let good_a = src_dir.join("in-mum.prod.surfshark.com_wireguard_udp.conf");
    let good_b = src_dir.join("proton-nl.conf");
    let split = src_dir.join("split.conf");
    let bad_txt = src_dir.join("notconf.txt");
    fs::write(&good_a, &sample_conf).unwrap();
    fs::write(&good_b, &sample_conf).unwrap();
    fs::write(&split, sample_conf.replace("0.0.0.0/0, ::/0", "10.0.0.0/8")).unwrap();
    fs::write(&bad_txt, &sample_conf).unwrap();

    // Rejects leading '-', newlines, split-tunnel, non-.conf, and duplicate names.
    assert!(import_wireproxy_profiles(&base, &["-evil.conf".into()]).is_err());
    assert!(import_wireproxy_profiles(&base, &["foo\nbar.conf".into()]).is_err());
    assert!(import_wireproxy_profiles(&base, &[bad_txt.to_string_lossy().into_owned()]).is_err());
    assert!(import_wireproxy_profiles(&base, &[split.to_string_lossy().into_owned()]).is_err());
    let dup = import_wireproxy_profiles(
        &base,
        &[
            good_b.to_string_lossy().into_owned(),
            good_b.to_string_lossy().into_owned(),
        ],
    )
    .unwrap_err();
    assert!(dup.contains("duplicate"));

    // Successful import sets 0700 on directory and 0600 on copied files.
    let imported = import_wireproxy_profiles(
        &base,
        &[
            good_a.to_string_lossy().into_owned(),
            good_b.to_string_lossy().into_owned(),
        ],
    )
    .unwrap();
    assert_eq!(imported.len(), 2);
    assert_eq!(
        fs::metadata(wireproxy_dir(&base))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for profile in &imported {
        assert_eq!(
            fs::metadata(&profile.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let redacted = profile.redacted();
        assert!(redacted.contains("198.51.100.42:51820"));
        assert!(!redacted.contains(priv_key));
        assert!(!redacted.contains(psk));
    }

    // Re-adding an existing profile name is rejected cleanly.
    assert!(import_wireproxy_profiles(&base, &[good_b.to_string_lossy().into_owned()]).is_err());

    // apply_wireproxy_add preserves config.backend and keeps active port when active remains.
    let good_c = src_dir.join("surfshark-sg.conf");
    fs::write(&good_c, &sample_conf).unwrap();
    let mut add_cfg = Config {
        backend: Backend::Usque,
        wireproxy_active: "proton-nl".into(),
        wireproxy_port: 44555,
        ..Config::default()
    };
    apply_wireproxy_add(
        &base,
        &mut add_cfg,
        &[good_c.to_string_lossy().into_owned()],
    )
    .unwrap();
    assert_eq!(add_cfg.backend, Backend::Usque);
    assert_eq!(add_cfg.wireproxy_active, "proton-nl");
    assert_eq!(add_cfg.wireproxy_port, 44555);
    remove_wireproxy_profile(&base, "surfshark-sg").unwrap();

    // When wireproxy_active is empty, apply_wireproxy_add picks the first imported profile and
    // resets wireproxy_port while still preserving config.backend.
    let mut fresh_cfg = Config {
        backend: Backend::Proxy,
        wireproxy_port: 44555,
        ..Config::default()
    };
    apply_wireproxy_add(
        &base,
        &mut fresh_cfg,
        &[good_c.to_string_lossy().into_owned()],
    )
    .unwrap();
    assert_eq!(fresh_cfg.backend, Backend::Proxy);
    assert_eq!(fresh_cfg.wireproxy_active, "surfshark-sg");
    assert_eq!(fresh_cfg.wireproxy_port, 0);
    remove_wireproxy_profile(&base, "surfshark-sg").unwrap();

    // Redaction verified in status text and JSON.
    let config = Config {
        backend: Backend::Wireproxy,
        routing: true,
        wireproxy_active: "proton-nl".into(),
        wireproxy_single_session: true,
        ..Config::default()
    };
    let profiles = list_wireproxy_profiles(&base).unwrap();
    let live = json!({
        "ok": true,
        "port": 44500,
        "generation": 1,
        "connections": 0,
        "oldConnections": 0,
        "wireproxyAlive": false
    });
    let details = StatusDetails {
        live: Some(&live),
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "",
        usque_config_exists: false,
        wireproxy_binary: "/usr/local/bin/wireproxy",
        wireproxy_profiles: &profiles,
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&config, &details);
    assert!(text.contains("wireproxy process: exited (will restart on next swap/rotate)"));
    assert!(text.contains("single-session: on"));
    assert!(text.contains("proton-nl (198.51.100.42:51820)"));
    assert!(!text.contains(priv_key));
    assert!(!text.contains(psk));
    assert!(!data.to_string().contains(priv_key));
    assert!(!data.to_string().contains(psk));

    // Remove rejects traversal/leading '-', works for valid profile; clear empties remaining.
    assert!(remove_wireproxy_profile(&base, "../evil").is_err());
    assert!(remove_wireproxy_profile(&base, "-evil").is_err());
    remove_wireproxy_profile(&base, "proton-nl").unwrap();
    assert_eq!(list_wireproxy_profiles(&base).unwrap().len(), 1);
    assert_eq!(clear_wireproxy_profiles(&base).unwrap(), 1);
    assert!(list_wireproxy_profiles(&base).unwrap().is_empty());

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn wireproxy_wrapper_ini_argv_and_drop_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("ocwp-ini-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let conf = base.join("nl.conf");
    fs::write(&conf, "[Interface]\nPrivateKey = k\n").unwrap();

    let (runtime_dir, wrapper_path) = write_wireproxy_wrapper(&conf, 45123).unwrap();
    assert_eq!(
        fs::metadata(&runtime_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&wrapper_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let ini = fs::read_to_string(&wrapper_path).unwrap();
    let canonical = fs::canonicalize(&conf).unwrap();
    assert!(ini.contains(&format!("WGConfig = {}", canonical.display())));
    assert!(ini.contains("[Socks5]"));
    assert!(ini.contains("BindAddress = 127.0.0.1:45123"));

    let args = build_wireproxy_args(&wrapper_path).unwrap();
    assert_eq!(args, vec!["-s", "-c", wrapper_path.to_str().unwrap()]);
    assert!(build_wireproxy_args(Path::new("/tmp/bad\nname.conf")).is_err());
    assert!(build_wireproxy_args(Path::new("/tmp/bad\rname.conf")).is_err());
    assert!(render_wireproxy_ini(Path::new("/tmp/bad\nname.conf"), 45123).is_err());

    let child = Command::new("sleep").arg("30").spawn().unwrap();
    let pid = child.id();
    let proc = ManagedWireproxy {
        profile: WireproxyProfile {
            name: "test".into(),
            path: canonical.clone(),
            endpoint: None,
        },
        child,
        port: 45123,
        runtime_dir: runtime_dir.clone(),
        wrapper_path: wrapper_path.clone(),
    };
    assert!(wrapper_path.exists());
    assert!(is_process_alive(pid));
    drop(proc);
    assert!(!is_process_alive(pid));
    assert!(!wrapper_path.exists());
    assert!(!runtime_dir.exists());

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn wireproxy_rotation_single_session_and_failover() {
    let p_a = WireproxyProfile {
        name: "a".into(),
        path: PathBuf::from("/tmp/a.conf"),
        endpoint: Some("198.51.100.1:51820".into()),
    };
    let p_b = WireproxyProfile {
        name: "b".into(),
        path: PathBuf::from("/tmp/b.conf"),
        endpoint: Some("198.51.100.2:51820".into()),
    };
    let p_c = WireproxyProfile {
        name: "c".into(),
        path: PathBuf::from("/tmp/c.conf"),
        endpoint: None,
    };
    assert!(wireproxy_rotation_candidates(std::slice::from_ref(&p_a), &p_a).is_empty());
    let single_err = wireproxy_single_profile_rotation_error(&p_a);
    assert!(single_err.contains("only one profile"));
    assert!(single_err.contains("a (198.51.100.1:51820)"));
    let profiles = [p_a, p_b.clone(), p_c];
    let from_b: Vec<&str> = wireproxy_rotation_candidates(&profiles, &p_b)
        .into_iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(from_b, vec!["c", "a"]);

    let make_wp = |port: u16, tag: &str| {
        let dir = std::env::temp_dir().join(format!("ocwp-sw-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wrapper = dir.join("wireproxy.conf");
        fs::write(&wrapper, "").unwrap();
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        (
            ManagedWireproxy {
                profile: p_b.clone(),
                child,
                port,
                runtime_dir: dir,
                wrapper_path: wrapper,
            },
            pid,
        )
    };

    // Multi-device mode (single_session = false): keeps old wireproxy alive in retired pool.
    let gateway = Gateway::start().unwrap();
    let (wp1, wp1_pid) = make_wp(45201, "m1");
    let (wp2, wp2_pid) = make_wp(45202, "m2");
    let mut state = ManagedTunnelState::new(Some(ManagedTunnel::Wireproxy(wp1)));
    let (port, stopped) = swap_live_wireproxy_route(&gateway, &mut state, wp2, false);
    assert_eq!(port, 45202);
    assert!(stopped.is_empty());
    assert_eq!(state.retired.len(), 1);
    assert!(is_process_alive(wp1_pid));
    assert!(is_process_alive(wp2_pid));
    drop(state);
    assert!(!is_process_alive(wp1_pid));
    assert!(!is_process_alive(wp2_pid));

    // Single-session mode (single_session = true): returns old wireproxy to drop outside lock.
    let (wp3, wp3_pid) = make_wp(45203, "s1");
    let (wp4, wp4_pid) = make_wp(45204, "s2");
    let mut state = ManagedTunnelState::new(Some(ManagedTunnel::Wireproxy(wp3)));
    let (port, stopped) = swap_live_wireproxy_route(&gateway, &mut state, wp4, true);
    assert_eq!(port, 45204);
    assert!(state.retired.is_empty());
    assert_eq!(stopped.len(), 1);
    drop(stopped);
    assert!(!is_process_alive(wp3_pid));
    assert!(is_process_alive(wp4_pid));
    drop(state);
    assert!(!is_process_alive(wp4_pid));

    let rollback_gateway = Arc::new(Gateway::start().unwrap());
    let (old, old_pid) = make_wp(45206, "old");
    rollback_gateway.set_upstream(socks_upstream(old.port));
    let owner = Arc::new(Mutex::new(ManagedTunnelState::new(Some(
        ManagedTunnel::Wireproxy(old),
    ))));
    let rejected = replace_wireproxy::<()>(
        true,
        Some(&rollback_gateway),
        Some(&owner),
        || {
            assert!(!is_process_alive(old_pid));
            assert!(rollback_gateway.upstream_redacted().is_none());
            Ok(None)
        },
        |profile, port| {
            assert_eq!(profile, &p_b);
            assert_eq!(port, 45206);
            Ok(make_wp(port, "restored").0)
        },
    );
    assert_eq!(rejected, Ok(None));
    assert!(rollback_gateway.upstream_redacted().is_some());
    assert!(owner.lock().unwrap().active.as_mut().unwrap().is_alive());
    let failed = replace_wireproxy::<()>(
        true,
        Some(&rollback_gateway),
        Some(&owner),
        || Err("replacement failed".into()),
        |_, _| Err("profile missing".into()),
    );
    assert!(failed.unwrap_err().contains("route unavailable"));
    assert!(rollback_gateway.upstream_redacted().is_none());
    assert!(owner.lock().unwrap().active.is_none());

    // Single-session mode does NOT kill a non-wireproxy tunnel (e.g., usque) prematurely.
    let usque_child = Command::new("sleep").arg("30").spawn().unwrap();
    let usque_pid = usque_child.id();
    let (wp5, wp5_pid) = make_wp(45205, "u1");
    let mut state = ManagedTunnelState::new(Some(ManagedTunnel::Usque(ManagedUsque {
        child: usque_child,
        port: 45200,
    })));
    let (_, stopped) = swap_live_wireproxy_route(&gateway, &mut state, wp5, true);
    assert!(stopped.is_empty());
    assert_eq!(state.retired.len(), 1);
    assert!(is_process_alive(usque_pid));
    assert!(is_process_alive(wp5_pid));
    gateway.shutdown();
    drop(state);
    assert!(!is_process_alive(usque_pid));
    assert!(!is_process_alive(wp5_pid));

    // FailoverTarget::Wireproxy parsing, skipping unconfigured, and primary egress.json preservation.
    let order = parse_failover_order("usque,wireproxy,ssh,direct").unwrap();
    assert_eq!(
        order,
        vec![
            FailoverTarget::Usque,
            FailoverTarget::Wireproxy,
            FailoverTarget::Ssh,
            FailoverTarget::Direct,
        ]
    );
    let base = std::env::temp_dir().join(format!("ocwp-fo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let cfg = Config {
        backend: Backend::Wireguard,
        routing: true,
        failover_order: vec![FailoverTarget::Wireguard, FailoverTarget::Wireproxy],
        ..Config::default()
    };
    save_config(&base, &cfg).unwrap();
    let mut runtime = cfg.clone();
    let err =
        rotate_impl_with_failover(&base, &mut runtime, None, false, None, None, None).unwrap_err();
    assert!(err.contains("wireproxy skipped (not configured)"), "{err}");
    let reloaded = load_config(&base).unwrap();
    assert_eq!(reloaded.backend, Backend::Wireguard);
    assert!(reloaded.routing);

    // CLI parsing for wireproxy subcommands (hyphenated values flow into validators).
    assert!(Cli::try_parse_from(["ocrun", "backend", "wireproxy"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "wireproxy", "add", "-evil.conf"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "wireproxy", "remove", "-evil"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "wireproxy", "clear"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "wireproxy", "show"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "wireproxy", "single-session", "on"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "wireproxy", "single-session", "off"]).is_ok());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn wireproxy_offline_routing_and_ephemeral_gateway_do_not_require_preset_port() {
    let base = std::env::temp_dir().join(format!("ocwp-off-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let mut config = Config {
        backend: Backend::Wireproxy,
        routing: true,
        wireproxy_active: "surfshark-in".into(),
        wireproxy_port: 0,
        ..Config::default()
    };

    assert!(swap_live_route(&base, &config, None).is_ok());
    routing(&base, &mut config, RoutingMode::Off).unwrap();
    assert!(!config.routing);

    config.routing = true;
    let gateway = new_gateway_with_upstream(&config, Some(socks_upstream(43998)))
        .unwrap()
        .unwrap();
    assert_eq!(
        gateway.upstream_redacted().as_deref(),
        Some("socks5h://127.0.0.1:43998")
    );
    gateway.shutdown();

    let err = match new_gateway_with_upstream(&config, None) {
        Err(err) => err,
        Ok(_) => panic!("expected wireproxy_port == 0 without override to fail"),
    };
    assert!(
        err.contains("wireproxy local SOCKS port is not active"),
        "{err}"
    );

    assert_eq!(
        trace_status_info_at(&base, &config, None),
        (None, None, None)
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn profiles_state_validation_permissions_sync_matching_and_status() {
    let base = std::env::temp_dir().join(format!("ocprof-test-{}", std::process::id()));
    let src_dir = base.join("src");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&src_dir).unwrap();

    // Default state is disabled with no mappings; malformed JSON falls back safely.
    assert_eq!(load_profile_state(&base), ProfileState::default());
    assert!(!load_profile_state(&base).enabled);
    fs::create_dir_all(profiles_dir(&base)).unwrap();
    fs::write(profiles_state_path(&base), "{broken-json").unwrap();
    assert_eq!(load_profile_state(&base), ProfileState::default());
    assert!(set_profiles_enabled(&base, true).is_err());
    assert!(clear_profiles(&base).is_err());
    assert_eq!(
        fs::read_to_string(profiles_state_path(&base)).unwrap(),
        "{broken-json"
    );
    fs::remove_file(profiles_state_path(&base)).unwrap();

    // Atomic on/off toggle round-trip.
    let on = set_profiles_enabled(&base, true).unwrap();
    assert!(on.enabled);
    assert!(load_profile_state(&base).enabled);
    let off = set_profiles_enabled(&base, false).unwrap();
    assert!(!off.enabled);
    assert!(!load_profile_state(&base).enabled);

    // Name & prefix validation and path-traversal rejection.
    assert!(validate_profile_name("coding_v2.1-beta").is_ok());
    assert!(validate_profile_name("_internal").is_ok());
    let shared = include_str!("../plugins/ocrun-profiles/state.ts");
    assert!(shared.contains("/^[A-Za-z0-9_][A-Za-z0-9._-]{0,47}$/"));
    assert!(shared.contains("crypto.randomBytes(6).toString(\"hex\")"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("text.trim().length === 0"));
    let too_long = "a".repeat(49);
    for bad in [
        "",
        "-bad",
        ".hidden",
        "trailing.",
        "a..b",
        "a/b",
        "a\\b",
        "bad name",
        "bad\nname",
        "bad\rname",
        too_long.as_str(),
    ] {
        assert!(
            validate_profile_name(bad).is_err(),
            "expected name reject for {bad:?}"
        );
    }
    assert_eq!(
        validate_model_prefix("OpenCode/MiniMax-M2").unwrap(),
        "opencode/minimax-m2"
    );
    for bad in ["", "-prefix", "has space", "line\nbreak", "ctrl\x07"] {
        assert!(
            validate_model_prefix(bad).is_err(),
            "expected prefix reject for {bad:?}"
        );
    }
    assert!(set_profile_mapping(&base, "opencode/m", "../evil.md").is_err());
    assert!(set_profile_mapping(&base, "opencode/m", "-evil.md").is_err());
    assert!(set_profile_mapping(&base, "-bad", "valid.md").is_err());

    // Non-.md, non-UTF-8, and >64 KiB rejected; exact 64 KiB accepted.
    let body = "SECRET_PROFILE_BODY_SENTINEL\n";
    let not_md = src_dir.join("notes.txt");
    fs::write(&not_md, body).unwrap();
    assert!(set_profile_mapping(&base, "opencode/a", not_md.to_str().unwrap()).is_err());

    let bad_utf8 = src_dir.join("badutf8.md");
    fs::write(&bad_utf8, [0xffu8, 0xfeu8, 0x80u8]).unwrap();
    assert!(set_profile_mapping(&base, "opencode/a", bad_utf8.to_str().unwrap()).is_err());

    let empty_md = src_dir.join("empty.md");
    fs::write(&empty_md, "").unwrap();
    assert!(set_profile_mapping(&base, "opencode/a", empty_md.to_str().unwrap()).is_err());

    let whitespace_md = src_dir.join("whitespace.md");
    fs::write(&whitespace_md, "  \n\t\r\n ").unwrap();
    assert!(set_profile_mapping(&base, "opencode/a", whitespace_md.to_str().unwrap()).is_err());

    let over_cap = src_dir.join("over.md");
    fs::write(&over_cap, vec![b'x'; MAX_PROFILE_BYTES + 1]).unwrap();
    assert!(set_profile_mapping(&base, "opencode/a", over_cap.to_str().unwrap()).is_err());

    let exact_cap = src_dir.join("exact.md");
    fs::write(&exact_cap, vec![b'x'; MAX_PROFILE_BYTES]).unwrap();
    let (_, _, exact_len) =
        set_profile_mapping(&base, "OpenCode/Exact", exact_cap.to_str().unwrap()).unwrap();
    assert_eq!(exact_len, MAX_PROFILE_BYTES);

    let short_md = src_dir.join("short.md");
    fs::write(&short_md, body).unwrap();
    set_profile_mapping(&base, "OpenCode/", short_md.to_str().unwrap()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(profiles_dir(&base))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for file in [
            profiles_state_path(&base),
            profile_file_path(&base, "short"),
            profile_file_path(&base, "exact"),
        ] {
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600,
                "expected 0600 on {}",
                file.display()
            );
        }
    }

    // Summary never prints raw profile bodies.
    set_profiles_enabled(&base, true).unwrap();
    let summary = format_profiles_summary(&base);
    assert!(summary.contains("enabled: on"));
    assert!(summary.contains("opencode/ -> short ("));
    assert!(summary.contains("opencode/exact -> exact (65536 bytes)"));
    assert!(!summary.contains("SECRET_PROFILE_BODY_SENTINEL"));

    // Dual-tier longest-prefix matching: provider-qualified beats bare model-ID match.
    let state = load_profile_state(&base);
    assert_eq!(
        match_profile_prefix("OPENCODE", "EXACT", &state.mappings),
        Some(("opencode/exact", "exact"))
    );
    assert_eq!(
        match_profile_prefix("opencode", "exact-v2", &state.mappings),
        Some(("opencode/exact", "exact"))
    );
    assert_eq!(
        match_profile_prefix("opencode", "other", &state.mappings),
        Some(("opencode/", "short"))
    );
    assert_eq!(
        match_profile_prefix("other", "model", &state.mappings),
        None
    );

    let mut dual_map = std::collections::BTreeMap::new();
    dual_map.insert("deepseek-v4.1".into(), "bare".into());
    dual_map.insert("opencode/deepseek".into(), "qualified".into());
    dual_map.insert("anthropic/deepseek".into(), "anthropic".into());
    assert_eq!(
        match_profile_prefix("other", "deepseek-v4.1-flash-free", &dual_map),
        Some(("deepseek-v4.1", "bare"))
    );
    assert_eq!(
        match_profile_prefix("opencode", "deepseek-v4.1-flash-free", &dual_map),
        Some(("opencode/deepseek", "qualified"))
    );
    let mut only_bare_and_other = std::collections::BTreeMap::new();
    only_bare_and_other.insert("deepseek-v4.1".into(), "bare".into());
    assert_eq!(
        match_profile_prefix("opencode", "deepseek-v4.1-flash-free", &only_bare_and_other),
        Some(("deepseek-v4.1", "bare"))
    );
    let mut only_anthropic = std::collections::BTreeMap::new();
    only_anthropic.insert("anthropic/deepseek".into(), "anthropic".into());
    assert_eq!(
        match_profile_prefix("opencode", "deepseek-v4.1-flash-free", &only_anthropic),
        None
    );

    // Status surfaces compact flags/counts without leaking bodies.
    let details = StatusDetails {
        live: None,
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "",
        usque_config_exists: false,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: state.enabled,
        profiles_mapped: state.mappings.len(),
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&Config::default(), &details);
    assert_eq!(data["profilesEnabled"], true);
    assert_eq!(data["profilesMapped"], 2);
    assert!(text.contains("profiles: on (2 mapped)"));
    assert!(!text.contains("SECRET_PROFILE_BODY_SENTINEL"));

    // Write-only-on-change plugin sync writes both index.ts and tui.tsx and leaves them untouched on second sync.
    assert!(sync_profile_plugin(&base).unwrap());
    let plugin_path = profile_plugin_path(&base);
    let tui_plugin_path = profile_tui_plugin_path(&base);
    assert_eq!(
        fs::read_to_string(&plugin_path).unwrap(),
        PROFILE_PLUGIN_SOURCE
    );
    assert_eq!(
        fs::read_to_string(&tui_plugin_path).unwrap(),
        PROFILE_TUI_PLUGIN_SOURCE
    );
    assert!(
        PROFILE_PLUGIN_SOURCE
            .contains("/ocprofile [on|off|toggle|sync|status|repo set|pin|unpin|show|clear]")
    );
    assert!(PROFILE_PLUGIN_SOURCE.contains("hook calls:"));
    assert!(PROFILE_TUI_PLUGIN_SOURCE.contains("Toggle ocrun profiles"));
    assert!(PROFILE_TUI_PLUGIN_SOURCE.contains("Profiles: ON"));
    assert!(PROFILE_TUI_PLUGIN_SOURCE.contains("Profiles: OFF"));
    let mtime_before = fs::metadata(&plugin_path).unwrap().modified().unwrap();
    let tui_mtime_before = fs::metadata(&tui_plugin_path).unwrap().modified().unwrap();
    #[cfg(unix)]
    let (ino_before, tui_ino_before) = {
        use std::os::unix::fs::MetadataExt;
        (
            fs::metadata(&plugin_path).unwrap().ino(),
            fs::metadata(&tui_plugin_path).unwrap().ino(),
        )
    };
    std::thread::sleep(Duration::from_millis(20));
    assert!(!sync_profile_plugin(&base).unwrap());
    assert_eq!(
        fs::metadata(&plugin_path).unwrap().modified().unwrap(),
        mtime_before
    );
    assert_eq!(
        fs::metadata(&tui_plugin_path).unwrap().modified().unwrap(),
        tui_mtime_before
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&plugin_path).unwrap().ino(), ino_before);
        assert_eq!(
            fs::metadata(&tui_plugin_path).unwrap().ino(),
            tui_ino_before
        );
    }
    fs::write(&plugin_path, "stale").unwrap();
    assert!(sync_profile_plugin(&base).unwrap());
    assert_eq!(
        fs::read_to_string(&plugin_path).unwrap(),
        PROFILE_PLUGIN_SOURCE
    );
    fs::write(&tui_plugin_path, "stale").unwrap();
    assert!(sync_profile_plugin(&base).unwrap());
    assert_eq!(
        fs::read_to_string(&tui_plugin_path).unwrap(),
        PROFILE_TUI_PLUGIN_SOURCE
    );

    // engine_env wires OCRUN_PROFILES_DIR alongside XDG_CONFIG_HOME.
    let mut cmd = Command::new("true");
    engine_env(&mut cmd, &base).unwrap();
    let profiles_env = cmd
        .get_envs()
        .find(|(k, _)| *k == "OCRUN_PROFILES_DIR")
        .and_then(|(_, v)| v)
        .unwrap();
    assert_eq!(Path::new(profiles_env), profiles_dir(&base));

    // Unset, orphan cleanup vs shared retention, and clear.
    let shared_md = src_dir.join("shared.md");
    fs::write(&shared_md, "shared profile body\n").unwrap();
    let alt_md = src_dir.join("alt.md");
    fs::write(&alt_md, "alt profile body\n").unwrap();
    set_profile_mapping(&base, "p/one", shared_md.to_str().unwrap()).unwrap();
    set_profile_mapping(&base, "p/two", shared_md.to_str().unwrap()).unwrap();
    assert!(profile_file_path(&base, "shared").exists());
    // Replacing p/one keeps shared.md because p/two still references it.
    set_profile_mapping(&base, "p/one", alt_md.to_str().unwrap()).unwrap();
    assert!(profile_file_path(&base, "shared").exists());
    assert!(profile_file_path(&base, "alt").exists());
    // Unsetting p/one removes alt.md because nothing else references it.
    assert_eq!(unset_profile_mapping(&base, "p/one").unwrap(), "p/one");
    assert!(!profile_file_path(&base, "alt").exists());
    // Unsetting p/two now removes shared.md because it is unreferenced.
    assert_eq!(unset_profile_mapping(&base, "p/two").unwrap(), "p/two");
    assert!(!profile_file_path(&base, "shared").exists());
    // Replacing an unreferenced prefix with a different profile removes the old file.
    set_profile_mapping(&base, "p/solo", shared_md.to_str().unwrap()).unwrap();
    assert!(profile_file_path(&base, "shared").exists());
    set_profile_mapping(&base, "p/solo", alt_md.to_str().unwrap()).unwrap();
    assert!(!profile_file_path(&base, "shared").exists());
    assert!(profile_file_path(&base, "alt").exists());
    assert_eq!(unset_profile_mapping(&base, "p/solo").unwrap(), "p/solo");
    assert!(!profile_file_path(&base, "alt").exists());

    assert_eq!(
        unset_profile_mapping(&base, "OpenCode/Exact").unwrap(),
        "opencode/exact"
    );
    assert!(!profile_file_path(&base, "exact").exists());
    assert!(unset_profile_mapping(&base, "opencode/missing").is_err());
    assert_eq!(load_profile_state(&base).mappings.len(), 1);
    assert_eq!(clear_profiles(&base).unwrap(), 1);
    assert_eq!(load_profile_state(&base), ProfileState::default());

    // CLI parsing (hyphenated values flow into validators).
    assert!(Cli::try_parse_from(["ocrun", "profile", "on"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "off"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "set", "-bad", "-evil.md"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "unset", "-bad"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "clear"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "show"]).is_ok());

    let _ = fs::remove_dir_all(&base);
}

struct MockHttpRoute {
    status: u16,
    etag: Option<String>,
    body: String,
    expected_if_none_match: Option<String>,
    not_modified_if_etag_matches: bool,
}

type MockSeenRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;

fn spawn_mock_profile_server(
    routes: Arc<Mutex<std::collections::HashMap<String, MockHttpRoute>>>,
) -> (String, MockSeenRequests, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stop_clone = Arc::clone(&stop);
    let seen_clone = Arc::clone(&seen);
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_clone.load(Ordering::Acquire) && Instant::now() < deadline {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = vec![0u8; 8192];
            let Ok(n) = stream.read(&mut req_buf) else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let mut lines = req.lines();
            let request_line = lines.next().unwrap_or("");
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            if path == "/__stop__" {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                break;
            }
            let inm = lines.find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("if-none-match")
                    .then(|| v.trim().to_owned())
            });
            seen_clone
                .lock()
                .unwrap()
                .push((path.to_owned(), inm.clone()));

            let (status, etag, body) = {
                let map = routes.lock().unwrap();
                match map.get(path) {
                    Some(route) => {
                        let matched_etag = route.not_modified_if_etag_matches
                            && route.etag.is_some()
                            && inm.as_deref() == route.etag.as_deref();
                        if matched_etag
                            || (route.expected_if_none_match.is_some()
                                && inm == route.expected_if_none_match)
                        {
                            (304, route.etag.clone(), String::new())
                        } else {
                            (route.status, route.etag.clone(), route.body.clone())
                        }
                    }
                    None => (404, None, "not found".to_owned()),
                }
            };
            let reason = match status {
                200 => "OK",
                304 => "Not Modified",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Error",
            };
            let etag_header = etag.map(|e| format!("ETag: {e}\r\n")).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\n{etag_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (base_url, seen, handle)
}

#[test]
fn profile_remote_validation_legacy_compat_and_sha256() {
    // FIPS 180-4 SHA-256 test vector.
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(remote_local_name("prompts/model.md").len(), 32);
    assert!(validate_profile_name(&remote_local_name("prompts/model.md")).is_ok());

    // URL normalization & strict rejection.
    assert_eq!(
        normalize_github_repo("acme/profiles").unwrap(),
        "acme/profiles"
    );
    assert_eq!(
        normalize_github_repo("https://github.com/acme/profiles").unwrap(),
        "acme/profiles"
    );
    assert_eq!(
        normalize_github_repo("https://github.com/acme/profiles.git/").unwrap(),
        "acme/profiles"
    );
    for bad in [
        "",
        "-evil/repo",
        "owner",
        "owner/repo/extra",
        "http://github.com/acme/profiles",
        "https://evil.example/acme/profiles",
        "https://api.github.com/acme/profiles",
        "https://github.com/acme/../profiles",
        "https://github.com/acme/profiles?token=1",
        "ssh://git@github.com/acme/profiles",
        "owner/repo with space",
    ] {
        assert!(
            normalize_github_repo(bad).is_err(),
            "expected repo reject for {bad:?}"
        );
    }

    assert_eq!(validate_git_ref("main").unwrap(), "main");
    assert_eq!(validate_git_ref("release/v1.0").unwrap(), "release/v1.0");
    for bad in [
        "", "-main", "a..b", "bad ref", "a?b", "a#b", "/main", "main/",
    ] {
        assert!(
            validate_git_ref(bad).is_err(),
            "expected ref reject for {bad:?}"
        );
    }

    assert_eq!(
        validate_repo_rel_path("manifest.json", false).unwrap(),
        "manifest.json"
    );
    assert_eq!(
        validate_repo_rel_path("prompts/Model Profile.md", true).unwrap(),
        "prompts/Model Profile.md"
    );
    for bad in [
        "",
        "/abs.md",
        "-flag.md",
        "../escape.md",
        "dir/../escape.md",
        ".hidden/a.md",
        "dir/.secret.md",
        "a\\b.md",
        "a?b.md",
        "a#b.md",
        "dir//a.md",
    ] {
        assert!(
            validate_repo_rel_path(bad, true).is_err(),
            "expected path reject for {bad:?}"
        );
    }
    assert!(validate_repo_rel_path("prompts/not-md.txt", true).is_err());

    // Legacy v0.7.0 state.json (no remote field) deserializes cleanly.
    let legacy: ProfileState =
        serde_json::from_str(r#"{"enabled":true,"mappings":{"m":"local"}}"#).unwrap();
    assert!(legacy.enabled);
    assert_eq!(legacy.mappings.get("m").map(String::as_str), Some("local"));
    assert!(legacy.remote.is_none());

    // Normalized tree stem matching (compact alphanumeric version match without date suffix).
    let mut tree_map = std::collections::BTreeMap::new();
    tree_map.insert(
        "deepseekv4-1-flash-1214".into(),
        "deepseekv4-1-flash-1214.md".into(),
    );
    let tree_remote = RemoteProfileConfig {
        repo: "acme/profiles".into(),
        index_kind: "tree".into(),
        mappings: tree_map,
        ..RemoteProfileConfig::default()
    };
    assert_eq!(
        match_remote_profile("opencode", "deepseek-v4.1-flash", &tree_remote),
        Some(("deepseekv4-1-flash-1214", "deepseekv4-1-flash-1214.md"))
    );
    assert_eq!(
        match_remote_profile("opencode", "deepseek-v4.1-flash-free", &tree_remote),
        Some(("deepseekv4-1-flash-1214", "deepseekv4-1-flash-1214.md"))
    );
    assert_eq!(
        match_remote_profile("opencode", "other-model", &tree_remote),
        None
    );

    // Production plugin invariants (locked hosts, single badge slot, /ocprofile repo + sync, toast notices).
    assert!(
        PROFILE_PLUGIN_SOURCE
            .contains("/ocprofile [on|off|toggle|sync|status|repo set|pin|unpin|show|clear]")
    );
    assert!(PROFILE_PLUGIN_SOURCE.contains(r#"LAST_NOTICE_FILE = ".last-notice.json""#));
    assert!(PROFILE_PLUGIN_SOURCE.contains("missing: no profile for "));
    assert!(PROFILE_PLUGIN_SOURCE.contains("repo\\s+set\\s+"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("repo\\s+pin\\s+"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("repo\\s+unpin\\s+"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("repo show"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("repo clear"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("referencedRemotePaths"));
    // emitMissingNotice must never call ctx.session.synthetic inside the context hook.
    let emit_body = PROFILE_PLUGIN_SOURCE
        .split("const emitMissingNotice =")
        .nth(1)
        .and_then(|rest| rest.split("const formatRepoSummary =").next())
        .expect("emitMissingNotice block missing");
    assert!(emit_body.contains("LAST_NOTICE_FILE"));
    assert!(!emit_body.contains("ctx.session.synthetic"));
    let context_body = PROFILE_PLUGIN_SOURCE
        .split(r#"await ctx.session.hook("context""#)
        .nth(1)
        .and_then(|rest| rest.split("await ctx.command.transform").next())
        .expect("context hook block missing");
    assert!(!context_body.contains("ctx.session.synthetic"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("https://api.github.com"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("https://raw.githubusercontent.com"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("AbortSignal.timeout"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("INDEX_ERROR_BACKOFF_MS"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("skipConditional"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("content-length"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("getReader"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("assertAllowedGitHubUrl(res.url)"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("assertAllowedGitHubUrl(treeRes.url)"));
    assert!(PROFILE_PLUGIN_SOURCE.contains("pruneOrphanRemoteFiles"));
    assert!(PROFILE_TUI_PLUGIN_SOURCE.contains("prompt.footer.status"));
    assert!(PROFILE_TUI_PLUGIN_SOURCE.contains(".last-notice.json"));
    assert!(PROFILE_TUI_PLUGIN_SOURCE.contains("variant: \"warning\""));
    assert!(!PROFILE_TUI_PLUGIN_SOURCE.contains(r#"append: "home.footer.status""#));
    assert!(!PROFILE_TUI_PLUGIN_SOURCE.contains("fetch("));
    assert!(!PROFILE_TUI_PLUGIN_SOURCE.contains("api.github.com"));
    assert!(!PROFILE_TUI_PLUGIN_SOURCE.contains("raw.githubusercontent.com"));
    assert!(!PROFILE_TUI_PLUGIN_SOURCE.contains("maybeBackgroundSync"));
    assert!(!PROFILE_PLUGIN_SOURCE.contains("OCRUN_PROFILES_TEST_BASE_URL"));

    // CLI parsing for repo set|pin|unpin|show|clear and sync subcommands.
    assert!(
        Cli::try_parse_from([
            "ocrun",
            "profile",
            "repo",
            "set",
            "https://github.com/acme/profiles",
            "--ref",
            "main",
            "--manifest",
            "manifest.json"
        ])
        .is_ok()
    );
    assert!(Cli::try_parse_from(["ocrun", "profile", "repo", "set", "-bad"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "ocrun",
            "profile",
            "repo",
            "pin",
            "sonnet",
            "Anthropic/Sonnet v2.md"
        ])
        .is_ok()
    );
    assert!(Cli::try_parse_from(["ocrun", "profile", "repo", "unpin", "sonnet"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "repo", "show"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "repo", "clear"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "profile", "sync"]).is_ok());

    // Precedence check: remote.pins beats remote.mappings (and dual-tier longest-prefix applies).
    let mut pin_map = std::collections::BTreeMap::new();
    pin_map.insert("sonnet".into(), "Anthropic/Sonnet v2.md".into());
    let mut auto_map = std::collections::BTreeMap::new();
    auto_map.insert("opencode/sonnet".into(), "auto/sonnet.md".into());
    let pinned_remote = RemoteProfileConfig {
        repo: "acme/profiles".into(),
        index_kind: "tree".into(),
        pins: pin_map,
        mappings: auto_map,
        ..RemoteProfileConfig::default()
    };
    assert_eq!(
        match_remote_profile("opencode", "sonnet-4", &pinned_remote),
        Some(("sonnet", "Anthropic/Sonnet v2.md"))
    );
}

#[test]
fn profile_remote_sync_manifest_etag_update_error_and_precedence() {
    let base = std::env::temp_dir().join(format!("ocprof-sync-{}", std::process::id()));
    let src_dir = base.join("src");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&src_dir).unwrap();

    // Configure manual local mapping first to verify precedence + clear preservation.
    let local_md = src_dir.join("local.md");
    fs::write(&local_md, "MANUAL_LOCAL_SENTINEL\n").unwrap();
    set_profile_mapping(&base, "model-a", local_md.to_str().unwrap()).unwrap();
    set_profiles_enabled(&base, true).unwrap();

    let saved = set_profile_repo(
        &base,
        "https://github.com/acme/profiles",
        "main",
        "manifest.json",
    )
    .unwrap();
    assert_eq!(saved.repo, "acme/profiles");

    let routes = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let manifest_path = "/acme/profiles/main/manifest.json";
    let file_path_raw = "/acme/profiles/main/prompts/Model%20One.md";
    {
        let mut map = routes.lock().unwrap();
        map.insert(
            manifest_path.to_owned(),
            MockHttpRoute {
                status: 200,
                etag: Some("\"idx-v1\"".into()),
                body: r#"{"mappings":{"model-a":"prompts/Model One.md"}}"#.into(),
                expected_if_none_match: None,
                not_modified_if_etag_matches: true,
            },
        );
        map.insert(
            file_path_raw.to_owned(),
            MockHttpRoute {
                status: 200,
                etag: Some("\"file-v1\"".into()),
                body: "REMOTE_BODY_V1_SECRET\n".into(),
                expected_if_none_match: None,
                not_modified_if_etag_matches: true,
            },
        );
    }

    let (mock_url, seen, server) = spawn_mock_profile_server(Arc::clone(&routes));
    let endpoints = RemoteEndpoints {
        api_base: mock_url.clone(),
        raw_base: mock_url.clone(),
    };

    // 1. Cold download (200 OK) caches file under profiles/remote/ with 0600 perms and saves ETag.
    let r1 = sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
        .unwrap();
    assert_eq!(
        (r1.updated, r1.unchanged, r1.failed, r1.cached),
        (1, 0, 0, 1)
    );
    let state1 = load_profile_state(&base);
    let remote1 = state1.remote.as_ref().unwrap();
    assert_eq!(remote1.index_kind, "manifest");
    assert_eq!(remote1.index_etag, "\"idx-v1\"");
    let cached_meta = remote1.files.get("prompts/Model One.md").unwrap();
    assert_eq!(cached_meta.etag, "\"file-v1\"");
    let cached_path = remote_profile_file_path(&base, &cached_meta.local_name);
    assert_eq!(
        fs::read_to_string(&cached_path).unwrap(),
        "REMOTE_BODY_V1_SECRET\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(profiles_remote_dir(&base))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&cached_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let mtime_v1 = fs::metadata(&cached_path).unwrap().modified().unwrap();

    // 2. Conditional re-sync (304 Not Modified) keeps cached file and mtime untouched.
    thread::sleep(Duration::from_millis(25));
    seen.lock().unwrap().clear();
    let r2 = sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
        .unwrap();
    assert_eq!((r2.updated, r2.unchanged, r2.failed), (0, 1, 0));
    assert!(
        load_profile_state(&base).remote.unwrap().files["prompts/Model One.md"].updated_ms
            > cached_meta.updated_ms
    );
    assert_eq!(
        fs::metadata(&cached_path).unwrap().modified().unwrap(),
        mtime_v1
    );
    {
        let requests = seen.lock().unwrap();
        assert!(
            requests
                .iter()
                .any(|(p, inm)| p == manifest_path && inm.as_deref() == Some("\"idx-v1\""))
        );
        assert!(
            requests
                .iter()
                .any(|(p, inm)| p == file_path_raw && inm.as_deref() == Some("\"file-v1\""))
        );
    }

    // 3. Updated remote file (200 OK with new ETag) replaces cached file atomically.
    for damaged in [
        vec![b' '; cached_meta.size_bytes],
        vec![0xff; cached_meta.size_bytes],
        vec![b'a'; MAX_PROFILE_BYTES + 1],
    ] {
        fs::write(&cached_path, damaged).unwrap();
        seen.lock().unwrap().clear();
        let repaired =
            sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
                .unwrap();
        assert_eq!(repaired.updated, 1);
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|(p, etag)| p == file_path_raw && etag.is_none())
        );
    }
    {
        let mut map = routes.lock().unwrap();
        let f = map.get_mut(file_path_raw).unwrap();
        f.etag = Some("\"file-v2\"".into());
        f.body = "REMOTE_BODY_V2_SECRET\n".into();
    }
    let r3 = sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
        .unwrap();
    assert_eq!((r3.updated, r3.unchanged, r3.failed), (1, 0, 0));
    assert_eq!(
        fs::read_to_string(&cached_path).unwrap(),
        "REMOTE_BODY_V2_SECRET\n"
    );
    assert_eq!(
        load_profile_state(&base)
            .remote
            .unwrap()
            .files
            .get("prompts/Model One.md")
            .unwrap()
            .etag,
        "\"file-v2\""
    );

    // A valid index with a failed file still produces a report, but the CLI must fail.
    print_profile_sync_report(&r3).unwrap();
    pin_remote_profile(&base, "missing", "missing.md").unwrap();
    let mut failed =
        sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
            .unwrap();
    assert_eq!((failed.unchanged, failed.failed), (1, 1));
    assert!(failed.last_error.contains("HTTP 404"));
    assert!(print_profile_sync_report(&failed).is_err());
    failed.last_error.clear();
    assert!(print_profile_sync_report(&failed).is_err());
    unpin_remote_profile(&base, "missing").unwrap();

    // 4. 500 error on index keeps existing cached file intact and records lastError.
    {
        let mut map = routes.lock().unwrap();
        let idx = map.get_mut(manifest_path).unwrap();
        idx.status = 500;
        idx.not_modified_if_etag_matches = false;
    }
    let err = sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
        .unwrap_err();
    assert!(err.contains("HTTP 500"), "{err}");
    assert_eq!(
        fs::read_to_string(&cached_path).unwrap(),
        "REMOTE_BODY_V2_SECRET\n"
    );
    assert!(
        load_profile_state(&base)
            .remote
            .unwrap()
            .last_error
            .contains("HTTP 500")
    );

    // Manual local mapping always takes precedence over remote mapping, and summaries redact bodies.
    let state_after = load_profile_state(&base);
    assert_eq!(
        match_profile_prefix("opencode", "model-a", &state_after.mappings),
        Some(("model-a", "local"))
    );
    let summary = format_profiles_summary(&base);
    assert!(summary.contains("remote: acme/profiles@main (1 cached, 1 mapped)"));
    assert!(!summary.contains("REMOTE_BODY_V2_SECRET"));
    assert!(!summary.contains("MANUAL_LOCAL_SENTINEL"));
    let repo_summary = format_profile_repo_summary(&base);
    assert!(repo_summary.contains("repo: acme/profiles@main"));
    assert!(repo_summary.contains("prompts/Model One.md"));
    assert!(!repo_summary.contains("REMOTE_BODY_V2_SECRET"));

    // Status text + JSON surface remote repo and cached count.
    let details = StatusDetails {
        live: None,
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "",
        usque_config_exists: false,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: true,
        profiles_mapped: 1,
        profiles_remote_repo: Some("acme/profiles@main"),
        profiles_remote_cached: 1,
    };
    let (data, text) = status_outputs(&Config::default(), &details);
    assert_eq!(data["profilesRemote"]["repo"], "acme/profiles@main");
    assert_eq!(data["profilesRemote"]["cached"], 1);
    assert!(text.contains("profiles: on (1 mapped, remote: acme/profiles@main, 1 cached)"));

    // Clearing repo removes profiles/remote/ without touching manual local .md files.
    assert!(clear_profile_repo(&base).unwrap());
    assert!(!profiles_remote_dir(&base).exists());
    assert!(profile_file_path(&base, "local").is_file());
    assert!(load_profile_state(&base).remote.is_none());

    // Orphan pruning on manifest update removes stale unpinned files while preserving pinned ones.
    set_profile_repo(&base, "acme/profiles", "main", "manifest.json").unwrap();
    let pinned_raw = "/acme/profiles/main/Anthropic/Sonnet%20v2.md";
    routes.lock().unwrap().insert(
        pinned_raw.to_owned(),
        MockHttpRoute {
            status: 200,
            etag: Some("\"pin-v1\"".into()),
            body: "PINNED_BODY_V1\n".into(),
            expected_if_none_match: None,
            not_modified_if_etag_matches: true,
        },
    );
    let (pin_prefix, pin_rel) =
        pin_remote_profile(&base, "Sonnet", "Anthropic/Sonnet v2.md").unwrap();
    assert_eq!(
        (pin_prefix.as_str(), pin_rel.as_str()),
        ("sonnet", "Anthropic/Sonnet v2.md")
    );
    assert!(pin_remote_profile(&base, "bad", "../escape.md").is_err());
    {
        let mut map = routes.lock().unwrap();
        let idx = map.get_mut(manifest_path).unwrap();
        idx.status = 200;
        idx.etag = Some("\"idx-v2\"".into());
        idx.body = r#"{"mappings":{"model-a":"prompts/Model One.md"}}"#.into();
        idx.not_modified_if_etag_matches = true;
    }
    let pin_sync =
        sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
            .unwrap();
    assert_eq!(pin_sync.updated, 2);
    let after_pin_sync = load_profile_state(&base).remote.unwrap();
    let kept_path = remote_profile_file_path(
        &base,
        &after_pin_sync
            .files
            .get("prompts/Model One.md")
            .unwrap()
            .local_name,
    );
    let pinned_path = remote_profile_file_path(
        &base,
        &after_pin_sync
            .files
            .get("Anthropic/Sonnet v2.md")
            .unwrap()
            .local_name,
    );
    assert!(kept_path.is_file());
    assert!(pinned_path.is_file());
    assert!(format_profile_repo_summary(&base).contains("pin: sonnet -> Anthropic/Sonnet v2.md"));
    let orphan_path = remote_profile_file_path(&base, &remote_local_name("prompts/Old.md"));
    fs::write(&orphan_path, "OLD\n").unwrap();
    {
        let mut map = routes.lock().unwrap();
        let idx = map.get_mut(manifest_path).unwrap();
        idx.etag = Some("\"idx-v3\"".into());
        idx.body = r#"{"mappings":{}}"#.into();
    }
    sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false).unwrap();
    assert!(!kept_path.exists());
    assert!(!orphan_path.exists());
    // Pinned file survives index refresh and orphan pruning, and keeps updating via ETag.
    assert!(pinned_path.is_file());
    {
        let mut map = routes.lock().unwrap();
        let p = map.get_mut(pinned_raw).unwrap();
        p.etag = Some("\"pin-v2\"".into());
        p.body = "PINNED_BODY_V2\n".into();
    }
    sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false).unwrap();
    assert_eq!(
        fs::read_to_string(&pinned_path).unwrap(),
        "PINNED_BODY_V2\n"
    );
    assert_eq!(unpin_remote_profile(&base, "Sonnet").unwrap(), "sonnet");
    assert!(unpin_remote_profile(&base, "sonnet").is_err());
    sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false).unwrap();
    assert!(!pinned_path.exists());
    assert!(load_profile_state(&base).remote.unwrap().files.is_empty());

    // clear_profiles removes both manual local .md files and profiles/remote/.
    fs::create_dir_all(profiles_remote_dir(&base)).unwrap();
    fs::write(orphan_path.clone(), "LEFTOVER\n").unwrap();
    assert_eq!(clear_profiles(&base).unwrap(), 1);
    assert!(!profile_file_path(&base, "local").exists());
    assert!(!profiles_remote_dir(&base).exists());
    assert_eq!(load_profile_state(&base), ProfileState::default());

    // Stop mock server cleanly.
    let _ = ureq::get(&format!("{mock_url}/__stop__")).call();
    let _ = server.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn profile_remote_sync_falls_back_to_git_trees_on_manifest_404() {
    let base = std::env::temp_dir().join(format!("ocprof-tree-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    set_profile_repo(&base, "acme/tree-repo", "main", "manifest.json").unwrap();

    let routes = Arc::new(Mutex::new(std::collections::HashMap::new()));
    {
        let mut map = routes.lock().unwrap();
        // manifest.json intentionally omitted => 404 triggers Git Trees API fallback.
        map.insert(
            "/repos/acme/tree-repo/git/trees/main?recursive=1".to_owned(),
            MockHttpRoute {
                status: 200,
                etag: Some("\"tree-v1\"".into()),
                body: serde_json::json!({
                    "tree": [
                        {"type": "blob", "path": "README.md"},
                        {"type": "blob", "path": "AGENTS.md"},
                        {"type": "blob", "path": "docs/CHANGELOG.md"},
                        {"type": "blob", "path": ".github/hidden.md"},
                        {"type": "blob", "path": "models/deepseekv4_1_flash_1214.md"},
                        {"type": "blob", "path": "models/Alpha Model.md"},
                    ]
                })
                .to_string(),
                expected_if_none_match: None,
                not_modified_if_etag_matches: true,
            },
        );
        map.insert(
            "/acme/tree-repo/main/models/deepseekv4_1_flash_1214.md".to_owned(),
            MockHttpRoute {
                status: 200,
                etag: Some("\"ds-v1\"".into()),
                body: "DEEPSEEK_PROFILE\n".into(),
                expected_if_none_match: None,
                not_modified_if_etag_matches: true,
            },
        );
        map.insert(
            "/acme/tree-repo/main/models/Alpha%20Model.md".to_owned(),
            MockHttpRoute {
                status: 200,
                etag: Some("\"alpha-v1\"".into()),
                body: "ALPHA_PROFILE\n".into(),
                expected_if_none_match: None,
                not_modified_if_etag_matches: true,
            },
        );
    }

    let (mock_url, _seen, server) = spawn_mock_profile_server(Arc::clone(&routes));
    let endpoints = RemoteEndpoints {
        api_base: mock_url.clone(),
        raw_base: mock_url.clone(),
    };
    let report =
        sync_remote_profiles_with_endpoints(&base, &endpoints, Duration::from_secs(5), false)
            .unwrap();
    assert_eq!((report.updated, report.unchanged, report.failed), (2, 0, 0));
    let state = load_profile_state(&base);
    let remote = state.remote.unwrap();
    assert_eq!(remote.index_kind, "tree");
    assert_eq!(remote.mappings.len(), 2);
    assert!(remote.mappings.contains_key("deepseekv4-1-flash-1214"));
    assert!(remote.mappings.contains_key("alpha-model"));
    assert!(
        !remote
            .mappings
            .values()
            .any(|p| p.contains("README.md") || p.contains("AGENTS.md") || p.contains("hidden.md"))
    );
    assert_eq!(
        match_remote_profile("opencode", "deepseek-v4.1-flash", &remote),
        Some((
            "deepseekv4-1-flash-1214",
            "models/deepseekv4_1_flash_1214.md"
        ))
    );

    let _ = ureq::get(&format!("{mock_url}/__stop__")).call();
    let _ = server.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn direct_bypass_config_cli_status_and_live_ctl_hot_update() {
    // Legacy egress.json without directBypass deserializes with empty list.
    let legacy: Config = serde_json::from_str(r#"{"backend":"usque","routing":true}"#).unwrap();
    assert!(legacy.direct_bypass.is_empty());
    assert_eq!(legacy.route_scope, RouteScope::OpencodeOnly);
    for value in ["all", "opencode"] {
        let cli = Cli::try_parse_from(["ocrun", "routing", "scope", value]).unwrap();
        let Some(Commands::Routing {
            command: RoutingCommand::Scope { scope },
        }) = cli.command
        else {
            panic!("expected scope")
        };
        let saved = serde_json::to_value(Config {
            route_scope: scope,
            ..Config::default()
        })
        .unwrap();
        assert_eq!(saved["routeScope"], value);
        assert_eq!(
            serde_json::from_value::<Config>(saved).unwrap().route_scope,
            scope
        );
    }
    assert!(Cli::try_parse_from(["ocrun", "routing", "scope", "unknown"]).is_err());
    for value in ["on", "off"] {
        assert!(Cli::try_parse_from(["ocrun", "routing", value]).is_ok());
    }

    // CLI parsing (hyphenated patterns flow into normalizer).
    assert!(Cli::try_parse_from(["ocrun", "bypass", "add", "*.example.com"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "bypass", "add", "-bad.example"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "bypass", "remove", "api.example.com"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "bypass", "clear"]).is_ok());
    assert!(Cli::try_parse_from(["ocrun", "bypass", "show"]).is_ok());

    let base = std::env::temp_dir().join(format!("ocbypass-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // Persistence round-trip + new_gateway_with_upstream passes direct_bypass into gateway.
    let config = Config {
        backend: Backend::Proxy,
        routing: true,
        proxy_active: "http://127.0.0.1:1".into(),
        direct_bypass: vec![".bypassed.sh".into(), "api.exact.sh".into()],
        ..Config::default()
    };
    save_config(&base, &config).unwrap();
    let reloaded = load_config(&base).unwrap();
    assert_eq!(reloaded.direct_bypass, vec![".bypassed.sh", "api.exact.sh"]);

    let gateway = new_gateway_with_upstream(&reloaded, None).unwrap().unwrap();
    assert_eq!(
        gateway.direct_bypass(),
        vec![".bypassed.sh", "api.exact.sh"]
    );

    // Status JSON & text include directBypass when non-empty, omit text line when empty.
    let details = StatusDetails {
        live: None,
        gateway_busy: false,
        trace: None,
        trace_colo: None,
        trace_v4: None,
        trace_v6: None,
        warp_service: "",
        warp_tunnel: "unavailable",
        warp_proxy_owner: None,
        usque_binary: "",
        usque_config_exists: false,
        wireproxy_binary: "",
        wireproxy_profiles: &[],
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
        rotations_last_hour: 0,
        max_rotations_per_hour: 30,
        auto_rotate: &AutoLimitSnapshot::default(),
        profiles_enabled: false,
        profiles_mapped: 0,
        profiles_remote_repo: None,
        profiles_remote_cached: 0,
    };
    let (data, text) = status_outputs(&reloaded, &details);
    assert_eq!(data["routeScope"], "opencode");
    assert!(text.contains("route scope: opencode\n"));
    assert!(!gateway.routes_via_upstream("api.openai.com"));
    assert_eq!(
        data["directBypass"],
        json!([".bypassed.sh", "api.exact.sh"])
    );
    assert!(text.contains("direct bypass: .bypassed.sh, api.exact.sh"));
    let (empty_data, empty_text) = status_outputs(&Config::default(), &details);
    assert_eq!(empty_data["directBypass"], json!([]));
    assert!(!empty_text.contains("direct bypass:"));

    // Offline push_live_bypass_with_timeout returns Ok(LiveBypassSync::Offline) gracefully.
    assert_eq!(
        push_live_bypass_with_timeout(&base, &reloaded.direct_bypass, CTL_TIMEOUT).unwrap(),
        LiveBypassSync::Offline
    );

    // Live ctl.sock hot-update applies normalized patterns and rejects invalid ones.
    #[cfg(unix)]
    {
        let socket = base.join("ctl.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let managed = Arc::new(Mutex::new(ManagedTunnelState::default()));
        let handle = start_control(
            base.clone(),
            socket.clone(),
            Arc::clone(&stop),
            Some(Arc::clone(&gateway)),
            reloaded.clone(),
            managed,
        )
        .unwrap();

        assert_eq!(
            push_live_policy(
                &base,
                json!({"method":"set_scope","routeScope":"all"}),
                CTL_TIMEOUT
            )
            .unwrap(),
            LiveBypassSync::Applied
        );
        assert!(gateway.routes_via_upstream("api.openai.com"));
        assert!(!gateway.routes_via_upstream("bypassed.sh"));
        let live = ctl_request(&socket, json!({"method":"status"})).unwrap();
        let (data, text) = status_outputs(
            &reloaded,
            &StatusDetails {
                live: Some(&live),
                ..details
            },
        );
        assert_eq!(data["routeScope"], "all");
        assert!(text.contains("route scope: all\n"));
        assert_eq!(data["directBypass"], json!(reloaded.direct_bypass));
        assert!(data.get("directBypassPending").is_none());
        assert!(!text.contains("direct bypass (pending)"));
        assert!(
            push_live_policy(
                &base,
                json!({"method":"set_scope","routeScope":"other"}),
                CTL_TIMEOUT
            )
            .is_err()
        );
        assert!(gateway.routes_via_upstream("api.openai.com"));
        let next = vec!["*.New.SH.".into(), "api.new.sh".into(), ".new.sh".into()];
        assert_eq!(
            push_live_bypass_with_timeout(&base, &next, CTL_TIMEOUT).unwrap(),
            LiveBypassSync::Applied
        );
        assert_eq!(gateway.direct_bypass(), vec![".new.sh", "api.new.sh"]);

        let status = ctl_request(&socket, json!({"method":"status"})).unwrap();
        assert_eq!(status["directBypass"], json!([".new.sh", "api.new.sh"]));
        let with_live = |saved: &Config, live: &Value| {
            status_outputs(
                saved,
                &StatusDetails {
                    live: Some(live),
                    ..details
                },
            )
        };
        let (data, text) = with_live(&reloaded, &status);
        assert_eq!(data["directBypass"], status["directBypass"]);
        assert_eq!(data["directBypassPending"], json!(reloaded.direct_bypass));
        assert!(text.contains("direct bypass: .new.sh, api.new.sh\ndirect bypass (pending): .bypassed.sh, api.exact.sh\n"));
        let (data, text) = with_live(&Config::default(), &status);
        assert_eq!(data["directBypassPending"], json!([]));
        assert!(text.contains("direct bypass (pending): none\n"));

        assert!(push_live_bypass_with_timeout(&base, &["bad:443".into()], CTL_TIMEOUT).is_err());
        assert_eq!(gateway.direct_bypass(), vec![".new.sh", "api.new.sh"]);

        assert_eq!(
            push_live_bypass_with_timeout(&base, &[], CTL_TIMEOUT).unwrap(),
            LiveBypassSync::Applied
        );
        assert!(gateway.direct_bypass().is_empty());

        // Status follows the gateway even when the control thread's snapshot differs.
        gateway.set_direct_bypass(vec!["actual.example".into()]);
        let status = ctl_request(&socket, json!({"method":"status"})).unwrap();
        assert_eq!(status["directBypass"], json!(["actual.example"]));
        gateway.set_direct_bypass(vec![]);
        let status = ctl_request(&socket, json!({"method":"status"})).unwrap();
        let (data, text) = with_live(&reloaded, &status);
        assert_eq!(data["directBypass"], json!([]));
        assert!(text.contains(
            "direct bypass: none\ndirect bypass (pending): .bypassed.sh, api.exact.sh\n"
        ));

        stop.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&socket);
        let _ = handle.join();
    }

    // Busy/unresponsive ctl.sock persists egress.json and returns a non-fatal saved/busy message.
    #[cfg(unix)]
    {
        let socket = base.join("ctl.sock");
        let _ = fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let release = Arc::new(AtomicBool::new(false));
        let release_thread = Arc::clone(&release);
        let server = thread::spawn(move || {
            let mut held = Vec::new();
            while !release_thread.load(Ordering::Acquire) {
                if let Ok((stream, _)) = listener.accept() {
                    held.push(stream);
                }
            }
        });

        let mut cfg = Config::default();
        save_config(&base, &cfg).unwrap();
        let short = Duration::from_millis(120);
        let msg = apply_bypass_command(
            &base,
            &mut cfg,
            BypassCommand::Add {
                pattern: "*.Busy.Example".into(),
            },
            short,
        )
        .unwrap();
        assert_eq!(
            msg,
            "direct bypass added: .busy.example (saved; live session busy, retry after rotation or restart to apply live)"
        );
        assert_eq!(
            load_config(&base).unwrap().direct_bypass,
            vec![".busy.example"]
        );

        let msg = apply_bypass_command(
            &base,
            &mut cfg,
            BypassCommand::Remove {
                pattern: ".busy.example".into(),
            },
            short,
        )
        .unwrap();
        assert_eq!(
            msg,
            "direct bypass removed: .busy.example (saved; live session busy, retry after rotation or restart to apply live)"
        );
        assert!(load_config(&base).unwrap().direct_bypass.is_empty());

        cfg.direct_bypass = vec!["api.busy.example".into()];
        save_config(&base, &cfg).unwrap();
        let msg = apply_bypass_command(&base, &mut cfg, BypassCommand::Clear, short).unwrap();
        assert_eq!(
            msg,
            "direct bypass cleared (saved; live session busy, retry after rotation or restart to apply live)"
        );
        assert!(load_config(&base).unwrap().direct_bypass.is_empty());

        release.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&socket);
        let _ = server.join();
        let _ = fs::remove_file(&socket);
    }

    gateway.shutdown();
    let _ = fs::remove_dir_all(&base);
}
