use super::*;
use clap::ValueEnum;
use ocrun_egress::gateway::Gateway;
use rusqlite::Connection;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
#[test]
fn models_and_bench_cli_options_parse() {
    let models = Cli::try_parse_from(["ocrun", "models", "--all", "--refresh", "--json"]).unwrap();
    assert!(matches!(
        models.command,
        Some(Commands::Models {
            all: true,
            refresh: true,
            json: true,
            action: None,
        })
    ));

    let keep = Cli::try_parse_from(["ocrun", "models", "keep", "one", "two"]).unwrap();
    assert!(matches!(
        keep.command,
        Some(Commands::Models {
            action: Some(ModelsAction::Keep { model_ids }),
            ..
        }) if model_ids == ["one", "two"]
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
    assert!(default_usque_config_path().ends_with(".local/share/ocrun/usque-config.json"));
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
            .0,
        Usage::Works
    );
    server.join().unwrap();
    let _ = fs::remove_dir_all(base);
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
    let candidate_child = Command::new("sleep").arg("30").spawn().unwrap();
    let mut managed = Some(ManagedUsque {
        child: old_child,
        port: 41000,
    });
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
    assert_eq!(managed.as_ref().unwrap().port, 41002);

    gateway.shutdown();
    drop(managed);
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
    let details = StatusDetails {
        live: None,
        trace: None,
        warp_service: "unavailable",
        warp_tunnel: "off",
        warp_proxy_owner: None,
        usque_binary: "not found",
        usque_config_exists: false,
        tor_owner: None,
        cooldown: None,
        ledger_buckets: 0,
        ledger_candidates: 0,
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
    let details = StatusDetails {
        live: None,
        trace: None,
        warp_service: "should not appear",
        warp_tunnel: "on",
        warp_proxy_owner: Some("warp-cli"),
        usque_binary: "/opt/homebrew/bin/usque",
        usque_config_exists: true,
        tor_owner: None,
        cooldown: Some("12:34"),
        ledger_buckets: 0,
        ledger_candidates: 0,
    };
    let (data, text) = status_outputs(&config, &details);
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
        Arc::new(Mutex::new(None)),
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
    assert_eq!(gateway.old_connection_count(), 1);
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
