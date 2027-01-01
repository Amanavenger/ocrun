#![cfg(unix)]

use std::fs;
use std::process::Command;

#[test]
fn setup_and_spawn_errors_release_socket_and_session_lock() {
    let base = std::env::temp_dir().join(format!("ocs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let binary = base.join("not-executable");
    fs::write(&binary, b"").unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_ocrun"))
            .env("OCRUN_HOME", &base)
            .env("OCRUN_OPENCODE_BIN", &binary)
            .args(["--auto-rotate", "run"])
            .output()
            .unwrap()
    };
    let plugins = base.join("engine/config/opencode/plugins");
    fs::create_dir_all(plugins.parent().unwrap()).unwrap();
    fs::write(&plugins, b"not a directory").unwrap();
    // An invalid SSH configuration must never be reached on plugin failure.
    fs::write(
        base.join("egress.json"),
        br#"{"routing":true,"backend":"ssh"}"#,
    )
    .unwrap();
    let error = run();
    assert!(!error.status.success());
    let message = String::from_utf8_lossy(&error.stderr);
    assert!(message.contains("plugins"), "{message}");
    assert!(!base.join("ctl.sock").exists());
    fs::remove_file(plugins).unwrap();
    fs::write(base.join("egress.json"), b"{}").unwrap();
    for _ in 0..2 {
        let error = run();
        let message = String::from_utf8_lossy(&error.stderr);
        assert!(message.contains("could not start OpenCode"), "{message}");
        assert!(!base.join("ctl.sock").exists());
        fs::File::open(base.join("ctl.lock"))
            .unwrap()
            .try_lock()
            .unwrap();
    }
    fs::remove_dir_all(base).unwrap();
}
