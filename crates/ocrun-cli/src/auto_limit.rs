use crate::*;
use ocrun_egress::ledger::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const AUTO_LIMIT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const AUTO_LIMIT_MAX_READ_BYTES: usize = 256 * 1024;
pub(crate) const AUTO_LIMIT_SUCCESS_COOLDOWN: Duration = Duration::from_secs(20);
const AUTO_LIMIT_BACKOFF_SECS: [u64; 5] = [30, 60, 120, 300, 600];
const AUTO_LIMIT_MAX_PENDING_BYTES: usize = AUTO_LIMIT_MAX_READ_BYTES * 2;
const AUTO_LIMIT_STATE_FILE: &str = "auto-rotate.json";

pub(crate) fn isolated_log_path(base: &Path) -> PathBuf {
    engine_dir(base, "data").join("opencode/log/opencode.log")
}

pub(crate) fn auto_limit_state_path(base: &Path) -> PathBuf {
    base.join(AUTO_LIMIT_STATE_FILE)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct AutoLimitSnapshot {
    pub(crate) enabled: bool,
    pub(crate) owner_pid: Option<u32>,
    pub(crate) last_trigger_ms: Option<i64>,
    pub(crate) last_result: Option<String>,
    pub(crate) last_error: Option<String>,
    pub(crate) cooldown_until_ms: Option<i64>,
    pub(crate) consecutive_failures: u32,
}

#[cfg(unix)]
pub(crate) fn is_process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // Signal 0 checks existence/permission without delivering a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(not(unix))]
pub(crate) fn is_process_alive(_pid: u32) -> bool {
    true
}

pub(crate) fn load_auto_limit_state_raw(base: &Path) -> AutoLimitSnapshot {
    let Ok(bytes) = fs::read(auto_limit_state_path(base)) else {
        return AutoLimitSnapshot::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub(crate) fn normalize_auto_limit_snapshot(
    mut snapshot: AutoLimitSnapshot,
    ctl_error: Option<CtlErrorKind>,
    owner_alive: bool,
) -> AutoLimitSnapshot {
    if snapshot.last_result.as_deref() == Some("rotating") {
        let daemon_gone = matches!(ctl_error, Some(CtlErrorKind::Unavailable));
        let busy = matches!(ctl_error, Some(CtlErrorKind::Busy));
        if daemon_gone || !owner_alive || !busy {
            snapshot.last_result = Some("interrupted".into());
        }
    }
    snapshot
}

pub(crate) fn load_auto_limit_state(base: &Path) -> AutoLimitSnapshot {
    let raw = load_auto_limit_state_raw(base);
    normalize_auto_limit_snapshot(raw, Some(CtlErrorKind::Unavailable), false)
}

fn save_auto_limit_state(base: &Path, state: &AutoLimitSnapshot) -> Result<(), String> {
    let bytes = serde_json::to_vec(state).map_err(|e| e.to_string())?;
    atomic_write(&auto_limit_state_path(base), bytes)
}

fn update_runtime(
    base: &Path,
    runtime: &Arc<Mutex<AutoLimitSnapshot>>,
    update: impl FnOnce(&mut AutoLimitSnapshot),
) {
    let snapshot = {
        let mut guard = runtime.lock().unwrap_or_else(|e| e.into_inner());
        update(&mut guard);
        guard.clone()
    };
    if let Err(error) = save_auto_limit_state(base, &snapshot) {
        let warning = format!("could not save auto-rotate state: {error}");
        eprintln!("ocrun: {warning}");
        let mut state = runtime.lock().unwrap_or_else(|e| e.into_inner());
        state.last_error = Some(match state.last_error.take() {
            Some(previous) => format!("{previous}; {warning}"),
            None => warning,
        });
    }
}

/// Strictly matches explicit OpenCode v2 free-quota log lines.
///
/// Strips ANSI codes first, requires a `level=ERROR` or `level=WARN` field token, and matches only
/// known OpenCode v2 free-quota signatures (ignoring generic 429s, `http.span=429`, 502s,
/// `FreeTierError`, and content-policy refusals).
pub(crate) fn is_quota_limit_log_line(raw: &str) -> bool {
    let clean = strip_ansi(raw);
    let clean = clean.trim_end_matches('\r');
    let has_error_or_warn = clean
        .split_whitespace()
        .any(|token| matches!(token, "level=ERROR" | "level=WARN"));
    if !has_error_or_warn || classify(false, clean) == Usage::NonIpRefusal {
        return false;
    }
    let fields = clean.to_ascii_lowercase().replace(['\\', '"', '\''], "");
    let mut opencode = false;
    for (start, _) in fields.match_indices("provider") {
        if fields[..start].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let tail = &fields[start + "provider".len()..];
        let tail = tail
            .strip_prefix("id")
            .or_else(|| tail.strip_prefix("_id"))
            .unwrap_or(tail);
        if let Some(value) = tail.trim_start().strip_prefix(['=', ':']) {
            let provider = value
                .trim_start()
                .split(|c: char| c.is_whitespace() || ",;}])".contains(c))
                .next();
            if provider != Some("opencode") {
                return false;
            }
            opencode = true;
        }
    }
    let quota = clean.contains("AI.Error.QuotaExceeded");
    let free = fields.contains("free usage limit reached");
    clean.contains("FreeUsageLimitError")
        || clean.contains("provider.free-limit")
        || fields.contains("opencode free usage limit reached")
        || (quota && free)
        || (opencode && (quota || free))
}

pub(crate) fn auto_rotate_allowed(status: &Value) -> bool {
    status["ok"] == true
        && status["routing"] == true
        && status["port"].as_u64().is_some()
        && status["activeFailover"] != "direct"
        && status["probeRouted"] != false
}

pub(crate) struct StopSignal {
    stopping: AtomicBool,
    lock: Mutex<bool>,
    cv: Condvar,
}

impl StopSignal {
    pub(crate) fn new() -> Self {
        Self {
            stopping: AtomicBool::new(false),
            lock: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    pub(crate) fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        if let Ok(mut guard) = self.lock.lock() {
            *guard = true;
            self.cv.notify_all();
        }
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub(crate) fn wait_timeout(&self, duration: Duration) -> bool {
        if self.is_stopped() {
            return true;
        }
        let Ok(guard) = self.lock.lock() else {
            return self.is_stopped();
        };
        let (guard, _) = self
            .cv
            .wait_timeout_while(guard, duration, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        *guard || self.is_stopped()
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CooldownPolicy {
    next_allowed: Option<Instant>,
    consecutive_failures: u32,
}

impl CooldownPolicy {
    pub(crate) fn restore(snapshot: &mut AutoLimitSnapshot, now: Instant, epoch: i64) -> Self {
        let policy = Self::from_snapshot(snapshot, now, epoch);
        snapshot.consecutive_failures = policy.consecutive_failures;
        snapshot.cooldown_until_ms = policy
            .next_allowed
            .map(|until| epoch.saturating_add(until.duration_since(now).as_millis() as i64));
        policy
    }

    /// Restores persisted backoff state from `auto-rotate.json`. Active cooldowns are clamped to
    /// the maximum failure backoff window. Failure counts are preserved during an active cooldown
    /// or a brief restart right after expiry (`<= max_wait`), and reset to `0` once stale or when
    /// no cooldown timestamp is present.
    pub(crate) fn from_snapshot(
        snapshot: &AutoLimitSnapshot,
        now_instant: Instant,
        now_epoch_ms: i64,
    ) -> Self {
        let max_wait = Duration::from_secs(*AUTO_LIMIT_BACKOFF_SECS.last().unwrap_or(&600));
        let max_wait_ms = max_wait.as_millis() as i64;
        let (next_allowed, consecutive_failures) = match snapshot.cooldown_until_ms {
            Some(until) if until > now_epoch_ms => {
                let remaining_ms = (until.saturating_sub(now_epoch_ms)).min(max_wait_ms) as u64;
                (
                    Some(now_instant + Duration::from_millis(remaining_ms)),
                    snapshot.consecutive_failures,
                )
            }
            Some(until) if now_epoch_ms.saturating_sub(until) <= max_wait_ms => {
                (None, snapshot.consecutive_failures)
            }
            Some(_) | None => (None, 0),
        };
        Self {
            next_allowed,
            consecutive_failures,
        }
    }

    pub(crate) fn can_trigger(&self, now: Instant) -> bool {
        self.next_allowed.is_none_or(|until| now >= until)
    }

    pub(crate) fn record_success(&mut self, now: Instant) -> Duration {
        self.consecutive_failures = 0;
        self.next_allowed = Some(now + AUTO_LIMIT_SUCCESS_COOLDOWN);
        AUTO_LIMIT_SUCCESS_COOLDOWN
    }

    pub(crate) fn record_failure(&mut self, now: Instant) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let wait = failure_backoff(self.consecutive_failures);
        self.next_allowed = Some(now + wait);
        wait
    }

    pub(crate) fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
}

pub(crate) fn failure_backoff(consecutive_failures: u32) -> Duration {
    let idx = consecutive_failures
        .saturating_sub(1)
        .min((AUTO_LIMIT_BACKOFF_SECS.len() - 1) as u32) as usize;
    Duration::from_secs(AUTO_LIMIT_BACKOFF_SECS[idx])
}

#[test]
fn restored_status_matches_eligibility_and_reports_persistence_failures() {
    let now = Instant::now();
    let epoch = 1_000_000;
    for (until, visible, failures) in [
        (Some(i64::MAX), Some(epoch + 600_000), 3),
        (Some(epoch - 1), None, 3),
        (Some(epoch - 600_001), None, 0),
        (None, None, 0),
    ] {
        let mut state = AutoLimitSnapshot {
            cooldown_until_ms: until,
            consecutive_failures: 3,
            ..Default::default()
        };
        let policy = CooldownPolicy::restore(&mut state, now, epoch);
        assert_eq!(state.cooldown_until_ms, visible);
        assert_eq!(state.consecutive_failures, failures);
        assert_eq!(policy.consecutive_failures(), failures);
        assert_eq!(policy.can_trigger(now), visible.is_none());
    }
    let base = std::env::temp_dir().join(format!("oc-state-error-{}", std::process::id()));
    fs::create_dir_all(auto_limit_state_path(&base)).unwrap();
    let runtime = Arc::new(Mutex::new(AutoLimitSnapshot::default()));
    update_runtime(&base, &runtime, |s| s.last_error = Some("original".into()));
    let state = runtime.lock().unwrap();
    assert!(
        state
            .last_error
            .as_deref()
            .unwrap()
            .contains("original; could not save auto-rotate state")
    );
    fs::remove_dir_all(base).unwrap();
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LogCursor {
    file_id: Option<(u64, u64)>,
    offset: u64,
    pending: Vec<u8>,
    boundary: Vec<u8>,
}

impl LogCursor {
    const BOUNDARY_BYTES: usize = 64;

    fn snapshot(path: &Path) -> std::io::Result<Self> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let offset = meta.len();
        let mut boundary = vec![0; offset.min(Self::BOUNDARY_BYTES as u64) as usize];
        file.seek(SeekFrom::Start(offset - boundary.len() as u64))?;
        file.read_exact(&mut boundary)?;
        Ok(Self {
            file_id: file_identity(&meta),
            offset,
            boundary,
            pending: Vec::new(),
        })
    }

    /// Starts at EOF if `path` already exists so historical lines never trigger rotation.
    /// If `path` does not exist yet, waits for creation and reads from byte `0`.
    pub(crate) fn at_eof(path: &Path) -> Result<Self, String> {
        match Self::snapshot(path) {
            Ok(cursor) => Ok(cursor),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!(
                "could not initialize log cursor at {}: {e}",
                path.display()
            )),
        }
    }

    /// Reads up to `AUTO_LIMIT_MAX_READ_BYTES` new bytes and returns only complete `\n`-terminated
    /// lines, retaining any trailing partial line for the next poll. Resets to byte `0` on inode
    /// change, truncation or a changed boundary after truncate-and-regrow.
    pub(crate) fn poll(&mut self, path: &Path) -> Vec<String> {
        self.poll_with_limit(path, AUTO_LIMIT_MAX_READ_BYTES)
    }

    pub(crate) fn poll_with_limit(&mut self, path: &Path, max_bytes: usize) -> Vec<String> {
        let Ok(mut file) = File::open(path) else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        let id = file_identity(&meta);
        let len = meta.len();
        let mut reset = (self.file_id.is_some() && id != self.file_id) || len < self.offset;
        if !reset && !self.boundary.is_empty() {
            let mut check = [0; Self::BOUNDARY_BYTES];
            let check = &mut check[..self.boundary.len()];
            if file
                .seek(SeekFrom::Start(self.offset - check.len() as u64))
                .is_err()
                || file.read_exact(check).is_err()
            {
                return Vec::new();
            }
            reset = check != self.boundary.as_slice();
        }
        if reset {
            *self = Self::default();
        }
        self.file_id = id;
        if len == self.offset || max_bytes == 0 {
            return Vec::new();
        }
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }
        let to_read = (len - self.offset).min(max_bytes as u64);
        let mut chunk = Vec::new();
        if file.take(to_read).read_to_end(&mut chunk).is_err() || chunk.is_empty() {
            return Vec::new();
        }
        self.offset = self.offset.saturating_add(chunk.len() as u64);
        self.boundary
            .extend_from_slice(&chunk[chunk.len().saturating_sub(Self::BOUNDARY_BYTES)..]);
        self.boundary
            .drain(..self.boundary.len().saturating_sub(Self::BOUNDARY_BYTES));
        self.pending.extend_from_slice(&chunk);

        let Some(last_newline) = self.pending.iter().rposition(|&b| b == b'\n') else {
            if self.pending.len() > AUTO_LIMIT_MAX_PENDING_BYTES {
                self.pending.clear();
            }
            return Vec::new();
        };
        let complete = self.pending.drain(..=last_newline).collect::<Vec<_>>();
        complete
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                let text = String::from_utf8_lossy(line);
                text.trim_end_matches('\r').to_owned()
            })
            .collect()
    }

    /// Discards buffered bytes and jumps to current EOF so stale errors emitted during an
    /// in-flight rotation cannot immediately trigger another rotation.
    pub(crate) fn advance_to_eof(&mut self, path: &Path) {
        if let Ok(cursor) = Self::snapshot(path) {
            *self = cursor;
        }
    }
}

pub(crate) fn spawn_auto_limit_watcher(
    base: PathBuf,
    ctl_path: PathBuf,
    stop: Arc<StopSignal>,
    runtime: Arc<Mutex<AutoLimitSnapshot>>,
    policy: CooldownPolicy,
) -> Result<thread::JoinHandle<()>, String> {
    // Snapshot before returning to the caller, which starts OpenCode immediately.
    let cursor = LogCursor::at_eof(&isolated_log_path(&base))?;
    thread::Builder::new()
        .name("ocrun-auto-limit".into())
        .spawn(move || run_watcher(base, ctl_path, stop, runtime, cursor, policy))
        .map_err(|e| format!("could not start auto-rotate log watcher: {e}"))
}

fn run_watcher(
    base: PathBuf,
    ctl_path: PathBuf,
    stop: Arc<StopSignal>,
    runtime: Arc<Mutex<AutoLimitSnapshot>>,
    mut cursor: LogCursor,
    mut policy: CooldownPolicy,
) {
    let log_path = isolated_log_path(&base);
    loop {
        if stop.wait_timeout(AUTO_LIMIT_POLL_INTERVAL) {
            break;
        }
        let lines = cursor.poll(&log_path);
        if !lines.iter().any(|line| is_quota_limit_log_line(line)) {
            continue;
        }
        if !policy.can_trigger(Instant::now()) {
            continue;
        }
        let Ok(status) =
            ctl_request_interruptible(&ctl_path, json!({"method":"status"}), CTL_TIMEOUT, &stop)
        else {
            if stop.is_stopped() {
                break;
            }
            continue;
        };
        if !auto_rotate_allowed(&status) {
            continue;
        }
        let trigger_ms = now_ms();
        let owner_pid = std::process::id();
        update_runtime(&base, &runtime, |state| {
            state.enabled = true;
            state.owner_pid = Some(owner_pid);
            state.last_trigger_ms = Some(trigger_ms);
            state.last_result = Some("rotating".into());
            state.last_error = None;
        });
        notify_macos("ocrun", "Free quota limit hit — rotating egress route.");
        let rotate_result = ctl_request_interruptible(
            &ctl_path,
            json!({"method":"rotate","force":false,"automatic":true,"generation":status["generation"]}),
            CTL_LONG_TIMEOUT,
            &stop,
        );
        if stop.is_stopped() {
            update_runtime(&base, &runtime, |state| {
                state.owner_pid = None;
                state.last_result = Some("interrupted".into());
            });
            break;
        }
        cursor.advance_to_eof(&log_path);
        let finished_instant = Instant::now();
        let finished_ms = now_ms();
        match rotate_result {
            Ok(response) if response["ok"].as_bool() == Some(true) => {
                let wait = policy.record_success(finished_instant);
                let rotated = response["rotated"].as_bool().unwrap_or(true);
                let backend = response["backend"].as_str().unwrap_or("egress");
                let label = if rotated { "rotated" } else { "already-ok" };
                let cd_until =
                    finished_ms.saturating_add(wait.as_millis().min(i64::MAX as u128) as i64);
                update_runtime(&base, &runtime, |state| {
                    state.enabled = true;
                    state.owner_pid = None;
                    state.last_result = Some(label.into());
                    state.last_error = None;
                    state.cooldown_until_ms = Some(cd_until);
                    state.consecutive_failures = 0;
                });
                if rotated {
                    notify_macos(
                        "ocrun",
                        &format!("Egress rotated and verified through {backend}."),
                    );
                } else {
                    notify_macos(
                        "ocrun",
                        &format!("Current {backend} route is already verified."),
                    );
                }
            }
            Ok(response) => {
                let error = response["error"]
                    .as_str()
                    .unwrap_or("automatic rotation failed")
                    .to_owned();
                record_watcher_failure(
                    &base,
                    &runtime,
                    &mut policy,
                    finished_instant,
                    finished_ms,
                    error,
                );
            }
            Err(error) => {
                record_watcher_failure(
                    &base,
                    &runtime,
                    &mut policy,
                    finished_instant,
                    finished_ms,
                    error,
                );
            }
        }
    }
}

fn record_watcher_failure(
    base: &Path,
    runtime: &Arc<Mutex<AutoLimitSnapshot>>,
    policy: &mut CooldownPolicy,
    finished_instant: Instant,
    finished_ms: i64,
    error: String,
) {
    let wait = policy.record_failure(finished_instant);
    let failures = policy.consecutive_failures();
    let cd_until = finished_ms.saturating_add(wait.as_millis().min(i64::MAX as u128) as i64);
    update_runtime(base, runtime, |state| {
        state.enabled = true;
        state.owner_pid = None;
        state.last_result = Some("failed".into());
        state.last_error = Some(error.clone());
        state.cooldown_until_ms = Some(cd_until);
        state.consecutive_failures = failures;
    });
    notify_macos("ocrun", &format!("Auto-rotation failed: {error}"));
}

#[cfg(unix)]
pub(crate) fn ctl_request_interruptible(
    path: &Path,
    request: Value,
    timeout: Duration,
    stop: &StopSignal,
) -> Result<Value, String> {
    use std::os::unix::net::UnixStream;
    let deadline = Instant::now() + timeout;
    let mut stream =
        UnixStream::connect(path).map_err(|e| format!("control socket unavailable: {e}"))?;
    let tick = Duration::from_millis(250).min(timeout);
    stream.set_write_timeout(Some(tick)).ok();
    stream.set_read_timeout(Some(tick)).ok();
    writeln!(stream, "{request}").map_err(|e| format!("could not send control request: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if stop.is_stopped() {
            return Err("auto-rotate stopped".into());
        }
        if Instant::now() >= deadline {
            return Err("control request timed out".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.contains(&b'\n') {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => return Err(format!("could not read control response: {err}")),
        }
    }
    let line = String::from_utf8_lossy(&buf);
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid control response: {e}"))
}

#[cfg(not(unix))]
pub(crate) fn ctl_request_interruptible(
    _path: &Path,
    _request: Value,
    _timeout: Duration,
    _stop: &StopSignal,
) -> Result<Value, String> {
    Err("control socket requires Unix domain sockets".into())
}

#[cfg(all(target_os = "macos", not(test)))]
fn notify_macos(title: &str, message: &str) {
    let title = title.to_owned();
    let message = message.to_owned();
    let _ = thread::Builder::new()
        .name("ocrun-notify".into())
        .spawn(move || {
            let _ = Command::new("osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    "display notification (item 2 of argv) with title (item 1 of argv)",
                    "-e",
                    "end run",
                    "--",
                    &title,
                    &message,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
}

#[cfg(any(not(target_os = "macos"), test))]
fn notify_macos(_title: &str, _message: &str) {}
