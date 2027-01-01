//! Persistent egress-bucket and candidate health ledger.
//!
//! OpenCode Zen counts free usage per public egress bucket (IPv4 `/32`, IPv6 `/64`) per UTC
//! day; the exact cap is unpublished. The ledger remembers buckets that answered with a quota
//! exhaustion or an IP reputation block so rotation neither reuses a spent bucket in a tight
//! loop nor forgets what it learned across restarts. Bucket exhaustion is kept until the next
//! UTC midnight plus a conservative grace period and still needs a fresh verified `Works`
//! before promotion. IP-blocked buckets are quarantined longer. Transport failures cool down only
//! the failing candidate (keyed by a non-reversible hash, never with raw credentials), not the
//! bucket.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// Conservative grace added after 00:00 UTC before a quota-exhausted bucket is considered again.
pub const QUOTA_GRACE_MS: i64 = 15 * 60_000;
/// IP reputation blocks are quarantined for a full day.
pub const IP_BLOCK_QUARANTINE_MS: i64 = 24 * 60 * 60_000;
/// First candidate cooldown after a transport failure; doubles with consecutive failures.
pub const CANDIDATE_BASE_COOLDOWN_MS: i64 = 60_000;
pub const CANDIDATE_MAX_COOLDOWN_MS: i64 = 10 * 60_000;
// Keep recent failure counts across eligible retries, including after the longest wait.
const CANDIDATE_HISTORY_MS: i64 = 30 * 60_000;
/// Rolling window for the hourly rotation budget (1 hour).
pub const ROTATION_WINDOW_MS: u64 = 3_600_000;
const MAX_BUCKETS: usize = 512;
const MAX_CANDIDATES: usize = 256;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Egress bucket key for a public IP: IPv4 `/32` or IPv6 `/64`. Returns `None` for anything that
/// is not a valid IP address (for example a Cloudflare trace error page).
pub fn bucket_key(ip: &str) -> Option<String> {
    match ip.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => Some(v4.to_string()),
        Ok(std::net::IpAddr::V6(v6)) => {
            let segments = v6.segments();
            Some(format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            ))
        }
        Err(_) => None,
    }
}

/// End of the current UTC day plus [`QUOTA_GRACE_MS`]: the earliest time a quota-exhausted bucket
/// may be retried. The provider's published reset is midnight UTC; the extra grace keeps clocks
/// and server-side timing drift from causing an early tight loop.
pub fn quota_reset_at(now_ms: i64) -> i64 {
    let secs = now_ms.div_euclid(1000);
    let day_start = secs.div_euclid(86_400) * 86_400;
    day_start
        .saturating_add(86_400)
        .saturating_mul(1000)
        .saturating_add(QUOTA_GRACE_MS)
}

/// Non-reversible candidate key for cooldown tracking: FNV-1a 64-bit over the resolved URL so
/// credentials are never persisted in the ledger.
pub fn candidate_key(url: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in url.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketState {
    /// Quota exhaustion is not retried before this time (next UTC midnight + grace).
    pub quota_until_ms: i64,
    /// IP reputation block is not retried before this time (longer quarantine).
    pub blocked_until_ms: i64,
    pub last_works_ms: i64,
    pub last_limited_ms: i64,
    pub last_blocked_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidateState {
    pub cooldown_until_ms: i64,
    pub failures: u32,
    pub last_failure_ms: i64,
}

impl CandidateState {
    fn recent_failure(&self, now: i64) -> bool {
        self.failures > 0 && now.saturating_sub(self.last_failure_ms) < CANDIDATE_HISTORY_MS
    }
}

// Backends keep a snapshot while doing network I/O. Replay only their observations
// against the latest ledger under the lock, including increments and removals.
#[derive(Clone, Debug)]
enum Observation {
    Works(String, i64),
    Quota(String, i64),
    Blocked(String, i64),
    Seen(String, i64),
    Failure(String, i64),
    Cool(String, i64, i64),
    Ok(String),
}

#[derive(Clone, Debug, Default)]
pub struct Ledger {
    pending: Vec<Observation>,
    loaded_rotations: usize,
    pub buckets: BTreeMap<String, BucketState>,
    pub candidates: BTreeMap<String, CandidateState>,
    /// Timestamps (ms since UNIX epoch) of rotation attempts in the rolling 1-hour window.
    /// Defaults to empty when loading legacy ledger JSON files without this field.
    pub rotation_timestamps_ms: Vec<u64>,
}

impl Ledger {
    pub fn load(path: &Path) -> Self {
        Self::read(path).unwrap_or_default()
    }

    fn read(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("could not read ledger: {e}")),
        };
        let value =
            serde_json::from_str::<Value>(&text).map_err(|e| format!("invalid ledger: {e}"))?;
        if !value.is_object()
            || value
                .get("rotationTimestampsMs")
                .is_some_and(|v| !v.is_array())
        {
            return Err("invalid ledger structure".into());
        }
        let mut ledger = Self::default();
        if let Some(buckets) = value.get("buckets").and_then(Value::as_object) {
            for (key, item) in buckets {
                if key.is_empty() {
                    continue;
                }
                let state = BucketState {
                    quota_until_ms: item["quotaUntil"].as_i64().unwrap_or(0),
                    blocked_until_ms: item["blockedUntil"].as_i64().unwrap_or(0),
                    last_works_ms: item["lastWorks"].as_i64().unwrap_or(0),
                    last_limited_ms: item["lastLimited"].as_i64().unwrap_or(0),
                    last_blocked_ms: item["lastBlocked"].as_i64().unwrap_or(0),
                    last_seen_ms: item["lastSeen"].as_i64().unwrap_or(0),
                };
                if state.last_seen_ms > 0 || state.last_works_ms > 0 {
                    ledger.buckets.insert(key.clone(), state);
                }
            }
        }
        if let Some(candidates) = value.get("candidates").and_then(Value::as_object) {
            for (key, item) in candidates {
                if key.is_empty() {
                    continue;
                }
                query_candidate_limit(key, item, &mut ledger);
            }
        }
        if let Some(items) = value.get("rotationTimestampsMs").and_then(Value::as_array) {
            ledger.rotation_timestamps_ms = items
                .iter()
                .map(|v| v.as_u64().ok_or("invalid rotation timestamp"))
                .collect::<Result<_, _>>()?;
            ledger.loaded_rotations = items.len();
        }
        Ok(ledger)
    }

    pub fn save(&mut self, path: &Path) -> Result<(), String> {
        let _lock = crate::storage::lock(path)?;
        let mut latest = Self::read(path)?;
        for event in &self.pending {
            match event {
                Observation::Works(k, t) => latest.mark_works(k, *t),
                Observation::Quota(k, t) => latest.mark_quota(k, *t),
                Observation::Blocked(k, t) => latest.mark_ip_blocked(k, *t),
                Observation::Seen(k, t) => latest.mark_seen(k, *t),
                Observation::Failure(k, t) => {
                    latest.mark_candidate_failure(k, *t);
                }
                Observation::Cool(k, t, ms) => latest.cool_candidate(k, *t, *ms),
                Observation::Ok(k) => latest.mark_candidate_ok(k),
            }
        }
        latest.rotation_timestamps_ms.extend(
            self.rotation_timestamps_ms
                .iter()
                .skip(self.loaded_rotations),
        );
        latest.write(path)?;
        *self = latest;
        Ok(())
    }

    pub fn clear(path: &Path) -> Result<(), String> {
        let _lock = crate::storage::lock(path)?;
        Self::default().write(path)
    }

    fn write(&mut self, path: &Path) -> Result<(), String> {
        self.prune(now_ms());
        self.loaded_rotations = self.rotation_timestamps_ms.len();
        self.pending.clear();
        let mut buckets = serde_json::Map::new();
        for (key, state) in &self.buckets {
            buckets.insert(
                key.clone(),
                json!({
                    "quotaUntil": state.quota_until_ms,
                    "blockedUntil": state.blocked_until_ms,
                    "lastWorks": state.last_works_ms,
                    "lastLimited": state.last_limited_ms,
                    "lastBlocked": state.last_blocked_ms,
                    "lastSeen": state.last_seen_ms,
                }),
            );
        }
        let mut candidates = serde_json::Map::new();
        for (key, state) in &self.candidates {
            candidates.insert(
                key.clone(),
                json!({
                    "cooldownUntil": state.cooldown_until_ms,
                    "failures": state.failures,
                    "lastFailure": state.last_failure_ms,
                }),
            );
        }
        let body = json!({
            "version": 1,
            "buckets": buckets,
            "candidates": candidates,
            "rotationTimestampsMs": self.rotation_timestamps_ms,
        })
        .to_string();
        crate::storage::replace(path, body.as_bytes())
    }

    fn prune(&mut self, now: i64) {
        let keep_bucket = |state: &BucketState| -> bool {
            state.quota_until_ms > now
                || state.blocked_until_ms > now
                || state.last_works_ms.saturating_add(7 * 86_400_000) > now
        };
        self.buckets.retain(|_, state| keep_bucket(state));
        if self.buckets.len() > MAX_BUCKETS {
            let mut entries: Vec<(String, i64)> = self
                .buckets
                .iter()
                .map(|(key, state)| (key.clone(), state.last_seen_ms))
                .collect();
            entries.sort_by_key(|a| std::cmp::Reverse(a.1));
            let keep: std::collections::BTreeSet<String> = entries
                .into_iter()
                .take(MAX_BUCKETS)
                .map(|(key, _)| key)
                .collect();
            self.buckets.retain(|key, _| keep.contains(key));
        }
        self.candidates
            .retain(|_, state| state.cooldown_until_ms > now || state.recent_failure(now));
        if self.candidates.len() > MAX_CANDIDATES {
            let mut entries: Vec<(String, i64)> = self
                .candidates
                .iter()
                .map(|(key, state)| (key.clone(), state.last_failure_ms))
                .collect();
            entries.sort_by_key(|a| std::cmp::Reverse(a.1));
            let keep: std::collections::BTreeSet<String> = entries
                .into_iter()
                .take(MAX_CANDIDATES)
                .map(|(key, _)| key)
                .collect();
            self.candidates.retain(|key, _| keep.contains(key));
        }
        self.prune_rotations(now);
    }

    pub fn prune_rotations(&mut self, now: i64) {
        let cutoff = (now.max(0) as u64).saturating_sub(ROTATION_WINDOW_MS);
        self.loaded_rotations = self
            .rotation_timestamps_ms
            .iter()
            .take(self.loaded_rotations)
            .filter(|&&ts| ts >= cutoff)
            .count();
        self.rotation_timestamps_ms.retain(|&ts| ts >= cutoff);
    }

    pub fn rotations_in_last_hour(&self, now: i64) -> usize {
        let cutoff = (now.max(0) as u64).saturating_sub(ROTATION_WINDOW_MS);
        self.rotation_timestamps_ms
            .iter()
            .filter(|&&ts| ts >= cutoff)
            .count()
    }

    pub fn can_rotate(&self, now: i64, max_per_hour: u32) -> bool {
        self.rotations_in_last_hour(now) < max_per_hour as usize
    }

    pub fn record_rotation(&mut self, now: i64) {
        self.prune_rotations(now);
        self.rotation_timestamps_ms.push(now.max(0) as u64);
    }

    /// Loads the ledger, appends one rotation attempt timestamp, and atomically persists it.
    pub fn record_rotation_atomic(path: &Path, now: i64) -> Result<(), String> {
        Self::admit_rotation(path, now, None)
    }

    pub fn admit_rotation(path: &Path, now: i64, limit: Option<u32>) -> Result<(), String> {
        let _lock = crate::storage::lock(path)?;
        let mut ledger = Self::read(path)?;
        if let Some(max) = limit
            && !ledger.can_rotate(now, max)
        {
            let count = ledger.rotations_in_last_hour(now);
            return Err(format!(
                "hourly rotation limit reached ({count}/{max} in last hour); wait for the window to reset or pass --force"
            ));
        }
        ledger.record_rotation(now);
        ledger.write(path)
    }

    pub fn bucket(&self, key: &str) -> Option<&BucketState> {
        self.buckets.get(key)
    }

    /// Why a bucket must not be probed right now, if it is still cooling down.
    pub fn bucket_cooling_reason(&self, key: &str, now: i64) -> Option<String> {
        let state = self.buckets.get(key)?;
        if state.blocked_until_ms > now {
            return Some(format!(
                "IP-reputation quarantine until {}",
                crate_label(state.blocked_until_ms)
            ));
        }
        if state.quota_until_ms > now {
            return Some(format!(
                "quota-exhausted until {}",
                crate_label(state.quota_until_ms)
            ));
        }
        None
    }

    pub fn mark_works(&mut self, key: &str, now: i64) {
        self.pending.push(Observation::Works(key.into(), now));
        let state = self.buckets.entry(key.to_owned()).or_default();
        state.quota_until_ms = 0;
        state.blocked_until_ms = 0;
        state.last_works_ms = now;
        state.last_seen_ms = now;
    }

    pub fn mark_quota(&mut self, key: &str, now: i64) {
        self.pending.push(Observation::Quota(key.into(), now));
        let until = quota_reset_at(now);
        let state = self.buckets.entry(key.to_owned()).or_default();
        state.quota_until_ms = state.quota_until_ms.max(until);
        state.last_limited_ms = now;
        state.last_seen_ms = now;
    }

    pub fn mark_ip_blocked(&mut self, key: &str, now: i64) {
        self.pending.push(Observation::Blocked(key.into(), now));
        let until = now.saturating_add(IP_BLOCK_QUARANTINE_MS);
        let state = self.buckets.entry(key.to_owned()).or_default();
        state.blocked_until_ms = state.blocked_until_ms.max(until);
        state.last_blocked_ms = now;
        state.last_seen_ms = now;
    }

    pub fn mark_seen(&mut self, key: &str, now: i64) {
        self.pending.push(Observation::Seen(key.into(), now));
        self.buckets.entry(key.to_owned()).or_default().last_seen_ms = now;
    }

    pub fn candidate_cooling(&self, key: &str, now: i64) -> bool {
        self.candidates
            .get(key)
            .is_some_and(|state| state.cooldown_until_ms > now)
    }

    /// Records a transport failure for one candidate and returns its cooldown deadline.
    pub fn mark_candidate_failure(&mut self, key: &str, now: i64) -> i64 {
        self.pending.push(Observation::Failure(key.into(), now));
        let state = self.candidates.entry(key.to_owned()).or_default();
        if !state.recent_failure(now) {
            state.failures = 0;
        }
        state.failures = state.failures.saturating_add(1);
        state.last_failure_ms = now;
        let shift = state.failures.saturating_sub(1).min(4);
        let cooldown = (CANDIDATE_BASE_COOLDOWN_MS << shift).min(CANDIDATE_MAX_COOLDOWN_MS);
        state.cooldown_until_ms = now.saturating_add(cooldown);
        state.cooldown_until_ms
    }

    /// Puts one candidate on a short cooldown (for example, a non-sticky session template)
    /// without touching its bucket.
    pub fn cool_candidate(&mut self, key: &str, now: i64, cooldown_ms: i64) {
        self.pending
            .push(Observation::Cool(key.into(), now, cooldown_ms));
        let state = self.candidates.entry(key.to_owned()).or_default();
        if !state.recent_failure(now) {
            state.failures = 0;
        }
        state.last_failure_ms = now;
        state.cooldown_until_ms = state.cooldown_until_ms.max(now.saturating_add(cooldown_ms));
    }

    pub fn mark_candidate_ok(&mut self, key: &str) {
        self.pending.push(Observation::Ok(key.into()));
        self.candidates.remove(key);
    }
}

fn query_candidate_limit(key: &str, item: &Value, ledger: &mut Ledger) {
    let state = CandidateState {
        cooldown_until_ms: item["cooldownUntil"].as_i64().unwrap_or(0),
        failures: item["failures"]
            .as_u64()
            .unwrap_or(0)
            .min(u64::from(u32::MAX)) as u32,
        last_failure_ms: item["lastFailure"].as_i64().unwrap_or(0),
    };
    if state.cooldown_until_ms > 0 || state.failures > 0 || state.last_failure_ms > 0 {
        ledger.candidates.insert(key.to_owned(), state);
    }
}

fn crate_label(ms: i64) -> String {
    rune_time(ms)
}

/// Renders `HH:MM` local-independent UTC if no local-time helper is linked. Kept dependency-free:
/// the caller's UI has the richer local formatter.
fn rune_time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let day = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let _ = day;
    format!("{hour:02}:{minute:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_cooldown_keeps_backoff_across_save_until_decay_or_success() {
        let dir = std::env::temp_dir().join(format!("ocrun-decay-{}", std::process::id()));
        let path = dir.join("ledger.json");
        Ledger::clear(&path).unwrap();
        let now = now_ms();
        let mut ledger = Ledger::default();
        ledger.mark_candidate_failure("retry", now - CANDIDATE_BASE_COOLDOWN_MS - 1);
        ledger.mark_works("other", now);
        ledger.save(&path).unwrap();
        let mut ledger = Ledger::load(&path);
        assert!(!ledger.candidate_cooling("retry", now));
        assert_eq!(
            ledger.mark_candidate_failure("retry", now),
            now + 2 * CANDIDATE_BASE_COOLDOWN_MS
        );
        let later = now + CANDIDATE_HISTORY_MS;
        let mut pruned = ledger.clone();
        pruned.prune(later);
        assert!(!pruned.candidates.contains_key("retry"));
        assert_eq!(
            ledger.mark_candidate_failure("retry", later),
            later + CANDIDATE_BASE_COOLDOWN_MS
        );
        ledger.mark_candidate_ok("retry");
        assert!(!ledger.candidates.contains_key("retry"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_admission_and_stale_observations_share_one_lock() {
        let dir = std::env::temp_dir().join(format!("ocrun-admit-{}", std::process::id()));
        let path = dir.join("ledger.json");
        Ledger::clear(&path).unwrap();
        let now = now_ms();
        let gate = std::sync::Barrier::new(8);
        let admitted = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|i| {
                    let (gate, path) = (&gate, &path);
                    s.spawn(move || {
                        let mut snapshot = Ledger::load(path);
                        snapshot.mark_candidate_failure("common", now);
                        snapshot.mark_works(&i.to_string(), now);
                        gate.wait();
                        let accepted = Ledger::admit_rotation(path, now, Some(3)).is_ok();
                        snapshot.save(path).unwrap();
                        accepted
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(admitted, 3);
        let mut latest = Ledger::load(&path);
        assert_eq!(latest.rotations_in_last_hour(now), 3);
        assert_eq!(latest.candidates["common"].failures, 8);
        assert_eq!(latest.buckets.len(), 8);
        Ledger::clear(&path).unwrap();
        latest.mark_quota("new", now);
        latest.save(&path).unwrap();
        assert_eq!(latest.buckets.len(), 1);
        assert!(latest.rotation_timestamps_ms.is_empty());
        std::fs::write(&path, "{broken").unwrap();
        assert!(Ledger::admit_rotation(&path, now, Some(3)).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{broken");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bucket_keys_group_ipv4_and_ipv6_prefixes() {
        assert_eq!(bucket_key("203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(
            bucket_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd").as_deref(),
            Some("2001:db8:1:2::/64")
        );
        assert_eq!(
            bucket_key("2001:db8:1:2:1111:2222:3333:4444").as_deref(),
            Some("2001:db8:1:2::/64")
        );
        assert_ne!(bucket_key("2001:db8:1:2::1"), bucket_key("2001:db8:1:3::1"));
        assert!(bucket_key("not an ip").is_none());
    }

    #[test]
    fn quota_window_is_next_utc_midnight_plus_grace() {
        // 2026-12-25 23:50:00 UTC
        let now = 1_798_236_600_000;
        let until = quota_reset_at(now);
        assert_eq!(
            until,
            (now.div_euclid(86_400_000) + 1) * 86_400_000 + QUOTA_GRACE_MS
        );
        assert_eq!((until - now) % 60_000, 0);
    }

    #[test]
    fn ledger_marks_buckets_and_candidates_and_persists() {
        let path =
            std::env::temp_dir().join(format!("ocrun-ledger-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let now = now_ms();
        let mut ledger = Ledger::load(&path);
        ledger.mark_quota("203.0.113.9", now);
        ledger.mark_ip_blocked("198.51.100.7", now);
        let first = ledger.mark_candidate_failure(&candidate_key("http://a:8080"), now);
        let second = ledger.mark_candidate_failure(&candidate_key("http://a:8080"), now);
        assert!(second > first);
        assert!(
            ledger
                .bucket_cooling_reason("203.0.113.9", now + 1000)
                .is_some()
        );
        assert!(
            ledger
                .bucket_cooling_reason("198.51.100.7", now + 23 * 3_600_000)
                .is_some()
        );
        assert!(
            ledger
                .bucket_cooling_reason("198.51.100.7", now + 25 * 3_600_000)
                .is_none()
        );
        assert!(ledger.candidate_cooling(&candidate_key("http://a:8080"), now + 1000));
        ledger.save(&path).unwrap();
        let loaded = Ledger::load(&path);
        assert_eq!(loaded.buckets["203.0.113.9"], ledger.buckets["203.0.113.9"]);
        assert_eq!(
            loaded.buckets["198.51.100.7"],
            ledger.buckets["198.51.100.7"]
        );
        assert!(loaded.candidate_cooling(&candidate_key("http://a:8080"), now + 1000));
        // A fresh verified Works clears the bucket exhaustions.
        ledger.mark_works("203.0.113.9", now + 1000);
        assert!(
            ledger
                .bucket_cooling_reason("203.0.113.9", now + 1000)
                .is_none()
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn expired_quota_bucket_becomes_available_again_without_works_flag() {
        let now = 1_798_236_600_000;
        let mut ledger = Ledger::default();
        ledger.mark_quota("203.0.113.9", now);
        let until = quota_reset_at(now);
        assert!(
            ledger
                .bucket_cooling_reason("203.0.113.9", until - 1)
                .is_some()
        );
        assert!(ledger.bucket_cooling_reason("203.0.113.9", until).is_none());
        // Transport failures are scoped to a candidate only.
        let before = ledger.buckets.clone();
        ledger.mark_candidate_failure(&candidate_key("http://b:8080"), now);
        assert_eq!(ledger.buckets, before);
    }

    #[test]
    fn rolling_hourly_rotation_budget_prunes_and_loads_legacy_ledger() {
        let path = std::env::temp_dir().join(format!(
            "ocrun-ledger-rotations-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        // Legacy JSON without rotationTimestampsMs must load cleanly.
        std::fs::write(&path, r#"{"version":1,"buckets":{},"candidates":{}}"#).unwrap();
        let mut ledger = Ledger::load(&path);
        assert!(ledger.rotation_timestamps_ms.is_empty());

        let now = now_ms();
        let expired = (now as u64).saturating_sub(ROTATION_WINDOW_MS + 1);
        let boundary = (now as u64).saturating_sub(ROTATION_WINDOW_MS);
        ledger.rotation_timestamps_ms = vec![expired, boundary, now as u64];
        assert_eq!(ledger.rotations_in_last_hour(now), 2);
        assert!(ledger.can_rotate(now, 3));
        assert!(!ledger.can_rotate(now, 2));

        ledger.prune_rotations(now);
        assert_eq!(ledger.rotation_timestamps_ms, vec![boundary, now as u64]);

        // Replace boundary with a timestamp safely inside the window before save() prunes at now_ms().
        let recent = (now as u64).saturating_sub(60_000);
        ledger.rotation_timestamps_ms = vec![recent, now as u64];
        ledger.record_rotation(now);
        assert_eq!(ledger.rotations_in_last_hour(now), 3);
        ledger.save(&path).unwrap();

        Ledger::record_rotation_atomic(&path, now).unwrap();
        let reloaded = Ledger::load(&path);
        assert_eq!(reloaded.rotations_in_last_hour(now), 4);
        assert!(!reloaded.can_rotate(now, 4));
        assert!(reloaded.can_rotate(now, 5));
        let _ = std::fs::remove_file(&path);
    }
}
