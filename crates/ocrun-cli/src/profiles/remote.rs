use crate::*;
use net_trust::{agent_config_for, build_agent, with_external_buffers};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use super::match_profile_prefix;
use super::{
    MAX_PROFILE_BYTES, RemoteCachedFile, RemoteEndpoints, RemoteProfileConfig, RemoteSyncReport,
    load_profile_state, locked_state, profiles_remote_dir, read_profile_state,
    remote_profile_file_path, remove_remote_dir, save_profile_state, write_private_file_atomic,
};

const MAX_INDEX_BYTES: usize = 512 * 1024;
const GITHUB_API_BASE: &str = "https://api.github.com";
const GITHUB_RAW_BASE: &str = "https://raw.githubusercontent.com";
const SYNC_TIMEOUT_SECS: u64 = 10;
const EXCLUDED_TREE_MD: &[&str] = &[
    "readme.md",
    "agents.md",
    "changelog.md",
    "contributing.md",
    "license.md",
];

fn github_endpoints() -> RemoteEndpoints {
    RemoteEndpoints {
        api_base: GITHUB_API_BASE.to_owned(),
        raw_base: GITHUB_RAW_BASE.to_owned(),
    }
}

pub(crate) fn validate_model_prefix(prefix: &str) -> Result<String, String> {
    if prefix.is_empty() {
        return Err("model prefix cannot be empty".into());
    }
    if prefix.starts_with('-') {
        return Err("model prefix cannot start with '-'".into());
    }
    if prefix.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("model prefix cannot contain whitespace or control characters".into());
    }
    Ok(prefix.to_ascii_lowercase())
}

/// Accepts `"owner/repo"` or `"https://github.com/owner/repo[.git]"` and normalizes to
/// `"owner/repo"`, rejecting all other hosts, schemes, traversal, and invalid characters.
pub(crate) fn normalize_github_repo(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("repository cannot be empty".into());
    }
    if raw.starts_with('-') {
        return Err("repository cannot start with '-'".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("repository cannot contain whitespace or control characters".into());
    }
    let slug = if let Some(rest) = raw.strip_prefix("https://") {
        let Some((host, path)) = rest.split_once('/') else {
            return Err("GitHub URL must include owner/repo".into());
        };
        if !host.eq_ignore_ascii_case("github.com") {
            return Err(format!(
                "only github.com repositories are allowed (got '{host}')"
            ));
        }
        if path.contains('?') || path.contains('#') {
            return Err("repository URL cannot contain query strings or fragments".into());
        }
        let trimmed = path.trim_end_matches('/');
        trimmed.strip_suffix(".git").unwrap_or(trimmed)
    } else if raw.contains("://") {
        return Err("only https://github.com URLs or owner/repo values are allowed".into());
    } else {
        if raw.contains('?') || raw.contains('#') {
            return Err("repository cannot contain query strings or fragments".into());
        }
        raw
    };
    let mut parts = slug.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("repository must be in 'owner/repo' format".into());
    };
    for seg in [owner, repo] {
        if seg.is_empty()
            || seg.starts_with('-')
            || seg.starts_with('.')
            || seg.contains("..")
            || !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!("invalid repository segment '{seg}'"));
        }
    }
    Ok(format!("{owner}/{repo}"))
}

pub(crate) fn validate_git_ref(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("git ref cannot be empty".into());
    }
    if raw.starts_with('-') || raw.starts_with('/') || raw.ends_with('/') {
        return Err("git ref cannot start with '-' or start/end with '/'".into());
    }
    if raw.contains("..") || raw.contains('?') || raw.contains('#') || raw.contains('\\') {
        return Err("git ref cannot contain '..', '?', '#', or '\\'".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("git ref cannot contain whitespace or control characters".into());
    }
    Ok(raw.to_owned())
}

pub(crate) fn validate_repo_rel_path(raw: &str, require_md: bool) -> Result<String, String> {
    if raw.is_empty() {
        return Err("repository path cannot be empty".into());
    }
    if raw.starts_with('/') || raw.starts_with('-') || raw.contains('\\') {
        return Err("repository path cannot start with '/' or '-', or contain '\\'".into());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("repository path cannot contain '?' or '#'".into());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("repository path cannot contain control characters".into());
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(format!("invalid repository path segment '{seg}'"));
        }
    }
    if require_md && !raw.to_ascii_lowercase().ends_with(".md") {
        return Err("remote profile path must end with .md".into());
    }
    Ok(raw.to_owned())
}

fn encode_path_segments(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(|seg| {
            let mut encoded = String::with_capacity(seg.len());
            for byte in seg.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    encoded.push(byte as char);
                } else {
                    encoded.push_str(&format!("%{byte:02X}"));
                }
            }
            encoded
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_tree_stem(rel_path: &str) -> String {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = if base.len() >= 3 && base[base.len() - 3..].eq_ignore_ascii_case(".md") {
        &base[..base.len() - 3]
    } else {
        base
    };
    let mut out = String::with_capacity(stem.len());
    let mut prev_dash = false;
    for ch in stem.chars().flat_map(char::to_lowercase) {
        if ch.is_whitespace() || ch == '_' || ch == '-' {
            if !out.is_empty() && !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch);
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_owned()
}

#[cfg(test)]
fn strip_trailing_date(stem: &str) -> &str {
    let Some((head, tail)) = stem.rsplit_once('-') else {
        return stem;
    };
    if head.chars().count() >= 4
        && (tail.len() == 4 || (6..=8).contains(&tail.len()))
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        head
    } else {
        stem
    }
}

#[cfg(test)]
fn compact_model_key(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_excluded_tree_md(rel_path: &str) -> bool {
    let base = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    EXCLUDED_TREE_MD.contains(&base.as_str())
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest matching Node `crypto.createHash("sha256")`.
pub(crate) fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

pub(crate) fn remote_local_name(repo_rel_path: &str) -> String {
    sha256_hex(repo_rel_path.as_bytes())[..32].to_owned()
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn prune_orphan_remote_files(base: &Path, files: &BTreeMap<String, RemoteCachedFile>) {
    let remote_dir = profiles_remote_dir(base);
    let keep: BTreeSet<String> = files
        .values()
        .map(|entry| format!("{}.md", entry.local_name))
        .collect();
    let Ok(entries) = fs::read_dir(&remote_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_md = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
        if !is_md {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !keep.contains(name) {
            let _ = fs::remove_file(path);
        }
    }
}

pub(crate) fn set_profile_repo(
    base: &Path,
    raw_repo: &str,
    raw_ref: &str,
    raw_manifest: &str,
) -> Result<RemoteProfileConfig, String> {
    let repo = normalize_github_repo(raw_repo)?;
    let git_ref = validate_git_ref(raw_ref)?;
    let manifest_path = validate_repo_rel_path(raw_manifest, false)?;
    let (_lock, mut state) = locked_state(base)?;
    let unchanged = state.remote.as_ref().is_some_and(|existing| {
        existing.repo == repo
            && existing.git_ref == git_ref
            && existing.manifest_path == manifest_path
    });
    let next_remote = if unchanged {
        state.remote.clone().unwrap()
    } else {
        RemoteProfileConfig {
            repo,
            git_ref,
            manifest_path,
            ..RemoteProfileConfig::default()
        }
    };
    state.remote = Some(next_remote.clone());
    save_profile_state(base, &state)?;
    if !unchanged {
        remove_remote_dir(base)?;
    }
    Ok(next_remote)
}

pub(crate) fn clear_profile_repo(base: &Path) -> Result<bool, String> {
    let (_lock, mut state) = locked_state(base)?;
    let had_remote = state.remote.take().is_some();
    save_profile_state(base, &state)?;
    remove_remote_dir(base)?;
    Ok(had_remote)
}

pub(crate) fn pin_remote_profile(
    base: &Path,
    raw_prefix: &str,
    raw_repo_path: &str,
) -> Result<(String, String), String> {
    let prefix = validate_model_prefix(raw_prefix)?;
    let rel_path = validate_repo_rel_path(raw_repo_path, true)?;
    let (_lock, mut state) = locked_state(base)?;
    let Some(remote) = state.remote.as_mut() else {
        return Err(
            "no remote profile repo configured (use 'ocrun profile repo set <owner/repo>')".into(),
        );
    };
    remote.pins.insert(prefix.clone(), rel_path.clone());
    save_profile_state(base, &state)?;
    Ok((prefix, rel_path))
}

pub(crate) fn unpin_remote_profile(base: &Path, raw_prefix: &str) -> Result<String, String> {
    let prefix = validate_model_prefix(raw_prefix)?;
    let (_lock, mut state) = locked_state(base)?;
    let Some(remote) = state.remote.as_mut() else {
        return Err(
            "no remote profile repo configured (use 'ocrun profile repo set <owner/repo>')".into(),
        );
    };
    if remote.pins.remove(&prefix).is_none() {
        return Err(format!("no remote pin found for prefix '{prefix}'"));
    }
    save_profile_state(base, &state)?;
    Ok(prefix)
}

fn assert_allowed_github_url(url: &str) -> Result<(), String> {
    if url.starts_with(&format!("{GITHUB_API_BASE}/"))
        || url.starts_with(&format!("{GITHUB_RAW_BASE}/"))
    {
        Ok(())
    } else {
        Err(format!("disallowed remote URL host: {url}"))
    }
}

fn http_get_conditional(
    url: &str,
    etag: Option<&str>,
    accept: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, String, Vec<u8>), String> {
    let config = with_external_buffers(agent_config_for(url))
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build();
    let agent = build_agent(config);
    let mut req = agent.get(url).header("User-Agent", "ocrun");
    if let Some(accept) = accept {
        req = req.header("Accept", accept);
    }
    if let Some(etag) = etag.filter(|s| !s.is_empty()) {
        req = req.header("If-None-Match", etag);
    }
    let mut response = req
        .call()
        .map_err(|err| format!("HTTP request failed: {err}"))?;
    let status = response.status().as_u16();
    let next_etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut bytes = Vec::new();
    if status == 200 {
        response
            .body_mut()
            .as_reader()
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("could not read HTTP response: {err}"))?;
        if bytes.len() > max_bytes {
            return Err(format!(
                "response exceeds maximum size of {max_bytes} bytes"
            ));
        }
    }
    Ok((status, next_etag, bytes))
}

fn parse_manifest_json(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| format!("invalid manifest JSON: {err}"))?;
    let root = value
        .as_object()
        .ok_or_else(|| "manifest JSON must be an object".to_owned())?;
    let source = match root.get("mappings") {
        Some(value) => value
            .as_object()
            .ok_or("manifest mappings must be an object")?,
        None => root,
    };
    let mut out = BTreeMap::new();
    for (raw_prefix, raw_path) in source {
        let rel = raw_path.as_str().ok_or("invalid manifest mapping")?;
        let prefix = validate_model_prefix(raw_prefix)?;
        let rel = validate_repo_rel_path(rel, true)?;
        out.insert(prefix, rel);
    }
    Ok(out)
}

fn parse_tree_json(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| format!("invalid Git Trees JSON: {err}"))?;
    if value["truncated"] == true {
        return Err("refusing truncated Git Trees response".into());
    }
    let entries = value
        .get("tree")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "Git Trees response missing tree array".to_owned())?;
    let mut paths = Vec::new();
    for entry in entries {
        if entry.get("type").and_then(serde_json::Value::as_str) != Some("blob") {
            continue;
        }
        let Some(rel) = entry.get("path").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if validate_repo_rel_path(rel, true).is_err() || is_excluded_tree_md(rel) {
            continue;
        }
        paths.push(rel.to_owned());
    }
    paths.sort();
    let mut out = BTreeMap::new();
    for rel in paths {
        let stem = normalize_tree_stem(&rel);
        if stem.is_empty() {
            continue;
        }
        out.entry(stem).or_insert(rel);
    }
    Ok(out)
}

fn commit_remote(
    base: &Path,
    expected: &RemoteProfileConfig,
    prune: bool,
    edit: impl FnOnce(&mut RemoteProfileConfig) -> Result<(), String>,
) -> Result<RemoteProfileConfig, String> {
    let (_lock, mut state) = locked_state(base)?;
    let current = state
        .remote
        .as_mut()
        .filter(|r| {
            r.repo == expected.repo
                && r.git_ref == expected.git_ref
                && r.manifest_path == expected.manifest_path
                && r.index_kind == expected.index_kind
                && r.index_etag == expected.index_etag
                && r.mappings == expected.mappings
        })
        .ok_or("profile repository or index changed during sync")?;
    edit(current)?;
    if prune {
        let referenced: BTreeSet<_> = current
            .mappings
            .values()
            .chain(current.pins.values())
            .collect();
        current.files.retain(|rel, _| referenced.contains(rel));
    }
    save_profile_state(base, &state)?;
    let remote = state.remote.unwrap();
    if prune {
        prune_orphan_remote_files(base, &remote.files);
    }
    Ok(remote)
}

fn valid_cache(base: &Path, rel: &str, entry: &RemoteCachedFile) -> bool {
    let path = remote_profile_file_path(base, &entry.local_name);
    if entry.local_name != remote_local_name(rel)
        || entry.size_bytes > MAX_PROFILE_BYTES
        || !fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_file() && m.len() == entry.size_bytes as u64)
    {
        return false;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_PROFILE_BYTES as u64 + 1).read_to_end(&mut bytes))
        .is_ok()
        && bytes.len() == entry.size_bytes
        && std::str::from_utf8(&bytes).is_ok_and(|s| !s.trim().is_empty())
}

pub(crate) fn sync_remote_profiles(base: &Path) -> Result<RemoteSyncReport, String> {
    sync_remote_profiles_with_endpoints(
        base,
        &github_endpoints(),
        Duration::from_secs(SYNC_TIMEOUT_SECS),
        true,
    )
}

pub(crate) fn sync_remote_profiles_with_endpoints(
    base: &Path,
    endpoints: &RemoteEndpoints,
    timeout: Duration,
    enforce_github_hosts: bool,
) -> Result<RemoteSyncReport, String> {
    let Some(original) = read_profile_state(base)?.remote else {
        return Err(
            "no remote profile repo configured (use 'ocrun profile repo set <owner/repo>')".into(),
        );
    };
    let mut remote = original.clone();
    let index_failure = |err: String| -> Result<RemoteSyncReport, String> {
        commit_remote(base, &original, false, |r| {
            r.last_error.clone_from(&err);
            Ok(())
        })?;
        Err(err)
    };

    let manifest_url = format!(
        "{}/{}/{}/{}",
        endpoints.raw_base.trim_end_matches('/'),
        remote.repo,
        encode_path_segments(&remote.git_ref),
        encode_path_segments(&remote.manifest_path)
    );
    if enforce_github_hosts {
        assert_allowed_github_url(&manifest_url)?;
    }
    let manifest_etag = (remote.index_kind == "manifest" && !remote.index_etag.is_empty())
        .then_some(remote.index_etag.as_str());
    let index_res =
        http_get_conditional(&manifest_url, manifest_etag, None, timeout, MAX_INDEX_BYTES);
    let (status, etag, body) = match index_res {
        Ok(res) => res,
        Err(err) => return index_failure(err),
    };

    let mut index_error: Option<String> = None;
    match status {
        304 if manifest_etag.is_some() => {
            remote.last_sync_ms = unix_now_ms();
            remote.last_error.clear();
        }
        200 => match parse_manifest_json(&body) {
            Ok(mappings) => {
                remote.index_kind = "manifest".into();
                remote.index_etag = etag;
                remote.mappings = mappings;
                remote.last_sync_ms = unix_now_ms();
                remote.last_error.clear();
            }
            Err(err) => index_error = Some(err),
        },
        404 => {
            let tree_url = format!(
                "{}/repos/{}/git/trees/{}?recursive=1",
                endpoints.api_base.trim_end_matches('/'),
                remote.repo,
                encode_path_segments(&remote.git_ref)
            );
            if enforce_github_hosts {
                assert_allowed_github_url(&tree_url)?;
            }
            let tree_etag = (remote.index_kind == "tree" && !remote.index_etag.is_empty())
                .then_some(remote.index_etag.as_str());
            match http_get_conditional(
                &tree_url,
                tree_etag,
                Some("application/vnd.github+json"),
                timeout,
                MAX_INDEX_BYTES,
            ) {
                Ok((304, _, _)) if tree_etag.is_some() => {
                    remote.last_sync_ms = unix_now_ms();
                    remote.last_error.clear();
                }
                Ok((200, next_etag, tree_body)) => match parse_tree_json(&tree_body) {
                    Ok(mappings) => {
                        remote.index_kind = "tree".into();
                        remote.index_etag = next_etag;
                        remote.mappings = mappings;
                        remote.last_sync_ms = unix_now_ms();
                        remote.last_error.clear();
                    }
                    Err(err) => index_error = Some(err),
                },
                Ok((code, _, _)) => {
                    index_error = Some(format!("tree index fetch failed with HTTP {code}"));
                }
                Err(err) => index_error = Some(err),
            }
        }
        code => index_error = Some(format!("manifest fetch failed with HTTP {code}")),
    }

    if let Some(err) = index_error {
        return index_failure(err);
    }
    let remote = commit_remote(base, &original, true, |current| {
        current.mappings = remote.mappings;
        current.index_kind = remote.index_kind;
        current.index_etag = remote.index_etag;
        current.last_sync_ms = remote.last_sync_ms;
        current.last_error.clear();
        Ok(())
    })?;

    let unique_paths: BTreeSet<String> = remote
        .mappings
        .values()
        .chain(remote.pins.values())
        .cloned()
        .collect();
    let mut updated = 0usize;
    let mut unchanged = Vec::new();
    let mut failed = 0usize;
    let mut last_file_error = String::new();

    for rel_path in unique_paths {
        let local_name = remote_local_name(&rel_path);
        let file_url = format!(
            "{}/{}/{}/{}",
            endpoints.raw_base.trim_end_matches('/'),
            remote.repo,
            encode_path_segments(&remote.git_ref),
            encode_path_segments(&rel_path)
        );
        if enforce_github_hosts {
            assert_allowed_github_url(&file_url)?;
        }
        let cached_etag = remote
            .files
            .get(&rel_path)
            .filter(|entry| !entry.etag.is_empty() && valid_cache(base, &rel_path, entry))
            .map(|entry| entry.etag.as_str());
        let mut response =
            http_get_conditional(&file_url, cached_etag, None, timeout, MAX_PROFILE_BYTES);
        if matches!(response, Ok((304, _, _))) {
            if cached_etag.is_some() && valid_cache(base, &rel_path, &remote.files[&rel_path]) {
                unchanged.push((rel_path, unix_now_ms()));
                continue;
            }
            response = http_get_conditional(&file_url, None, None, timeout, MAX_PROFILE_BYTES);
        }
        match response {
            Ok((200, next_etag, file_bytes)) => {
                let valid = std::str::from_utf8(&file_bytes)
                    .map_err(|_| format!("remote profile '{rel_path}' is not valid UTF-8"))
                    .and_then(|text| {
                        if text.trim().is_empty() {
                            Err(format!(
                                "remote profile '{rel_path}' is empty or whitespace-only"
                            ))
                        } else {
                            Ok(())
                        }
                    });
                match valid {
                    Ok(()) => {
                        commit_remote(base, &remote, false, |current| {
                            if !current
                                .mappings
                                .values()
                                .chain(current.pins.values())
                                .any(|rel| rel == &rel_path)
                                || current.files.get(&rel_path) != remote.files.get(&rel_path)
                            {
                                return Err("profile reference or cache changed during sync".into());
                            }
                            write_private_file_atomic(
                                &remote_profile_file_path(base, &local_name),
                                &file_bytes,
                            )?;
                            current.files.insert(
                                rel_path,
                                RemoteCachedFile {
                                    local_name,
                                    etag: next_etag,
                                    size_bytes: file_bytes.len(),
                                    updated_ms: unix_now_ms(),
                                },
                            );
                            Ok(())
                        })?;
                        updated += 1;
                    }
                    Err(err) => {
                        failed += 1;
                        last_file_error = err;
                    }
                }
            }
            Ok((code, _, _)) => {
                failed += 1;
                last_file_error = format!("remote file fetch failed ({rel_path}): HTTP {code}");
            }
            Err(err) => {
                failed += 1;
                last_file_error = err;
            }
        }
    }

    let remote = commit_remote(base, &remote, true, |current| {
        for (rel, checked_ms) in &unchanged {
            if let Some(entry) = current.files.get_mut(rel)
                && *entry == remote.files[rel]
            {
                entry.updated_ms = *checked_ms;
            }
        }
        current.last_error.clone_from(&last_file_error);
        Ok(())
    })?;
    let report = RemoteSyncReport {
        repo: remote.repo.clone(),
        git_ref: remote.git_ref.clone(),
        updated,
        unchanged: unchanged.len(),
        failed,
        mappings: remote.mappings.len(),
        cached: remote.files.len(),
        last_error: last_file_error,
    };
    Ok(report)
}

#[cfg(test)]
#[test]
fn partial_or_malformed_indexes_are_not_empty_repositories() {
    assert!(parse_tree_json(br#"{"tree":[],"truncated":true}"#).is_err());
    for invalid in ["[]", "false", "null", "42", r#"{"a":{}}"#] {
        assert!(parse_manifest_json(format!(r#"{{"mappings":{invalid}}}"#).as_bytes()).is_err());
    }
    assert!(
        parse_manifest_json(br#"{"mappings":{}}"#)
            .unwrap()
            .is_empty()
    );
}

#[cfg(test)]
#[test]
fn sync_commits_preserve_edits_and_reject_old_sources_before_writes() {
    let base = std::env::temp_dir().join(format!("ocrun-sync-race-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let original = set_profile_repo(&base, "a/b", "main", "manifest.json").unwrap();
    set_profiles_enabled(&base, true).unwrap();
    pin_remote_profile(&base, "test", "p.md").unwrap();
    let saved = commit_remote(&base, &original, true, |r| {
        r.last_sync_ms = 123;
        Ok(())
    })
    .unwrap();
    assert_eq!(saved.pins["test"], "p.md");
    assert!(load_profile_state(&base).enabled);
    for (repo, git_ref, manifest) in [
        ("a/c", "main", "manifest.json"),
        ("a/b", "next", "manifest.json"),
        ("a/b", "main", "different.json"),
    ] {
        set_profile_repo(&base, repo, git_ref, manifest).unwrap();
        assert!(commit_remote(&base, &original, true, |_| panic!("stale write")).is_err());
    }
    let current = load_profile_state(&base).remote.unwrap();
    let orphan = remote_profile_file_path(&base, "keep");
    write_private_file_atomic(&orphan, b"keep").unwrap();
    let state = profiles_state_path(&base);
    assert!(
        commit_remote(&base, &current, true, |_| {
            fs::remove_file(&state).unwrap();
            fs::create_dir(&state).unwrap();
            Ok(())
        })
        .is_err()
    );
    assert!(orphan.exists());
    assert!(set_profiles_enabled(&base, false).is_err());
    assert!(clear_profile_repo(&base).is_err());
    assert!(orphan.exists());
    fs::remove_dir_all(base).unwrap();
}

#[cfg(test)]
#[test]
fn cache_disappearing_during_conditional_get_retries_without_etag() {
    use std::io::{BufRead, BufReader, Write};
    let base = std::env::temp_dir().join(format!("ocrun-sync-304-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let original = set_profile_repo(&base, "a/b", "main", "manifest.json").unwrap();
    let name = remote_local_name("x.md");
    let file = remote_profile_file_path(&base, &name);
    write_private_file_atomic(&file, b"old").unwrap();
    commit_remote(&base, &original, false, |r| {
        r.files.insert(
            "x.md".into(),
            RemoteCachedFile {
                local_name: name,
                etag: "\"x\"".into(),
                size_bytes: 3,
                updated_ms: 1,
            },
        );
        Ok(())
    })
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let cached = file.clone();
    let server = std::thread::spawn(move || {
        for (idx, (status, body)) in [
            ("200 OK", r#"{"x":"x.md"}"#),
            ("304 Not Modified", ""),
            ("200 OK", "new"),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut socket, _) = listener.accept().unwrap();
            let headers: Vec<_> = BufReader::new(&socket)
                .lines()
                .map(Result::unwrap)
                .take_while(|s| !s.is_empty())
                .collect();
            assert_eq!(
                headers
                    .iter()
                    .any(|h| h.to_lowercase().starts_with("if-none-match:")),
                idx == 1
            );
            if idx == 1 {
                fs::remove_file(&cached).unwrap();
            }
            write!(
                socket,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let report = sync_remote_profiles_with_endpoints(
        &base,
        &RemoteEndpoints {
            api_base: url.clone(),
            raw_base: url,
        },
        Duration::from_secs(3),
        false,
    )
    .unwrap();
    assert_eq!((report.updated, report.unchanged, report.failed), (1, 0, 0));
    server.join().unwrap();
    assert_eq!(fs::read(file).unwrap(), b"new");
    fs::remove_dir_all(base).unwrap();
}

#[cfg(test)]
pub(crate) fn match_remote_profile<'a>(
    provider_id: &str,
    model_id: &str,
    remote: &'a RemoteProfileConfig,
) -> Option<(&'a str, &'a str)> {
    if let Some(pinned) = match_profile_prefix(provider_id, model_id, &remote.pins) {
        return Some(pinned);
    }
    if let Some(direct) = match_profile_prefix(provider_id, model_id, &remote.mappings) {
        return Some(direct);
    }
    if remote.index_kind != "tree" {
        return None;
    }
    let model_compact = compact_model_key(model_id);
    if model_compact.len() < 4 {
        return None;
    }
    let mut best: Option<(usize, &str, &str)> = None;
    for (prefix, rel) in &remote.mappings {
        if prefix.contains('/') {
            continue;
        }
        let compact = compact_model_key(strip_trailing_date(prefix));
        if compact.len() < 4 || !model_compact.starts_with(&compact) {
            continue;
        }
        let replace = match best {
            None => true,
            Some((len, prev_prefix, _)) => {
                compact.len() > len || (compact.len() == len && prefix.as_str() < prev_prefix)
            }
        };
        if replace {
            best = Some((compact.len(), prefix.as_str(), rel.as_str()));
        }
    }
    best.map(|(_, prefix, rel)| (prefix, rel))
}

pub(crate) fn format_profile_repo_summary(base: &Path) -> String {
    let state = load_profile_state(base);
    let Some(remote) = state.remote else {
        return "repo: none configured\n".to_owned();
    };
    let mut out = format!(
        "repo: {}@{}\nmanifest: {}\nindex: {}\ncached: {} files, {} mapped, {} pinned\n",
        remote.repo,
        remote.git_ref,
        remote.manifest_path,
        if remote.index_kind.is_empty() {
            "none"
        } else {
            &remote.index_kind
        },
        remote.files.len(),
        remote.mappings.len(),
        remote.pins.len(),
    );
    if remote.last_sync_ms > 0 {
        out.push_str(&format!("last sync: {}\n", local_time(remote.last_sync_ms)));
    }
    if !remote.last_error.is_empty() {
        out.push_str(&format!("last error: {}\n", remote.last_error));
    }
    for (prefix, rel) in &remote.pins {
        let size_note = match remote.files.get(rel) {
            Some(entry) if remote_profile_file_path(base, &entry.local_name).is_file() => {
                format!("{} bytes", entry.size_bytes)
            }
            _ => "not cached".into(),
        };
        out.push_str(&format!("pin: {prefix} -> {rel} ({size_note})\n"));
    }
    for (prefix, rel) in &remote.mappings {
        let size_note = match remote.files.get(rel) {
            Some(entry) if remote_profile_file_path(base, &entry.local_name).is_file() => {
                format!("{} bytes", entry.size_bytes)
            }
            _ => "not cached".into(),
        };
        out.push_str(&format!("{prefix} -> {rel} ({size_note})\n"));
    }
    out
}
