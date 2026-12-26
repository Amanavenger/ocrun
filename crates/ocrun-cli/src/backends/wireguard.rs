#![allow(unused_imports)]
use crate::*;
use std::path::{Path, PathBuf};

pub(crate) fn validate_and_canonicalize(path: &Path) -> Result<PathBuf, String> {
    let canonical =
        fs::canonicalize(path).map_err(|e| format!("could not open WireGuard config: {e}"))?;
    let text = fs::read_to_string(&canonical)
        .map_err(|e| format!("could not read WireGuard config: {e}"))?;
    ocrun_egress::wireguard::validate_config(&canonical, &text)?;
    Ok(canonical)
}

pub(crate) fn rotation_error() -> String {
    "WireGuard does not have an in-place rotation operation; update the config or use another backend".into()
}
