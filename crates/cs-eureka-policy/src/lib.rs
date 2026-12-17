//! Self-contained Pure-Rust safety constants, DLP firewall scanners, and
//! receipt/run-contract policy guards for `cs-eureka`.
//!
//! Zero external OS dependencies (`std`-only plus optional `serde`).

#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

pub mod run_contract;
pub mod tenet;

/// Basis-point fixed-point scale (`10_000 = 100.00% = 1.00x`).
pub const BPS_SCALE: u64 = 10_000;

/// Maximum receipt or specification payload accepted (`1 MiB`).
pub const MAX_RECEIPT_BYTES: u64 = 1024 * 1024;

/// Environment variable disabling one-way `0444` receipt export when set to `"off" | "0" | "false"`.
pub const TENET_SPINE_ENV_FLAG: &str = "CS_EUREKA_RECEIPT_SPINE";

/// Restricted credential/keystore SQLite stems blocked across `.db`, `.ro.db`, `.bak.db`, `.sqlite*` variants.
const RESTRICTED_STORE_STEMS: &[&str] = &[
    "secrets",
    "credentials",
    "keystore",
    "private_ledger",
    "vault_state",
    "restricted_state",
];

/// Forbidden canonical directory prefixes containing OS/cluster secrets or credentials.
pub const FORBIDDEN_DIR_PREFIXES: &[&str] =
    &["/etc/shadow", "/etc/ssh", "/root", "/var/run/secrets"];

/// Generic local credential, environment, and restricted SQLite path markers blocked fail-closed.
pub const FORBIDDEN_PATH_MARKERS: &[&str] = &[
    "secrets.db",
    "credentials.sqlite",
    "keystore.db",
    "private_ledger.db",
    "restricted_state.db",
    ".cs-secrets",
    ".env",
    "authorized_keys",
];

/// Extended credential, SSH/PEM private-key, and secret text markers blocked across payloads and paths.
pub const FORBIDDEN_SECRET_TEXT_MARKERS: &[&str] = &[
    ".ssh",
    "id_ed25519",
    "id_rsa",
    ".pem",
    "credentials.json",
    "secrets.json",
    "localKey",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "AWS_SECRET_ACCESS_KEY",
];

/// Returns `true` when `val` disables receipt export (`"off" | "0" | "false"`, trimmed ASCII case-insensitive).
#[must_use]
pub fn is_tenet_spine_disabled_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.eq_ignore_ascii_case("off") || trimmed == "0" || trimmed.eq_ignore_ascii_case("false")
}

/// Evaluates receipt spine enablement from an optional raw environment value.
///
/// Enabled by default unless explicitly set to `"off" | "0" | "false"` (trimmed, ASCII case-insensitive).
#[must_use]
pub fn tenet_spine_enabled_for_value(val: Option<&str>) -> bool {
    val.is_none_or(|raw| !is_tenet_spine_disabled_value(raw))
}

/// Returns `true` unless `CS_EUREKA_RECEIPT_SPINE` is set to a disabled value (`"off" | "0" | "false"`).
#[must_use]
pub fn tenet_spine_enabled_from_env() -> bool {
    match std::env::var(TENET_SPINE_ENV_FLAG) {
        Ok(val) => tenet_spine_enabled_for_value(Some(&val)),
        Err(_) => true,
    }
}

fn starts_with_dir_prefix_ci(bytes: &[u8], start: usize, prefix: &[u8]) -> bool {
    if bytes.len() - start < prefix.len() {
        return false;
    }
    for (idx, &p) in prefix.iter().enumerate() {
        let b = bytes[start + idx];
        let matched = if p == b'/' {
            b == b'/' || b == b'\\'
        } else {
            b.eq_ignore_ascii_case(&p)
        };
        if !matched {
            return false;
        }
    }
    let after = start + prefix.len();
    bytes.get(after).is_none_or(|&b| {
        b == b'/' || b == b'\\' || (!b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-'))
    })
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

fn contains_ascii_ci_bounded(seg: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || seg.len() < needle.len() {
        return false;
    }
    let mut search_from = 0_usize;
    while search_from + needle.len() <= seg.len() {
        if let Some(rel) = seg[search_from..]
            .windows(needle.len())
            .position(|w| w.eq_ignore_ascii_case(needle))
        {
            let pos = search_from + rel;
            let before_ok = pos == 0 || !seg[pos - 1].is_ascii_alphanumeric();
            let after = pos + needle.len();
            let after_ok = seg.get(after).is_none_or(|b| !b.is_ascii_alphanumeric());
            if before_ok && after_ok {
                return true;
            }
            search_from = pos + 1;
        } else {
            break;
        }
    }
    false
}

fn seg_matches_dotted_marker(seg: &[u8], marker: &[u8]) -> bool {
    if seg.len() < marker.len() {
        return false;
    }
    let mut search_from = 0_usize;
    while search_from + marker.len() <= seg.len() {
        let Some(rel) = seg[search_from..]
            .windows(marker.len())
            .position(|w| w.eq_ignore_ascii_case(marker))
        else {
            break;
        };
        let pos = search_from + rel;
        let after = pos + marker.len();
        if seg.get(after).is_none_or(|b| !b.is_ascii_alphanumeric()) {
            return true;
        }
        search_from = pos + 1;
    }
    false
}

fn seg_matches_restricted_store_ci(seg: &[u8]) -> Option<&'static str> {
    if !(contains_ascii_ci(seg, b".db") || contains_ascii_ci(seg, b".sqlite")) {
        return None;
    }
    for &stem in RESTRICTED_STORE_STEMS {
        let stem_bytes = stem.as_bytes();
        let mut search_from = 0_usize;
        while search_from + stem_bytes.len() < seg.len() {
            let Some(rel) = seg[search_from..]
                .windows(stem_bytes.len())
                .position(|w| w.eq_ignore_ascii_case(stem_bytes))
            else {
                break;
            };
            let pos = search_from + rel;
            let before_ok = pos == 0 || !seg[pos - 1].is_ascii_alphanumeric();
            let after = pos + stem_bytes.len();
            if before_ok && seg.get(after) == Some(&b'.') {
                let tail = &seg[after..];
                if contains_ascii_ci(tail, b".db") || contains_ascii_ci(tail, b".sqlite") {
                    return match stem {
                        "secrets" => Some("secrets.db"),
                        "credentials" => Some("credentials.sqlite"),
                        "keystore" => Some("keystore.db"),
                        "private_ledger" => Some("private_ledger.db"),
                        "vault_state" => Some("vault_state.db"),
                        _ => Some("restricted_state.db"),
                    };
                }
            }
            search_from = after;
        }
    }
    None
}

/// Scans a single delimiter-separated token segment for forbidden credential/store markers.
#[doc(hidden)]
#[must_use]
pub fn scan_segment_forbidden_marker(seg: &[u8]) -> Option<&'static str> {
    if seg.is_empty() {
        return None;
    }
    if seg_matches_dotted_marker(seg, b".env") || seg_matches_dotted_marker(seg, b".envrc") {
        return Some(".env");
    }
    if seg_matches_dotted_marker(seg, b".ssh") {
        return Some(".ssh");
    }
    if seg_matches_dotted_marker(seg, b".pem") {
        return Some(".pem");
    }
    for &marker in FORBIDDEN_PATH_MARKERS
        .iter()
        .chain(FORBIDDEN_SECRET_TEXT_MARKERS.iter())
    {
        if matches!(marker, ".env" | ".ssh" | ".pem") || marker.contains(' ') {
            continue;
        }
        if contains_ascii_ci_bounded(seg, marker.as_bytes()) {
            return Some(marker);
        }
    }
    seg_matches_restricted_store_ci(seg)
}

/// Scans raw byte buffer for forbidden directory prefixes or multi-word PEM headers.
#[doc(hidden)]
#[must_use]
pub fn scan_bytes_prefix_or_pem_marker(bytes: &[u8]) -> Option<&'static str> {
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'/' || b == b'\\' {
            for &prefix in FORBIDDEN_DIR_PREFIXES {
                if starts_with_dir_prefix_ci(bytes, idx, prefix.as_bytes()) {
                    return Some(prefix);
                }
            }
        } else if !b.is_ascii_whitespace() && (idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric())
        {
            for &hdr in FORBIDDEN_SECRET_TEXT_MARKERS
                .iter()
                .chain(FORBIDDEN_PATH_MARKERS.iter())
            {
                if !hdr.contains(' ') {
                    continue;
                }
                let hb = hdr.as_bytes();
                let after = idx + hb.len();
                if let Some(&first) = hb.first()
                    && b.eq_ignore_ascii_case(&first)
                    && bytes.len() - idx >= hb.len()
                    && bytes[idx..after].eq_ignore_ascii_case(hb)
                    && bytes.get(after).is_none_or(|c| !c.is_ascii_alphanumeric())
                {
                    return Some(hdr);
                }
            }
        }
    }
    None
}

/// Returns the first forbidden marker matched in `raw_path` (bounded at `MAX_RECEIPT_BYTES`).
#[must_use]
pub fn find_forbidden_path_marker(raw_path: &str) -> Option<&'static str> {
    if raw_path.len() as u64 > MAX_RECEIPT_BYTES {
        return Some("payload_exceeds_max_receipt_bytes");
    }
    if let Some(prefix_or_pem) = scan_bytes_prefix_or_pem_marker(raw_path.as_bytes()) {
        return Some(prefix_or_pem);
    }
    for seg in raw_path.split(['/', '\\']) {
        if let Some(marker) = scan_segment_forbidden_marker(seg.as_bytes()) {
            return Some(marker);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_blocks_generic_secrets_without_false_positives() {
        assert_eq!(
            find_forbidden_path_marker("/tmp/test/.env.local"),
            Some(".env")
        );
        assert_eq!(
            find_forbidden_path_marker("/var/run/secrets/token"),
            Some("/var/run/secrets")
        );
        assert_eq!(
            find_forbidden_path_marker("/safe/secrets.ro.db"),
            Some("secrets.db")
        );
        assert_eq!(
            find_forbidden_path_marker("/safe/credentials.sqlite"),
            Some("credentials.sqlite")
        );
        assert!(find_forbidden_path_marker("/safe/respond.db").is_none());
        assert!(find_forbidden_path_marker("/safe/correspond.txt").is_none());
        assert!(find_forbidden_path_marker("/safe/eureka.db").is_none());
    }
}
