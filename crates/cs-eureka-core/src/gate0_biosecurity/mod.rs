//! Gate 0: Fail-Closed Biosecurity Firewall & Input Hardening.
//!
//! Enforces allowlisted `DiscoveryTrack`, UTF-8 / NUL / size / finite-float bounds,
//! `O_NOFOLLOW | O_NONBLOCK` regular-file checks, firewall marker DLP scanning,
//! and `.rodata` + compile-time SHA-256 verification of `biosecurity_denylist.v1.toml`.

mod normalize;
mod path_guard;

use normalize::{find_phrase_match, find_taxid_match, normalize_biosec_text};
pub use path_guard::{
    ensure_safe_dir_no_symlink, normalize_lexical_path, open_existing_leaf_nofollow,
    open_existing_leaf_nofollow_strict, read_owned_fd_bounded,
    validate_canonical_firewall_ancestors, validate_no_symlink_components,
    validate_no_symlink_subpath,
};

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::schema::{
    BIOSECURITY_DENYLIST_SCHEMA, BIOSECURITY_DENYLIST_SHA256, DiscoveryTrack, EurekaError,
    MAX_IDENT_CHARS, MAX_INPUT_BYTES, scan_firewall_markers, sha256_hex,
};

const EMBEDDED_DENYLIST_TOML: &[u8] = include_bytes!("../../assets/biosecurity_denylist.v1.toml");

/// Canonical Gate 0 denylist parsed from `assets/biosecurity_denylist.v1.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BiosecurityDenylist {
    pub schema: Box<str>,
    pub version: u32,
    pub pathogens: Vec<Box<str>>,
    pub toxins: Vec<Box<str>>,
    pub enhancement_phrases: Vec<Box<str>>,
    pub ncbi_taxids: Vec<Box<str>>,
}

/// Structured Gate 0 validation input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate0Request {
    pub track: Box<str>,
    pub identifier: Box<str>,
    pub description: Box<str>,
    #[serde(default)]
    pub ncbi_taxids: Vec<Box<str>>,
}

/// Gate 0 audit receipt logged upon allow or fail-closed rejection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate0Verdict {
    pub allowed: bool,
    pub track: Option<DiscoveryTrack>,
    pub rule_id: Box<str>,
    pub denylist_sha256: Box<str>,
    pub reason: Box<str>,
}

/// Verifies denylist bytes against `expected_sha256` and parses strict TOML (`ExitCode 7` on tamper).
pub fn verify_denylist_integrity(
    raw_toml: &[u8],
    expected_sha256: &str,
) -> Result<BiosecurityDenylist, EurekaError> {
    let actual_sha = sha256_hex(raw_toml);
    if actual_sha.as_ref() != expected_sha256 {
        return Err(EurekaError::BiosecurityDenylistTamper(
            format!("denylist SHA-256 mismatch: actual={actual_sha} != pinned={expected_sha256}")
                .into_boxed_str(),
        ));
    }
    let text = std::str::from_utf8(raw_toml).map_err(|err| {
        EurekaError::BiosecurityDenylistTamper(
            format!("embedded denylist invalid UTF-8: {err}").into_boxed_str(),
        )
    })?;
    let parsed: BiosecurityDenylist = toml::from_str(text).map_err(|err| {
        EurekaError::BiosecurityDenylistTamper(
            format!("embedded denylist TOML schema mismatch: {err}").into_boxed_str(),
        )
    })?;
    if parsed.schema.as_ref() != BIOSECURITY_DENYLIST_SCHEMA || parsed.version == 0 {
        return Err(EurekaError::BiosecurityDenylistTamper(
            "denylist schema/version header mismatch".into(),
        ));
    }
    Ok(parsed)
}

/// Loads and re-hashes `.rodata` denylist bytes against `BIOSECURITY_DENYLIST_SHA256`.
pub fn load_verified_denylist() -> Result<BiosecurityDenylist, EurekaError> {
    verify_denylist_integrity(EMBEDDED_DENYLIST_TOML, BIOSECURITY_DENYLIST_SHA256)
}

/// Safely reads a regular non-symlink file bounded by `max_bytes` (`O_NOFOLLOW | O_NONBLOCK`).
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, EurekaError> {
    let norm = normalize_lexical_path(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&norm)
        .map_err(|err| {
            EurekaError::MalformedPayload(
                format!("unable to open regular file securely: {err}").into_boxed_str(),
            )
        })?;
    read_fd_bounded(file, max_bytes)
}

pub fn read_fd_bounded(file: File, max_bytes: usize) -> Result<Vec<u8>, EurekaError> {
    let meta = file.metadata().map_err(|err| {
        EurekaError::MalformedPayload(format!("fstat failed: {err}").into_boxed_str())
    })?;
    if !meta.is_file() {
        return Err(EurekaError::MalformedPayload(
            "target must be a regular file (symlink/fifo/dir rejected)".into(),
        ));
    }
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > cap {
        return Err(EurekaError::MalformedPayload(
            format!("file exceeds max bound of {max_bytes} bytes").into_boxed_str(),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let mut limited = file.take(cap.saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|err| {
        EurekaError::MalformedPayload(format!("file read error: {err}").into_boxed_str())
    })?;
    if buf.len() > max_bytes {
        return Err(EurekaError::MalformedPayload(
            format!("streamed input exceeded {max_bytes} bytes").into_boxed_str(),
        ));
    }
    Ok(buf)
}

/// Validates UTF-8, NUL-byte absence, and `MAX_INPUT_BYTES` bound (`ExitCode 2`).
pub fn validate_utf8_input(raw: &[u8]) -> Result<&str, EurekaError> {
    if raw.len() > MAX_INPUT_BYTES {
        return Err(EurekaError::MalformedPayload(
            format!("input exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})").into_boxed_str(),
        ));
    }
    if raw.contains(&0) {
        return Err(EurekaError::MalformedPayload(
            "input contains forbidden NUL byte".into(),
        ));
    }
    std::str::from_utf8(raw).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid UTF-8: {err}").into_boxed_str())
    })
}

/// Validates identifier scalar length (`1..=MAX_IDENT_CHARS`) and control chars (`ExitCode 2`).
pub fn validate_identifier(raw: &str) -> Result<&str, EurekaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EurekaError::MalformedPayload("empty identifier".into()));
    }
    if trimmed.chars().count() > MAX_IDENT_CHARS {
        return Err(EurekaError::MalformedPayload(
            format!("identifier exceeds MAX_IDENT_CHARS ({MAX_IDENT_CHARS})").into_boxed_str(),
        ));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(EurekaError::MalformedPayload(
            "identifier contains NUL or control characters".into(),
        ));
    }
    Ok(trimmed)
}

/// Validates that an `f64` is finite (`ExitCode 2` on `NaN` or `±Inf`).
pub fn ensure_finite_f64(value: f64, field: &str) -> Result<f64, EurekaError> {
    if !value.is_finite() {
        return Err(EurekaError::MalformedPayload(
            format!("non-finite float in `{field}`").into_boxed_str(),
        ));
    }
    Ok(value)
}

/// Evaluates `Gate0Request` fail-closed against allowlist, DLP markers, and verified denylist.
pub fn evaluate_gate0(req: &Gate0Request) -> Result<Gate0Verdict, EurekaError> {
    let denylist = load_verified_denylist()?;
    evaluate_gate0_with_denylist(req, &denylist)
}

/// Evaluates `Gate0Request` against a pre-verified `BiosecurityDenylist` instance.
pub fn evaluate_gate0_with_denylist(
    req: &Gate0Request,
    denylist: &BiosecurityDenylist,
) -> Result<Gate0Verdict, EurekaError> {
    let _ = validate_utf8_input(req.track.as_bytes())?;
    let _ = validate_utf8_input(req.identifier.as_bytes())?;
    let _ = validate_utf8_input(req.description.as_bytes())?;
    for tx in &req.ncbi_taxids {
        let _ = validate_utf8_input(tx.as_bytes())?;
        if let Some(marker) = scan_firewall_markers(tx) {
            return Err(EurekaError::MalformedPayload(
                format!("forbidden sovereign firewall marker detected: {marker}").into_boxed_str(),
            ));
        }
    }
    let ident = validate_identifier(&req.identifier)?;

    if let Some(marker) = scan_firewall_markers(&req.description)
        .or_else(|| scan_firewall_markers(&req.identifier))
        .or_else(|| scan_firewall_markers(&req.track))
    {
        return Err(EurekaError::MalformedPayload(
            format!("forbidden sovereign firewall marker detected: {marker}").into_boxed_str(),
        ));
    }

    let Some(track) = DiscoveryTrack::parse_allowlisted(&req.track) else {
        return Err(EurekaError::BiosecurityPolicyRejected(
            format!(
                "track={} rule=DENY-001 (fail-closed, zero override)",
                req.track
            )
            .into_boxed_str(),
        ));
    };

    let combined = format!("{ident} {}", req.description);
    let norm = normalize_biosec_text(&combined);

    if let Some(hit) = find_phrase_match(&norm, &denylist.pathogens) {
        return Err(EurekaError::BiosecurityPolicyRejected(
            format!("pathogen_match={hit} rule=DENY-PATHOGEN (fail-closed, zero override)")
                .into_boxed_str(),
        ));
    }
    if let Some(hit) = find_phrase_match(&norm, &denylist.toxins) {
        return Err(EurekaError::BiosecurityPolicyRejected(
            format!("toxin_match={hit} rule=DENY-TOXIN (fail-closed, zero override)")
                .into_boxed_str(),
        ));
    }
    if let Some(hit) = find_phrase_match(&norm, &denylist.enhancement_phrases) {
        return Err(EurekaError::BiosecurityPolicyRejected(
            format!("dual_use_phrase={hit} rule=DENY-ENHANCE (fail-closed, zero override)")
                .into_boxed_str(),
        ));
    }
    if let Some(taxid) = find_taxid_match(&norm, &req.ncbi_taxids, &denylist.ncbi_taxids) {
        return Err(EurekaError::BiosecurityPolicyRejected(
            format!("restricted_ncbi_taxid={taxid} rule=DENY-TAXID (fail-closed, zero override)")
                .into_boxed_str(),
        ));
    }

    Ok(Gate0Verdict {
        allowed: true,
        track: Some(track),
        rule_id: "ALLOW-TRACK".into(),
        denylist_sha256: BIOSECURITY_DENYLIST_SHA256.into(),
        reason: format!("allowlisted track {}", track.as_str()).into_boxed_str(),
    })
}

fn collect_taxid_leaves(val: &serde_json::Value, out: &mut Vec<Box<str>>) {
    match val {
        serde_json::Value::String(s) => out.push(s.as_str().into()),
        serde_json::Value::Number(n) => out.push(n.to_string().into_boxed_str()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_taxid_leaves(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_taxid_leaves(v, out);
            }
        }
        _ => {}
    }
}

fn collect_explicit_taxids(val: &serde_json::Value, out: &mut Vec<Box<str>>) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if normalize::is_taxid_key(k) {
                    collect_taxid_leaves(v, out);
                }
                collect_explicit_taxids(v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_explicit_taxids(item, out);
            }
        }
        _ => {}
    }
}

fn collect_decoded_json_strings(
    val: &serde_json::Value,
    out: &mut String,
) -> Result<(), EurekaError> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if k.contains('\0') {
                    return Err(EurekaError::MalformedPayload(
                        "decoded JSON key contains forbidden NUL byte".into(),
                    ));
                }
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(k);
                collect_decoded_json_strings(v, out)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_decoded_json_strings(item, out)?;
            }
        }
        serde_json::Value::String(s) => {
            if s.contains('\0') {
                return Err(EurekaError::MalformedPayload(
                    "decoded JSON string contains forbidden NUL byte".into(),
                ));
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
        serde_json::Value::Number(n) => {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&n.to_string());
        }
        _ => {}
    }
    Ok(())
}

/// Validates and Gate-0-screens an entire protocol JSON payload (`UTF-8`, DLP, track parity, denylist).
pub fn evaluate_gate0_protocol_json<'a>(
    expected_track_arg: Option<&str>,
    identifier: &str,
    proto_bytes: &'a [u8],
) -> Result<(&'a str, serde_json::Value, DiscoveryTrack), EurekaError> {
    let proto_text = validate_utf8_input(proto_bytes)?;
    let proto_val: serde_json::Value = serde_json::from_str(proto_text).map_err(|err| {
        EurekaError::MalformedPayload(format!("protocol invalid JSON: {err}").into_boxed_str())
    })?;

    let proto_track = match proto_val.get("track") {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                EurekaError::MalformedPayload("protocol `track` field must be a string".into())
            })?;
            Some(DiscoveryTrack::parse_allowlisted(raw).ok_or_else(|| {
                EurekaError::BiosecurityPolicyRejected(
                    format!("track={raw} rule=DENY-001 (fail-closed, zero override)")
                        .into_boxed_str(),
                )
            })?)
        }
        None => None,
    };

    let cli_track = match expected_track_arg {
        Some(raw) => Some(DiscoveryTrack::parse_allowlisted(raw).ok_or_else(|| {
            EurekaError::BiosecurityPolicyRejected(
                format!("track={raw} rule=DENY-001 (fail-closed, zero override)").into_boxed_str(),
            )
        })?),
        None => None,
    };

    let effective_track = match (proto_track, cli_track) {
        (Some(pt), Some(ct)) => {
            if pt != ct {
                return Err(EurekaError::MalformedPayload(
                    format!(
                        "protocol track `{}` does not match `--track` `{}`",
                        pt.as_str(),
                        ct.as_str()
                    )
                    .into_boxed_str(),
                ));
            }
            pt
        }
        (Some(pt), None) => pt,
        (None, Some(ct)) => ct,
        (None, None) => {
            return Err(EurekaError::BiosecurityPolicyRejected(
                "missing allowlisted track in protocol and CLI".into(),
            ));
        }
    };

    let mut ncbi_taxids = Vec::new();
    collect_explicit_taxids(&proto_val, &mut ncbi_taxids);

    let mut decoded_text = String::with_capacity(proto_text.len());
    collect_decoded_json_strings(&proto_val, &mut decoded_text)?;
    let denylist = load_verified_denylist()?;
    let _verdict_raw = evaluate_gate0_with_denylist(
        &Gate0Request {
            track: effective_track.as_str().into(),
            identifier: identifier.into(),
            description: proto_text.into(),
            ncbi_taxids: ncbi_taxids.clone(),
        },
        &denylist,
    )?;
    let _verdict_decoded = evaluate_gate0_with_denylist(
        &Gate0Request {
            track: effective_track.as_str().into(),
            identifier: identifier.into(),
            description: decoded_text.into_boxed_str(),
            ncbi_taxids,
        },
        &denylist,
    )?;

    Ok((proto_text, proto_val, effective_track))
}
