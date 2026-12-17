//! Receipt envelope constants, SHA-256 domain separation tags, and zero-dependency
//! `std`-only dropbox path and DLP guards for `cs-eureka`.

use std::fmt;
use std::path::{Component, Path};

use crate::{MAX_RECEIPT_BYTES, scan_bytes_prefix_or_pem_marker, scan_segment_forbidden_marker};

/// Canonical schema ID for `PincerConstraintV1`.
pub const PINCER_CONSTRAINT_SCHEMA_V1: &str = "nohumanlab.eureka.pincer_constraint.v1";
/// Domain-separated SHA-256 tag for `PincerConstraintV1`.
pub const PINCER_CONSTRAINT_DOMAIN_V1: &[u8] = b"NOHUMANLAB-EUREKA-PINCER-V1\0";

/// Canonical schema ID for `InvertedSteppingStoneV1` (one-way receipt packets).
pub const INVERTED_STEPPING_STONE_SCHEMA_V1: &str = "nohumanlab.eureka.stepping_stone.v1";
/// Domain-separated SHA-256 tag for `InvertedSteppingStoneV1`.
pub const INVERTED_STEPPING_STONE_DOMAIN_V1: &[u8] = b"NOHUMANLAB-EUREKA-STEPPING-STONE-V1\0";

/// Canonical schema ID for `WeightTurnstileCertV1`.
pub const WEIGHT_TURNSTILE_CERT_SCHEMA_V1: &str = "nohumanlab.eureka.weight_turnstile_cert.v1";
/// Domain-separated SHA-256 tag for `WeightTurnstileCertV1`.
pub const WEIGHT_TURNSTILE_CERT_DOMAIN_V1: &[u8] = b"NOHUMANLAB-EUREKA-WEIGHT-TURNSTILE-V1\0";

/// Relative one-way `0444` dropbox directory for `cs-eureka` discovery receipts.
pub const EUREKA_RECEIPT_DROPBOX_REL: &str = "memory/eureka_receipts";

/// Immutable read-only POSIX file mode enforced on all dropbox packets (`0o444`).
pub const TENET_DROPBOX_FILE_MODE: u32 = 0o444;

/// Maximum byte length for normalized receipt/packet identifiers.
pub const MAX_PINCER_TOKEN_BYTES: usize = 256;

/// Supported receipt envelope schema variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TenetPacketKind {
    PincerConstraintV1,
    InvertedSteppingStoneV1,
    WeightTurnstileCertV1,
}

impl TenetPacketKind {
    /// Returns the canonical schema identifier string for this packet kind.
    #[must_use]
    pub const fn schema_id(self) -> &'static str {
        match self {
            Self::PincerConstraintV1 => PINCER_CONSTRAINT_SCHEMA_V1,
            Self::InvertedSteppingStoneV1 => INVERTED_STEPPING_STONE_SCHEMA_V1,
            Self::WeightTurnstileCertV1 => WEIGHT_TURNSTILE_CERT_SCHEMA_V1,
        }
    }

    /// Returns the canonical SHA-256 domain separation tag for this packet kind.
    #[must_use]
    pub const fn domain_tag(self) -> &'static [u8] {
        match self {
            Self::PincerConstraintV1 => PINCER_CONSTRAINT_DOMAIN_V1,
            Self::InvertedSteppingStoneV1 => INVERTED_STEPPING_STONE_DOMAIN_V1,
            Self::WeightTurnstileCertV1 => WEIGHT_TURNSTILE_CERT_DOMAIN_V1,
        }
    }
}

const UNKNOWN_SCHEMA_PREVIEW_CAP: usize = 48;

/// Typed validation error returned by zero-dependency receipt envelope guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenetContractError {
    UnknownSchema {
        preview_ascii: [u8; UNKNOWN_SCHEMA_PREVIEW_CAP],
        preview_len: u8,
        actual_len: usize,
    },
    PayloadTooLarge {
        actual_bytes: u64,
        max_bytes: u64,
    },
    AutoDeployForbidden,
    FirewallMarkerBlocked {
        marker: &'static str,
    },
    UnsafeRelativePath {
        reason: &'static str,
    },
    TurnstileThresholdViolated {
        reason: &'static str,
    },
    UnexpectedPacketKind {
        expected: TenetPacketKind,
        actual: TenetPacketKind,
    },
}

impl fmt::Display for TenetContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSchema {
                preview_ascii,
                preview_len,
                actual_len,
            } => {
                let len = (*preview_len as usize).min(UNKNOWN_SCHEMA_PREVIEW_CAP);
                let preview = std::str::from_utf8(&preview_ascii[..len]).unwrap_or("?");
                let ellipsis = if *actual_len > len { "..." } else { "" };
                write!(
                    f,
                    "unknown receipt contract schema \"{preview}{ellipsis}\" (len={actual_len})"
                )
            }
            Self::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "receipt packet payload {actual_bytes} bytes exceeds cap {max_bytes} bytes"
            ),
            Self::AutoDeployForbidden => {
                write!(f, "receipt contract requires `auto_deploy == false`")
            }
            Self::FirewallMarkerBlocked { marker } => {
                write!(f, "privacy firewall blocked marker `{marker}`")
            }
            Self::UnsafeRelativePath { reason } => {
                write!(f, "unsafe relative receipt path: {reason}")
            }
            Self::TurnstileThresholdViolated { reason } => {
                write!(f, "threshold violated: {reason}")
            }
            Self::UnexpectedPacketKind { expected, actual } => {
                write!(
                    f,
                    "unexpected receipt packet kind {:?}; expected {:?}",
                    actual.schema_id(),
                    expected.schema_id()
                )
            }
        }
    }
}

impl std::error::Error for TenetContractError {}

/// Returns `true` strictly for 64 lowercase hexadecimal SHA-256 characters (`[0-9a-f]{64}`).
#[must_use]
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn build_stack_schema_preview(raw: &str) -> ([u8; UNKNOWN_SCHEMA_PREVIEW_CAP], u8) {
    let mut buf = [0_u8; UNKNOWN_SCHEMA_PREVIEW_CAP];
    let mut written = 0usize;
    for &b in raw.as_bytes().iter().take(UNKNOWN_SCHEMA_PREVIEW_CAP) {
        buf[written] = if b.is_ascii_graphic() && b != b'"' && b != b'`' && b != b'\\' {
            b
        } else {
            b'?'
        };
        written += 1;
    }
    #[allow(clippy::cast_possible_truncation)]
    (buf, written as u8)
}

/// Validates a receipt schema identifier against the 3 canonical envelope schemas.
pub fn validate_tenet_schema_id(schema: &str) -> Result<TenetPacketKind, TenetContractError> {
    match schema {
        PINCER_CONSTRAINT_SCHEMA_V1 => Ok(TenetPacketKind::PincerConstraintV1),
        INVERTED_STEPPING_STONE_SCHEMA_V1 => Ok(TenetPacketKind::InvertedSteppingStoneV1),
        WEIGHT_TURNSTILE_CERT_SCHEMA_V1 => Ok(TenetPacketKind::WeightTurnstileCertV1),
        other => {
            let (preview_ascii, preview_len) = build_stack_schema_preview(other);
            Err(TenetContractError::UnknownSchema {
                preview_ascii,
                preview_len,
                actual_len: other.len(),
            })
        }
    }
}

/// Scans arbitrary text or paths for `FORBIDDEN_PATH_MARKERS` and
/// `FORBIDDEN_SECRET_TEXT_MARKERS` in one zero-allocation linear pass.
#[must_use]
pub fn find_forbidden_text_or_path_marker(text: &str) -> Option<&'static str> {
    if text.len() as u64 > MAX_RECEIPT_BYTES {
        return Some("payload_exceeds_max_receipt_bytes");
    }
    let bytes = text.as_bytes();
    if let Some(prefix_or_pem) = scan_bytes_prefix_or_pem_marker(bytes) {
        return Some(prefix_or_pem);
    }

    for seg in bytes.split(|&b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-')) {
        if let Some(marker) = scan_segment_forbidden_marker(seg) {
            return Some(marker);
        }
    }

    None
}

/// Validates that a relative dropbox path is non-empty, free of traversal/NUL/backslashes,
/// non-absolute, and clean of privacy firewall markers.
pub fn validate_safe_relative_path(rel: &str) -> Result<(), TenetContractError> {
    if rel.is_empty() || rel.trim().is_empty() {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "empty relative path",
        });
    }
    if rel.bytes().any(|b| b == 0) {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "NUL byte forbidden",
        });
    }
    if rel.contains('\\') {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "backslash forbidden",
        });
    }
    if rel.starts_with('/') {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "leading slash forbidden",
        });
    }
    if rel.contains(':') {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "colon/drive prefix forbidden",
        });
    }
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "dot, empty, or parent-traversal segment forbidden",
        });
    }
    if Path::new(rel).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir
        )
    }) {
        return Err(TenetContractError::UnsafeRelativePath {
            reason: "unsafe path component forbidden",
        });
    }
    if let Some(marker) = find_forbidden_text_or_path_marker(rel) {
        return Err(TenetContractError::FirewallMarkerBlocked { marker });
    }
    Ok(())
}

/// Evaluates structural, size, `auto_deploy`, privacy firewall, and relative path invariants
/// for a receipt envelope.
pub fn validate_tenet_envelope_guards(
    schema: &str,
    payload_bytes: u64,
    auto_deploy: bool,
    text_to_scan: &str,
    rel_path_opt: Option<&str>,
) -> Result<TenetPacketKind, TenetContractError> {
    let kind = validate_tenet_schema_id(schema)?;
    if payload_bytes > MAX_RECEIPT_BYTES {
        return Err(TenetContractError::PayloadTooLarge {
            actual_bytes: payload_bytes,
            max_bytes: MAX_RECEIPT_BYTES,
        });
    }
    if auto_deploy {
        return Err(TenetContractError::AutoDeployForbidden);
    }
    if let Some(marker) = find_forbidden_text_or_path_marker(text_to_scan) {
        return Err(TenetContractError::FirewallMarkerBlocked { marker });
    }
    if let Some(rel_path) = rel_path_opt {
        validate_safe_relative_path(rel_path)?;
    }
    Ok(kind)
}
