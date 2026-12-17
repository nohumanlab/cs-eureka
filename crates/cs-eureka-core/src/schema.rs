//! Single-Source-of-Truth (`SSOT`) constants, domain types, exit codes, and DLP redaction
//! for `CS-Eureka`.

use std::fmt;

use cs_eureka_policy::run_contract::RunContractV1;
use cs_eureka_policy::tenet::find_forbidden_text_or_path_marker;
pub use cs_eureka_policy::{
    FORBIDDEN_DIR_PREFIXES, FORBIDDEN_PATH_MARKERS, FORBIDDEN_SECRET_TEXT_MARKERS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const _: () = assert!(cs_eureka_policy::MAX_RECEIPT_BYTES <= usize::MAX as u64);

/// Maximum input payload or specification file size accepted (`1 MiB`, unified via `cs-eureka-policy`).
#[allow(clippy::cast_possible_truncation)]
pub const MAX_INPUT_BYTES: usize = cs_eureka_policy::MAX_RECEIPT_BYTES as usize;
/// Maximum identifier length in Unicode scalar characters (`256`).
pub const MAX_IDENT_CHARS: usize = 256;
/// Maximum single cached snapshot blob size (`32 MiB`).
pub const MAX_SNAPSHOT_BYTES: usize = 33_554_432;
/// HTTP request timeout ceiling (`30s`).
pub const HTTP_REQUEST_TIMEOUT_SECS: u64 = 30;
/// Sandboxed `uv` bridge subprocess hard timeout (`45s`, strictly > inner & HTTP timeouts).
pub const UV_SUBPROCESS_TIMEOUT_SECS: u64 = 45;
/// Inner Python `science_skills_bridge.py` timeout (`40s`, strictly < Rust outer timeout).
pub const BRIDGE_INNER_TIMEOUT_SECS: u64 = UV_SUBPROCESS_TIMEOUT_SECS - 5;
/// Default max candidate limit for discovery sweeps.
pub const DEFAULT_MAX_CANDIDATES: usize = 500;
/// Minimum allowed `--max-candidates` value.
pub const MIN_MAX_CANDIDATES: usize = 1;
/// Maximum allowed `--max-candidates` value.
pub const MAX_CANDIDATES_LIMIT: usize = 10_000;
/// Maximum redacted diagnostic error length in chars.
pub const MAX_ERROR_CHARS: usize = 512;
/// Maximum rows verified per ledger table during chain integrity verification.
pub const MAX_LEDGER_VERIFY_ROWS: usize = 1_000_000;

/// Canonical pinned SHA-256 digest of `assets/biosecurity_denylist.v1.toml`.
pub const BIOSECURITY_DENYLIST_SHA256: &str =
    "57fffca4a5d5717b72b640854c96aa2264507f835411a97e2dbc45cecc1c48c1";
/// Canonical schema tag for the Gate 0 biosecurity denylist.
pub const BIOSECURITY_DENYLIST_SCHEMA: &str = "cs-eureka-biosec-deny/v1";
/// Canonical schema tag for provenance rows in `causal_weave_links`.
pub const WEAVE_SCHEMA_V2: &str = "eureka-provenance/v2";
/// Replacement marker used by `redact_error_text` for sensitive paths/tokens.
pub const REDACTED_FIREWALL_MARKER: &str = "[REDACTED_FIREWALL_MARKER]";

/// Re-export canonical restricted-path markers from `cs-eureka-policy`.
pub use cs_eureka_policy::FORBIDDEN_PATH_MARKERS as FORBIDDEN_SYSTEM_DBS;

/// `CS-Eureka`-specific blocked SQLite stores beyond `cs-eureka-policy::FORBIDDEN_PATH_MARKERS`.
pub const EUREKA_EXTRA_FORBIDDEN_DBS: &[&str] = &["restricted_external.db"];

/// `CS-Eureka`-specific credential and science API key markers enforced alongside
/// `cs-eureka-policy` (`FORBIDDEN_PATH_MARKERS`, `FORBIDDEN_SECRET_TEXT_MARKERS`,
/// `FORBIDDEN_DIR_PREFIXES`).
pub const FIREWALL_MARKERS: &[&str] = &[
    "/etc/kubernetes/secrets",
    "ncbi_api_key",
    "openalex_api_key",
    "openfda_api_key",
    "fda_api_key",
    "alphagenome_api_key",
    "semantic_scholar_api_key",
];

/// Allowlisted scientific discovery tracks (`Gate 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiscoveryTrack {
    DrugRepurposingRareDisease,
    DarkProteomeBenignEnzyme,
    GeneticVusNonCoding,
    FormalMathAlgorithm,
}

impl DiscoveryTrack {
    /// Parses canonical enum names or CLI slug aliases; fails closed (`None`) on unknown tracks.
    #[must_use]
    pub fn parse_allowlisted(raw: &str) -> Option<Self> {
        match raw.trim() {
            "DrugRepurposingRareDisease" | "drug_repurposing_rare_disease" | "track1" => {
                Some(Self::DrugRepurposingRareDisease)
            }
            "DarkProteomeBenignEnzyme" | "dark_proteome_benign_enzyme" | "track2" => {
                Some(Self::DarkProteomeBenignEnzyme)
            }
            "GeneticVusNonCoding" | "genetic_vus_non_coding" | "track3" => {
                Some(Self::GeneticVusNonCoding)
            }
            "FormalMathAlgorithm" | "formal_math_algorithm" | "track4" => {
                Some(Self::FormalMathAlgorithm)
            }
            _ => None,
        }
    }

    /// Canonical string representation used in `eureka.db` and certificates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DrugRepurposingRareDisease => "DrugRepurposingRareDisease",
            Self::DarkProteomeBenignEnzyme => "DarkProteomeBenignEnzyme",
            Self::GeneticVusNonCoding => "GeneticVusNonCoding",
            Self::FormalMathAlgorithm => "FormalMathAlgorithm",
        }
    }
}

impl fmt::Display for DiscoveryTrack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Objective pre-scoring modality scope for Track 1 calibration & sweep gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModalityScope {
    FullUnfiltered,
    Track1AKnownTargetPathway,
    Track1BOffTargetDocking,
}

impl ModalityScope {
    /// Parses modality scope from CLI or JSON identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "FullUnfiltered" | "full" | "full_unfiltered" => Some(Self::FullUnfiltered),
            "Track1AKnownTargetPathway" | "track1a" | "track_1a" => {
                Some(Self::Track1AKnownTargetPathway)
            }
            "Track1BOffTargetDocking" | "track1b" | "track_1b" => {
                Some(Self::Track1BOffTargetDocking)
            }
            _ => None,
        }
    }

    /// Canonical string representation stored in `calibration_certs`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullUnfiltered => "FullUnfiltered",
            Self::Track1AKnownTargetPathway => "Track1AKnownTargetPathway",
            Self::Track1BOffTargetDocking => "Track1BOffTargetDocking",
        }
    }
}

impl fmt::Display for ModalityScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strict 5-way novelty classification (`Gate 4`, separating in-silico from Lean 4 proofs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NoveltyVerdict {
    KnownPublished,
    ActiveClinicalTrial,
    PreprintClaimed,
    CandidateNovelInSilico,
    FormallyProvenLean4,
}

impl NoveltyVerdict {
    /// Canonical variant label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KnownPublished => "KnownPublished",
            Self::ActiveClinicalTrial => "ActiveClinicalTrial",
            Self::PreprintClaimed => "PreprintClaimed",
            Self::CandidateNovelInSilico => "CandidateNovelInSilico",
            Self::FormallyProvenLean4 => "FormallyProvenLean4",
        }
    }
}

impl fmt::Display for NoveltyVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EurekaExitCode {
    Ok = 0,
    MalformedPayload = 2,
    ConfigOrReplica = 3,
    GateBlocked = 4,
    ChainTamper = 5,
    BiosecurityPolicyRejected = 6,
    BiosecurityDenylistTamper = 7,
}

impl EurekaExitCode {
    /// Numeric POSIX exit status.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Remediation hint for CLI diagnostics.
    #[must_use]
    pub const fn remediation(self) -> &'static str {
        match self {
            Self::Ok => "Completed cleanly",
            Self::MalformedPayload => "Check payload size bounds & UTF-8",
            Self::ConfigOrReplica => "Pass ?mode=ro or 0600 broker key",
            Self::GateBlocked => "Run p1 backtest or request explicit human approval",
            Self::ChainTamper => "Restore ledger from verified SHA256SUMS backup",
            Self::BiosecurityPolicyRejected => "Allowlisted DiscoveryTrack required",
            Self::BiosecurityDenylistTamper => {
                "Verify signed denylist asset SHA256 & rebuild cs-eureka"
            }
        }
    }
}

/// Structured fail-closed error type (`thiserror`, zero `.unwrap()`).
#[derive(Debug, Error)]
pub enum EurekaError {
    #[error("malformed_payload: {0}")]
    MalformedPayload(Box<str>),
    #[error("config_or_replica: {0}")]
    ConfigOrReplica(Box<str>),
    #[error("gate_blocked: {0}")]
    GateBlocked(Box<str>),
    #[error("chain_tamper: {0}")]
    ChainTamper(Box<str>),
    #[error("biosecurity_rejected: {0}")]
    BiosecurityPolicyRejected(Box<str>),
    #[error("biosecurity_denylist_tamper: {0}")]
    BiosecurityDenylistTamper(Box<str>),
}

impl EurekaError {
    /// Maps the error to its canonical `EurekaExitCode`.
    #[must_use]
    pub const fn exit_code(&self) -> EurekaExitCode {
        match self {
            Self::MalformedPayload(_) => EurekaExitCode::MalformedPayload,
            Self::ConfigOrReplica(_) => EurekaExitCode::ConfigOrReplica,
            Self::GateBlocked(_) => EurekaExitCode::GateBlocked,
            Self::ChainTamper(_) => EurekaExitCode::ChainTamper,
            Self::BiosecurityPolicyRejected(_) => EurekaExitCode::BiosecurityPolicyRejected,
            Self::BiosecurityDenylistTamper(_) => EurekaExitCode::BiosecurityDenylistTamper,
        }
    }

    /// Returns a redacted, length-bounded diagnostic string safe for stderr or JSON.
    #[must_use]
    pub fn redacted_message(&self) -> Box<str> {
        redact_error_text(&self.to_string())
    }
}

/// Converts a small count (`<= 2^52`) to `f64` cleanly in one SSOT helper.
#[allow(clippy::cast_precision_loss)]
#[must_use]
pub const fn count_to_f64(n: usize) -> f64 {
    n as f64
}

/// Validates and computes canonical SHA-256 of a `RunContractV1` JSON payload.
pub fn seal_run_contract_json(raw_json: &str) -> Result<Box<str>, EurekaError> {
    if raw_json.len() > MAX_INPUT_BYTES || raw_json.contains('\0') {
        return Err(EurekaError::MalformedPayload(
            "RunContractV1 exceeds MAX_INPUT_BYTES or contains NUL byte".into(),
        ));
    }
    if let Some(marker) = scan_firewall_markers(raw_json) {
        return Err(EurekaError::MalformedPayload(
            format!("RunContractV1 contains forbidden firewall marker: {marker}").into_boxed_str(),
        ));
    }
    let contract: RunContractV1 = serde_json::from_str(raw_json).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid RunContractV1 JSON: {err}").into_boxed_str())
    })?;
    cs_eureka_policy::run_contract::validate(&contract).map_err(|reason| {
        EurekaError::MalformedPayload(
            format!("invalid RunContractV1 semantics: {reason:?}").into_boxed_str(),
        )
    })?;
    if contract.schema.contains('\0')
        || contract.finish.command.contains('\0')
        || contract.finish.verifier_sha256_hex.contains('\0')
    {
        return Err(EurekaError::MalformedPayload(
            "RunContractV1 decoded field contains forbidden NUL byte".into(),
        ));
    }
    let canonical = serde_json::to_vec(&contract).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("RunContractV1 serialize failed: {err}").into_boxed_str(),
        )
    })?;
    let canonical_str = std::str::from_utf8(&canonical).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("RunContractV1 canonical UTF-8 failed: {err}").into_boxed_str(),
        )
    })?;
    if let Some(marker) = scan_firewall_markers(&contract.finish.command)
        .or_else(|| scan_firewall_markers(canonical_str))
    {
        return Err(EurekaError::MalformedPayload(
            format!("RunContractV1 decoded field contains forbidden firewall marker: {marker}")
                .into_boxed_str(),
        ));
    }
    Ok(sha256_hex(&canonical))
}

/// Computes lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> Box<str> {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.into_boxed_str()
}

fn scan_ssot_markers_unbounded(raw: &str) -> Option<&'static str> {
    if raw.len() <= MAX_INPUT_BYTES {
        return find_forbidden_text_or_path_marker(raw);
    }
    let bytes = raw.as_bytes();
    if let Some(marker) = cs_eureka_policy::scan_bytes_prefix_or_pem_marker(bytes) {
        return Some(marker);
    }
    bytes
        .split(|&b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-'))
        .find_map(cs_eureka_policy::scan_segment_forbidden_marker)
}

/// Scans `raw` for forbidden credential, `.env`, or API key markers (`cs-eureka-policy` + `cs-eureka` additive markers).
#[must_use]
pub fn scan_firewall_markers(raw: &str) -> Option<&'static str> {
    if let Some(marker) = scan_ssot_markers_unbounded(raw) {
        return Some(marker);
    }
    let lower = raw.to_ascii_lowercase();
    for &marker in EUREKA_EXTRA_FORBIDDEN_DBS
        .iter()
        .chain(FIREWALL_MARKERS.iter())
    {
        if lower.contains(marker) {
            return Some(marker);
        }
    }
    if lower.contains("bearer ") || lower.contains("sk-ant-") || lower.contains("ghp_") {
        return Some("secret_token_or_dotenv");
    }
    None
}

/// Scrubs secret/firewall markers, control chars, and truncates safely to `<= MAX_ERROR_CHARS`.
#[must_use]
pub fn redact_error_text(raw: &str) -> Box<str> {
    let mut scrubbed = raw.replace(['\r', '\n', '\0'], " ");
    for marker in FORBIDDEN_DIR_PREFIXES
        .iter()
        .chain(FORBIDDEN_PATH_MARKERS.iter())
        .chain(FORBIDDEN_SECRET_TEXT_MARKERS.iter())
        .chain(EUREKA_EXTRA_FORBIDDEN_DBS.iter())
        .chain(FIREWALL_MARKERS.iter())
        .chain(["sk-ant-", "ghp_", "Bearer "].iter())
    {
        scrubbed = replace_ascii_case_insensitive(&scrubbed, marker, REDACTED_FIREWALL_MARKER);
    }
    if scrubbed.chars().count() <= MAX_ERROR_CHARS {
        return scrubbed.into_boxed_str();
    }
    let keep = MAX_ERROR_CHARS.saturating_sub(3);
    let mut out = String::with_capacity(MAX_ERROR_CHARS);
    for ch in scrubbed.chars().take(keep) {
        out.push(ch);
    }
    out.push_str("...");
    out.into_boxed_str()
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_owned();
    }
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_ndl = needle.to_ascii_lowercase();
    if lower_hay.len() != haystack.len() {
        return haystack.replace(needle, replacement);
    }
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0;
    while let Some(pos) = lower_hay[cursor..].find(&lower_ndl) {
        let abs = cursor + pos;
        out.push_str(&haystack[cursor..abs]);
        out.push_str(replacement);
        cursor = abs + lower_ndl.len();
    }
    out.push_str(&haystack[cursor..]);
    out
}

/// Returns the number of days in `(year, month)` under the proleptic Gregorian calendar (`None` if invalid month).
#[must_use]
pub const fn max_day_in_month(year: u32, month: u32) -> Option<u32> {
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap { 29 } else { 28 }),
        _ => None,
    }
}

/// Parses and validates an ISO-8601 `YYYY-MM-DD` date prefix (optionally followed by `T`/` ` time).
#[must_use]
pub fn parse_ymd_prefix(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if bytes.len() > 10 && !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    let ymd = &trimmed[..10];
    if !ymd[0..4].bytes().all(|b| b.is_ascii_digit())
        || !ymd[5..7].bytes().all(|b| b.is_ascii_digit())
        || !ymd[8..10].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year: u32 = ymd[0..4].parse().ok()?;
    let month: u32 = ymd[5..7].parse().ok()?;
    let day: u32 = ymd[8..10].parse().ok()?;
    let max_day = max_day_in_month(year, month)?;
    if (1..=max_day).contains(&day) {
        Some(ymd)
    } else {
        None
    }
}

/// Conservatively parses `YYYY-MM-DD[T...]`, `YYYY-MM`, or `YYYY` to an upper-bound `YYYY-MM-DD`.
#[must_use]
pub fn parse_conservative_ymd_upper_bound(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(ymd) = parse_ymd_prefix(trimmed) {
        return Some(ymd.to_owned());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 7
        && bytes[4] == b'-'
        && trimmed[0..4].bytes().all(|b| b.is_ascii_digit())
        && trimmed[5..7].bytes().all(|b| b.is_ascii_digit())
    {
        let year: u32 = trimmed[0..4].parse().ok()?;
        let month: u32 = trimmed[5..7].parse().ok()?;
        let max_day = max_day_in_month(year, month)?;
        return Some(format!("{year:04}-{month:02}-{max_day:02}"));
    }
    if bytes.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let year: u32 = trimmed.parse().ok()?;
        if (1800..=9999).contains(&year) {
            return Some(format!("{year:04}-12-31"));
        }
    }
    None
}

/// Returns `true` when a year-only timestamp (`YYYY-12-31` upper bound) is `<= t_cut_date_prefix`.
#[must_use]
pub fn is_year_upper_bound_pre_tcut(year: i32, t_cut_date_prefix: &str) -> bool {
    if !(1800..=9999).contains(&year) {
        return false;
    }
    let Some(cut_year) = t_cut_date_prefix
        .get(..4)
        .and_then(|s| s.parse::<i32>().ok())
    else {
        return false;
    };
    year < cut_year || (year == cut_year && t_cut_date_prefix.ends_with("-12-31"))
}

fn parse_month_name(tok: &str) -> Option<u32> {
    let lo = tok.trim().to_ascii_lowercase();
    if !lo.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    match lo.as_str() {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

/// Conservatively parses `PubMed` `pubdate` (`"YYYY"`, `"YYYY Mon"`, `"YYYY Mon DD"`) or ISO to `YYYY-MM-DD`.
#[must_use]
pub fn parse_pubmed_ymd(pubdate: Option<&str>) -> Option<String> {
    let raw = pubdate?.trim();
    if let Some(iso) = parse_conservative_ymd_upper_bound(raw) {
        return Some(iso);
    }
    let mut parts = raw.split_whitespace();
    let year_str = parts.next()?;
    if year_str.len() != 4 || !year_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: u32 = year_str.parse().ok()?;
    if !(1800..=9999).contains(&year) {
        return None;
    }
    let Some(mon_tok) = parts.next() else {
        return Some(format!("{year:04}-12-31"));
    };
    let month = parse_month_name(mon_tok)?;
    let max_d = max_day_in_month(year, month)?;
    let day = match parts.next() {
        None => max_d,
        Some(day_tok) => {
            if !day_tok.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let d: u32 = day_tok.parse().ok()?;
            if !(1..=max_d).contains(&d) {
                return None;
            }
            d
        }
    };
    if parts.next().is_some() {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

/// Validates a `t_cut` string fail-closed (`ExitCode 2`), returning its `YYYY-MM-DD` prefix.
pub fn validate_t_cut_prefix(raw: &str) -> Result<&str, EurekaError> {
    parse_ymd_prefix(raw).ok_or_else(|| {
        EurekaError::MalformedPayload(
            format!("invalid t_cut date `{raw}`; expected YYYY-MM-DD[T...]").into_boxed_str(),
        )
    })
}

/// Validates `t_cut` against `expected_year` fail-closed (`ExitCode 2`).
pub fn validate_t_cut_with_year(raw: &str, expected_year: i32) -> Result<&str, EurekaError> {
    let ymd = validate_t_cut_prefix(raw)?;
    let parsed_year: i32 = ymd[..4].parse().map_err(|_| {
        EurekaError::MalformedPayload(format!("invalid t_cut year `{ymd}`").into_boxed_str())
    })?;
    if parsed_year != expected_year {
        return Err(EurekaError::MalformedPayload(
            format!("t_cut `{ymd}` year {parsed_year} != t_cut_year {expected_year}")
                .into_boxed_str(),
        ));
    }
    Ok(ymd)
}
