//! SQLite schema DDL and immutability genesis hashes for `eureka.db`.

pub(crate) const GENESIS_PROTOCOL: &str =
    "e000e000e000e000e000e000e000e000e000e000e000e000e000e000e000e000";
pub(crate) const GENESIS_MANIFEST: &str =
    "e111e111e111e111e111e111e111e111e111e111e111e111e111e111e111e111";
pub(crate) const GENESIS_EVAL: &str =
    "e222e222e222e222e222e222e222e222e222e222e222e222e222e222e222e222";
pub(crate) const GENESIS_NOVELTY: &str =
    "e333e333e333e333e333e333e333e333e333e333e333e333e333e333e333e333";
pub const GENESIS_VERDICT: &str =
    "e444e444e444e444e444e444e444e444e444e444e444e444e444e444e444e444";
pub(crate) const GENESIS_CERT: &str =
    "e555e555e555e555e555e555e555e555e555e555e555e555e555e555e555e555";
pub const GENESIS_WEAVE: &str = "e666e666e666e666e666e666e666e666e666e666e666e666e666e666e666e666";

pub(crate) const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS protocol_registrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol_id TEXT NOT NULL UNIQUE,
    track TEXT NOT NULL,
    t_cut TEXT NOT NULL,
    protocol_sha256 TEXT NOT NULL,
    run_contract_sha256 TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS snapshot_manifests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    manifest_id TEXT NOT NULL UNIQUE,
    protocol_id TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    entry_count INTEGER NOT NULL,
    science_skills_commit TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS evaluations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    eval_id TEXT NOT NULL UNIQUE,
    protocol_id TEXT NOT NULL,
    modality_scope TEXT NOT NULL,
    results_sha256 TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS novelty_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL UNIQUE,
    protocol_id TEXT NOT NULL,
    pair_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verdict_id TEXT NOT NULL UNIQUE,
    protocol_id TEXT NOT NULL,
    pair_id TEXT NOT NULL,
    modality_scope TEXT NOT NULL,
    novelty_verdict TEXT NOT NULL,
    q_bh_fdr REAL NOT NULL,
    dossier_sha256 TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS causal_weave_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    weave_id TEXT NOT NULL UNIQUE,
    causal_parent_owner TEXT NOT NULL,
    causal_parent_hash TEXT NOT NULL,
    source_meta_blob TEXT NOT NULL,
    source_meta_digest TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS calibration_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_id TEXT NOT NULL UNIQUE,
    protocol_id TEXT NOT NULL,
    track TEXT NOT NULL,
    modality_scope TEXT NOT NULL,
    t_cut TEXT NOT NULL,
    verdict TEXT NOT NULL,
    cert_sha256 TEXT NOT NULL,
    results_sha256 TEXT NOT NULL,
    cert_json TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE
);
";

pub(crate) const IMMUTABLE_TABLES: &[(&str, &str)] = &[
    ("protocol_registrations", GENESIS_PROTOCOL),
    ("snapshot_manifests", GENESIS_MANIFEST),
    ("evaluations", GENESIS_EVAL),
    ("novelty_audits", GENESIS_NOVELTY),
    ("verdicts", GENESIS_VERDICT),
    ("causal_weave_links", GENESIS_WEAVE),
    ("calibration_certs", GENESIS_CERT),
];
