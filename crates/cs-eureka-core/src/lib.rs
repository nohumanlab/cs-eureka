#![forbid(unsafe_code)]

//! Anti-False-Discovery Scientific Harness Core.
//!
//! Pure-Rust 5-Gate discovery engine:
//! - `schema` & `endpoints`: SSOT constants, error/exit codes, endpoint policies, DLP redaction
//! - `gate0_biosecurity`: fail-closed allowlist, denylist `.rodata` + `build.rs` SHA-256 verification
//! - `gate1_snapshot`: atomic content-addressed store, `IdCrosswalkV1`, 7 empirical `p1` fixes, `0600` key broker
//! - `gate2_ledger`: hash-chained immutable `eureka.db`, provenance links, `?mode=ro` & `ExitCode 5` tamper verification
//! - `gate3_stats`: 4-axis blinded scorer, Coupled Bipartite Null, exact BH-FDR, hard `ExitCode 4` cert lock
//! - `gate4_novelty`: 5-source dual-timestamp novelty gate & zero-hype dossier exporter

pub mod cli_helpers;
pub mod endpoints;
pub mod gate0_biosecurity;
pub mod gate1_snapshot;
pub mod gate2_ledger;
pub mod gate3_stats;
pub mod gate4_novelty;
pub mod schema;
pub mod tenet_dropbox;
