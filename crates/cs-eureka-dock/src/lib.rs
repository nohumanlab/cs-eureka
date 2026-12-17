#![forbid(unsafe_code)]

//! Pure-Rust Track 2 3D Docking Scheduler & Calibration Gate Verifier.
//!
//! Enforces strict safety invariants (`#![forbid(unsafe_code)]`, zero `.unwrap()`, zero `tokio`),
//! `<= 10 GiB` workspace / `>= 50 GiB` free disk pre-flight, `C491A` PDB blocking,
//! remote upload blocking (`search.foldseek.com`), `8xP100` (`sm_60`) NUMA-pinned
//! orchestration, deterministic DLG parsing, and fail-closed `eureka.db` sealing.

pub mod dlg_parser;
pub mod gates;
pub mod ledger;
pub mod policy;
pub mod scheduler;
mod subprocess;
