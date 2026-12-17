//! Read-only replica & SHA-256 chain verifier for `eureka.db` (`?mode=ro`, `ExitCode 5`).

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::gate2_ledger::compute_row_hash;
use crate::gate2_ledger::schema_sql::{
    GENESIS_CERT, GENESIS_EVAL, GENESIS_MANIFEST, GENESIS_NOVELTY, GENESIS_PROTOCOL,
    GENESIS_VERDICT, GENESIS_WEAVE, IMMUTABLE_TABLES,
};
use crate::gate2_ledger::validate_ledger_target;
use crate::schema::{DiscoveryTrack, EurekaError, MAX_LEDGER_VERIFY_ROWS, ModalityScope};

/// Read-only verdict & causal-weave record extracted for dropbox receipt export.
#[derive(Debug, Clone, PartialEq)]
pub struct VerdictReceiptSource {
    pub protocol_id: Box<str>,
    pub track: DiscoveryTrack,
    pub modality_scope: ModalityScope,
    pub t_cut: Box<str>,
    pub verdict_id: Box<str>,
    pub pair_id: Box<str>,
    pub novelty_verdict: Box<str>,
    pub q_bh_fdr: f64,
    pub dossier_sha256: Box<str>,
    pub created_utc: Box<str>,
    pub ledger_record_hash: Box<str>,
    pub weave_record_hash: Option<Box<str>>,
}

/// Verification & status summary emitted by `verify_ledger` and `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerStatusReport {
    pub schema: Box<str>,
    pub db_path: Box<str>,
    pub chain_verified: bool,
    pub trigger_count: usize,
    pub table_counts: BTreeMap<Box<str>, usize>,
    pub latest_protocol_id: Option<Box<str>>,
    pub latest_calibration_verdict: Option<Box<str>>,
}

/// Read-only ledger handle (`?mode=ro` + `PRAGMA query_only = ON`).
pub struct EurekaLedgerReader {
    conn: Connection,
    display_path: Box<str>,
}

const VERIFY_SPECS: &[(&str, &str, &[&str])] = &[
    (
        "protocol_registrations",
        GENESIS_PROTOCOL,
        &[
            "protocol_id",
            "track",
            "t_cut",
            "protocol_sha256",
            "run_contract_sha256",
            "spec_json",
            "created_utc",
        ],
    ),
    (
        "snapshot_manifests",
        GENESIS_MANIFEST,
        &[
            "manifest_id",
            "protocol_id",
            "manifest_sha256",
            "CAST(entry_count AS TEXT)",
            "science_skills_commit",
            "created_utc",
        ],
    ),
    (
        "evaluations",
        GENESIS_EVAL,
        &[
            "eval_id",
            "protocol_id",
            "modality_scope",
            "results_sha256",
            "summary_json",
            "created_utc",
        ],
    ),
    (
        "novelty_audits",
        GENESIS_NOVELTY,
        &[
            "audit_id",
            "protocol_id",
            "pair_id",
            "verdict",
            "sources_json",
            "created_utc",
        ],
    ),
    (
        "verdicts",
        GENESIS_VERDICT,
        &[
            "verdict_id",
            "protocol_id",
            "pair_id",
            "modality_scope",
            "novelty_verdict",
            "printf('%.12f', q_bh_fdr)",
            "dossier_sha256",
            "created_utc",
        ],
    ),
    (
        "causal_weave_links",
        GENESIS_WEAVE,
        &[
            "weave_id",
            "causal_parent_owner",
            "causal_parent_hash",
            "source_meta_blob",
            "source_meta_digest",
            "created_utc",
        ],
    ),
    (
        "calibration_certs",
        GENESIS_CERT,
        &[
            "cert_id",
            "protocol_id",
            "track",
            "modality_scope",
            "t_cut",
            "verdict",
            "cert_sha256",
            "results_sha256",
            "cert_json",
            "created_utc",
        ],
    ),
];

struct RawVerdictRow {
    verdict_id: String,
    protocol_id: String,
    pair_id: String,
    scope_raw: String,
    novelty_verdict: String,
    q_bh_fdr: f64,
    dossier_sha256: String,
    created_utc: String,
    ledger_record_hash: String,
}

impl EurekaLedgerReader {
    /// Opens an existing `eureka.db` strictly read-only (`?mode=ro` + `PRAGMA query_only = ON`).
    pub fn open_readonly(uri_or_path: &str) -> Result<Self, EurekaError> {
        let resolved = validate_ledger_target(uri_or_path)?;
        let meta = match fs::symlink_metadata(&resolved) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("ledger DB does not exist: {}", resolved.display()).into_boxed_str(),
                ));
            }
            Err(err) => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("stat ledger DB failed: {err}").into_boxed_str(),
                ));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(EurekaError::ConfigOrReplica(
                "read-only ledger target must be a regular non-symlink file".into(),
            ));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let uri = if uri_or_path.starts_with("file:") {
            if uri_or_path.contains('?') {
                uri_or_path.to_owned()
            } else {
                format!("{uri_or_path}?mode=ro")
            }
        } else {
            format!("file:{}?mode=ro", resolved.display())
        };
        let conn = Connection::open_with_flags(&uri, flags).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("readonly sqlite open failed: {err}").into_boxed_str(),
            )
        })?;
        conn.busy_timeout(Duration::from_secs(5)).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("readonly busy_timeout failed: {err}").into_boxed_str(),
            )
        })?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("PRAGMA query_only=ON failed: {err}").into_boxed_str(),
                )
            })?;
        Ok(Self {
            conn,
            display_path: resolved.to_string_lossy().into_owned().into_boxed_str(),
        })
    }

    /// Recomputes every row's SHA-256 hash chain and checks triggers under a single read snapshot (`ExitCode 5` on tamper).
    pub fn verify_ledger(&self) -> Result<LedgerStatusReport, EurekaError> {
        with_read_snapshot(&self.conn, || {
            verify_ledger_conn(&self.conn, &self.display_path)
        })
    }

    /// Verifies that `protocol_id` is pre-registered in `eureka.db` with matching `(track, t_cut, sha256)` under a single read snapshot.
    pub fn verify_registered_protocol(
        &self,
        protocol_id: &str,
        track: DiscoveryTrack,
        t_cut: &str,
        protocol_sha256: &str,
    ) -> Result<(), EurekaError> {
        with_verified_read_snapshot(&self.conn, &self.display_path, |conn| {
            check_registered_protocol_conn(
                conn,
                ProtocolRegistrationCheck {
                    protocol_id,
                    track,
                    t_cut,
                    protocol_sha256,
                },
            )
        })
    }

    /// Hard Backtest Calibration Lock (`ExitCode 4` unless a `PASS` cert exists in a verified read snapshot).
    pub fn require_calibration_pass(
        &self,
        track: DiscoveryTrack,
        scope: ModalityScope,
    ) -> Result<Box<str>, EurekaError> {
        with_verified_read_snapshot(&self.conn, &self.display_path, |conn| {
            check_calibration_pass_conn(conn, track, scope)
        })
    }
}

pub(crate) fn verify_ledger_conn(
    conn: &Connection,
    display_path: &str,
) -> Result<LedgerStatusReport, EurekaError> {
    let trigger_count = verify_immutability_triggers_conn(conn)?;
    let mut counts = BTreeMap::new();
    for &(table, genesis, cols) in VERIFY_SPECS {
        let n = verify_table_chain_conn(conn, table, genesis, cols, MAX_LEDGER_VERIFY_ROWS)?;
        counts.insert(table.into(), n);
    }
    let latest_protocol_id = conn
        .query_row(
            "SELECT protocol_id FROM protocol_registrations ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .map(String::into_boxed_str);
    let latest_calibration_verdict = conn
        .query_row(
            "SELECT verdict || ' (' || modality_scope || ')' FROM calibration_certs ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .map(String::into_boxed_str);

    Ok(LedgerStatusReport {
        schema: "cs-eureka/ledger-status/v1".into(),
        db_path: display_path.into(),
        chain_verified: true,
        trigger_count,
        table_counts: counts,
        latest_protocol_id,
        latest_calibration_verdict,
    })
}

fn verify_immutability_triggers_conn(conn: &Connection) -> Result<usize, EurekaError> {
    let mut count = 0_usize;
    for &(table, _) in IMMUTABLE_TABLES {
        for (prefix, event, op) in [
            ("trg_no_upd_", "BEFORE UPDATE", "UPDATE"),
            ("trg_no_del_", "BEFORE DELETE", "DELETE"),
        ] {
            let name = format!("{prefix}{table}");
            let sql_opt: Result<Option<String>, rusqlite::Error> = conn.query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                params![name],
                |r| r.get(0),
            );
            let sql = match sql_opt {
                Ok(Some(s)) => s,
                Ok(None) | Err(rusqlite::Error::QueryReturnedNoRows) => {
                    return Err(EurekaError::ChainTamper(
                        format!("immutability trigger `{name}` missing on {table}")
                            .into_boxed_str(),
                    ));
                }
                Err(err) => {
                    return Err(EurekaError::ChainTamper(
                        format!("trigger audit failed for `{table}`: {err}").into_boxed_str(),
                    ));
                }
            };
            let norm = sql
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_uppercase()
                .replace("IF NOT EXISTS ", "");
            let expected_table = table.to_ascii_uppercase();
            let expected_name = name.to_ascii_uppercase();
            let expected_ddl = format!(
                "CREATE TRIGGER {expected_name} {event} ON {expected_table} BEGIN SELECT RAISE(ABORT, 'IMMUTABLE EUREKA.DB LEDGER: {op} FORBIDDEN'); END"
            );
            if norm.trim_end_matches(';') != expected_ddl {
                return Err(EurekaError::ChainTamper(
                    format!("immutability trigger `{name}` body altered on {table}")
                        .into_boxed_str(),
                ));
            }
            count += 1;
        }
    }
    Ok(count)
}

fn verify_table_chain_conn(
    conn: &Connection,
    table: &str,
    genesis: &str,
    cols: &[&str],
    max_rows: usize,
) -> Result<usize, EurekaError> {
    if max_rows == 0 || max_rows > MAX_LEDGER_VERIFY_ROWS {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "invalid verification row cap ({max_rows}); must be in 1..={MAX_LEDGER_VERIFY_ROWS}"
            )
            .into_boxed_str(),
        ));
    }
    let select_cols = cols.join(", ");
    let sql_limit = i64::try_from(max_rows + 1).map_err(|_| {
        EurekaError::ConfigOrReplica(
            format!("verification row cap overflow ({max_rows})").into_boxed_str(),
        )
    })?;
    let sql = format!(
        "SELECT id, {select_cols}, prev_hash, record_hash FROM {table} ORDER BY id ASC LIMIT ?1"
    );
    let mut stmt = conn.prepare(&sql).map_err(|err| {
        EurekaError::ChainTamper(format!("prepare {table} verify failed: {err}").into_boxed_str())
    })?;
    let mut rows = stmt.query(params![sql_limit]).map_err(|err| {
        EurekaError::ChainTamper(format!("query {table} verify failed: {err}").into_boxed_str())
    })?;
    let mut expected_prev = genesis.to_owned();
    let mut row_count = 0_usize;
    let n_cols = cols.len();
    while let Some(row) = rows.next().map_err(|err| {
        EurekaError::ChainTamper(format!("row step failed in {table}: {err}").into_boxed_str())
    })? {
        if row_count >= max_rows {
            return Err(EurekaError::ConfigOrReplica(
                format!("ledger table `{table}` exceeds verification row cap ({max_rows})")
                    .into_boxed_str(),
            ));
        }
        let row_id: i64 = row.get(0).map_err(|err| {
            EurekaError::ChainTamper(format!("id decode in {table}: {err}").into_boxed_str())
        })?;
        let mut vals = Vec::with_capacity(n_cols);
        for i in 0..n_cols {
            let v: String = row.get(i + 1).map_err(|err| {
                EurekaError::ChainTamper(
                    format!("col {i} decode in {table}: {err}").into_boxed_str(),
                )
            })?;
            vals.push(v);
        }
        let prev_hash: String = row.get(n_cols + 1).map_err(|err| {
            EurekaError::ChainTamper(format!("prev_hash decode in {table}: {err}").into_boxed_str())
        })?;
        let rec_hash: String = row.get(n_cols + 2).map_err(|err| {
            EurekaError::ChainTamper(
                format!("record_hash decode in {table}: {err}").into_boxed_str(),
            )
        })?;
        let prev_ok = if row_count == 0 && table == "causal_weave_links" {
            prev_hash == GENESIS_WEAVE || prev_hash == GENESIS_VERDICT
        } else {
            prev_hash == expected_prev
        };
        if !prev_ok {
            return Err(EurekaError::ChainTamper(
                format!("prev_hash chain break in {table} id={row_id}").into_boxed_str(),
            ));
        }
        let refs: Vec<&str> = vals.iter().map(String::as_str).collect();
        let recomputed = compute_row_hash(table, &prev_hash, &refs);
        if rec_hash != recomputed.as_ref() {
            return Err(EurekaError::ChainTamper(
                format!(
                    "record_hash tamper in {table} id={row_id}: stored={rec_hash} != computed={recomputed}"
                )
                .into_boxed_str(),
            ));
        }
        expected_prev = rec_hash;
        row_count += 1;
    }
    Ok(row_count)
}

/// Expected pre-registered protocol fields for atomic ledger verification.
#[derive(Debug, Clone, Copy)]
pub struct ProtocolRegistrationCheck<'a> {
    pub protocol_id: &'a str,
    pub track: DiscoveryTrack,
    pub t_cut: &'a str,
    pub protocol_sha256: &'a str,
}

pub(crate) fn check_registered_protocol_conn(
    conn: &Connection,
    protocol: ProtocolRegistrationCheck<'_>,
) -> Result<(), EurekaError> {
    let row: Result<(String, String, String), rusqlite::Error> = conn.query_row(
        "SELECT track, t_cut, protocol_sha256 FROM protocol_registrations WHERE protocol_id = ?1",
        params![protocol.protocol_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    );
    match row {
        Ok((reg_track, reg_t_cut, reg_sha)) => {
            if reg_track != protocol.track.as_str()
                || reg_t_cut != protocol.t_cut
                || reg_sha != protocol.protocol_sha256
            {
                return Err(EurekaError::ChainTamper(
                    format!(
                        "post-registration protocol mismatch for `{}` (HARKing blocked)",
                        protocol.protocol_id
                    )
                    .into_boxed_str(),
                ));
            }
            Ok(())
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => Err(EurekaError::GateBlocked(
            format!(
                "protocol_id `{}` is not registered in eureka.db (run `cs-eureka register` first)",
                protocol.protocol_id
            )
            .into_boxed_str(),
        )),
        Err(err) => Err(EurekaError::ConfigOrReplica(
            format!("protocol registration check failed: {err}").into_boxed_str(),
        )),
    }
}

pub(crate) fn check_calibration_pass_conn(
    conn: &Connection,
    track: DiscoveryTrack,
    scope: ModalityScope,
) -> Result<Box<str>, EurekaError> {
    let row: Result<(String, String), rusqlite::Error> = conn.query_row(
        "SELECT cert_id, verdict FROM calibration_certs
         WHERE track = ?1 AND modality_scope = ?2
         ORDER BY id DESC LIMIT 1",
        params![track.as_str(), scope.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    );
    match row {
        Ok((cert_id, verdict)) if verdict == "PASS" => Ok(cert_id.into_boxed_str()),
        Ok((cert_id, verdict)) => Err(EurekaError::GateBlocked(
            format!(
                "calibration cert `{cert_id}` for {}/{} has verdict={verdict} (live sweep/novelty hard-locked)",
                track.as_str(),
                scope.as_str()
            )
            .into_boxed_str(),
        )),
        Err(rusqlite::Error::QueryReturnedNoRows) => Err(EurekaError::GateBlocked(
            format!(
                "missing BacktestCalibrationCert for {}/{} (run `cs-eureka backtest` first)",
                track.as_str(),
                scope.as_str()
            )
            .into_boxed_str(),
        )),
        Err(err) => Err(EurekaError::ConfigOrReplica(
            format!("calibration lock query failed: {err}").into_boxed_str(),
        )),
    }
}

pub(crate) fn verify_once_and<T>(
    conn: &Connection,
    display_path: &str,
    op: impl FnOnce(&Connection) -> Result<T, EurekaError>,
) -> Result<T, EurekaError> {
    let _ = verify_ledger_conn(conn, display_path)?;
    op(conn)
}

fn with_read_snapshot<T>(
    conn: &Connection,
    op: impl FnOnce() -> Result<T, EurekaError>,
) -> Result<T, EurekaError> {
    conn.execute_batch("BEGIN DEFERRED;").map_err(|err| {
        EurekaError::ConfigOrReplica(format!("begin read snapshot failed: {err}").into_boxed_str())
    })?;
    let res = op();
    let rb_res = conn.execute_batch("ROLLBACK;").map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("rollback read snapshot failed: {err}").into_boxed_str(),
        )
    });
    match (res, rb_res) {
        (Ok(v), Ok(())) => Ok(v),
        (Ok(_), Err(rb_err)) => Err(rb_err),
        (Err(err), _) => Err(err),
    }
}

fn with_verified_read_snapshot<T>(
    conn: &Connection,
    display_path: &str,
    op: impl FnOnce(&Connection) -> Result<T, EurekaError>,
) -> Result<T, EurekaError> {
    with_read_snapshot(conn, || verify_once_and(conn, display_path, op))
}

impl EurekaLedgerReader {
    /// Looks up the latest `record_hash` in `evaluations` for `(protocol_id, scope, results_sha256)`.
    pub fn latest_evaluation_record_hash(
        &self,
        protocol_id: &str,
        scope: ModalityScope,
        results_sha256: &str,
    ) -> Result<Option<Box<str>>, EurekaError> {
        let row: Result<String, rusqlite::Error> = self.conn.query_row(
            "SELECT record_hash FROM evaluations
             WHERE protocol_id = ?1 AND modality_scope = ?2 AND results_sha256 = ?3
             ORDER BY id DESC LIMIT 1",
            params![protocol_id, scope.as_str(), results_sha256],
            |r| r.get(0),
        );
        match row {
            Ok(h) => Ok(Some(h.into_boxed_str())),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(err) => Err(EurekaError::ConfigOrReplica(
                format!("evaluation hash lookup failed: {err}").into_boxed_str(),
            )),
        }
    }

    /// Looks up the `record_hash` of a registered `protocol_id` in `protocol_registrations`.
    pub fn protocol_registration_record_hash(
        &self,
        protocol_id: &str,
    ) -> Result<Option<Box<str>>, EurekaError> {
        let row: Result<String, rusqlite::Error> = self.conn.query_row(
            "SELECT record_hash FROM protocol_registrations WHERE protocol_id = ?1",
            params![protocol_id],
            |r| r.get(0),
        );
        match row {
            Ok(h) => Ok(Some(h.into_boxed_str())),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(err) => Err(EurekaError::ConfigOrReplica(
                format!("protocol hash lookup failed: {err}").into_boxed_str(),
            )),
        }
    }

    fn query_verdict_row(
        &self,
        verdict_id_opt: Option<&str>,
    ) -> Result<RawVerdictRow, EurekaError> {
        let decode_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<RawVerdictRow> {
            Ok(RawVerdictRow {
                verdict_id: r.get(0)?,
                protocol_id: r.get(1)?,
                pair_id: r.get(2)?,
                scope_raw: r.get(3)?,
                novelty_verdict: r.get(4)?,
                q_bh_fdr: r.get(5)?,
                dossier_sha256: r.get(6)?,
                created_utc: r.get(7)?,
                ledger_record_hash: r.get(8)?,
            })
        };
        let row = if let Some(vid) = verdict_id_opt {
            self.conn.query_row(
                "SELECT verdict_id, protocol_id, pair_id, modality_scope, novelty_verdict,
                        q_bh_fdr, dossier_sha256, created_utc, record_hash
                 FROM verdicts WHERE verdict_id = ?1 LIMIT 1",
                params![vid],
                decode_row,
            )
        } else {
            self.conn.query_row(
                "SELECT verdict_id, protocol_id, pair_id, modality_scope, novelty_verdict,
                        q_bh_fdr, dossier_sha256, created_utc, record_hash
                 FROM verdicts ORDER BY id DESC LIMIT 1",
                [],
                decode_row,
            )
        };
        match row {
            Ok(v) => Ok(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                Err(EurekaError::GateBlocked(verdict_id_opt.map_or_else(
                    || "no verdicts recorded in eureka.db yet".into(),
                    |vid| format!("verdict_id `{vid}` not found in eureka.db").into_boxed_str(),
                )))
            }
            Err(err) => Err(EurekaError::ConfigOrReplica(
                format!("verdict query failed: {err}").into_boxed_str(),
            )),
        }
    }

    fn query_protocol_track_and_tcut(
        &self,
        protocol_id: &str,
    ) -> Result<(DiscoveryTrack, String), EurekaError> {
        let proto_meta: Result<(String, String), rusqlite::Error> = self.conn.query_row(
            "SELECT track, t_cut FROM protocol_registrations WHERE protocol_id = ?1 LIMIT 1",
            params![protocol_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );
        let (track_raw, t_cut) = match proto_meta {
            Ok(pair) => pair,
            Err(rusqlite::Error::QueryReturnedNoRows) => self
                .conn
                .query_row(
                    "SELECT track, t_cut FROM calibration_certs WHERE protocol_id = ?1 ORDER BY id DESC LIMIT 1",
                    params![protocol_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|_| {
                    EurekaError::GateBlocked(
                        format!(
                            "missing protocol metadata for `{protocol_id}` in protocol_registrations/calibration_certs"
                        )
                        .into_boxed_str(),
                    )
                })?,
            Err(err) => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("protocol metadata query failed: {err}").into_boxed_str(),
                ));
            }
        };
        let track = DiscoveryTrack::parse_allowlisted(&track_raw).ok_or_else(|| {
            EurekaError::BiosecurityPolicyRejected(
                format!("disallowed track `{track_raw}` in ledger").into_boxed_str(),
            )
        })?;
        Ok((track, t_cut))
    }

    /// Reads a verified verdict (latest or matching `verdict_id`) with its protocol & weave metadata.
    pub fn fetch_verdict_receipt_source(
        &self,
        verdict_id_opt: Option<&str>,
    ) -> Result<VerdictReceiptSource, EurekaError> {
        let _ = self.verify_ledger()?;
        let row = self.query_verdict_row(verdict_id_opt)?;
        let modality_scope = ModalityScope::parse(&row.scope_raw).ok_or_else(|| {
            EurekaError::ChainTamper(
                format!("corrupted modality_scope `{}` in verdicts", row.scope_raw)
                    .into_boxed_str(),
            )
        })?;
        let (track, t_cut) = self.query_protocol_track_and_tcut(&row.protocol_id)?;
        let weave_id = format!("wv_{}", row.verdict_id);
        let weave_record_hash = self
            .conn
            .query_row(
                "SELECT record_hash FROM causal_weave_links WHERE weave_id = ?1 LIMIT 1",
                params![weave_id],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .map(String::into_boxed_str);

        Ok(VerdictReceiptSource {
            protocol_id: row.protocol_id.into_boxed_str(),
            track,
            modality_scope,
            t_cut: t_cut.into_boxed_str(),
            verdict_id: row.verdict_id.into_boxed_str(),
            pair_id: row.pair_id.into_boxed_str(),
            novelty_verdict: row.novelty_verdict.into_boxed_str(),
            q_bh_fdr: row.q_bh_fdr,
            dossier_sha256: row.dossier_sha256.into_boxed_str(),
            created_utc: row.created_utc.into_boxed_str(),
            ledger_record_hash: row.ledger_record_hash.into_boxed_str(),
            weave_record_hash,
        })
    }

    /// Reads the recorded `entry_count` for the latest `snapshot_manifests` row matching `manifest_sha256`.
    pub fn snapshot_manifest_entry_count(
        &self,
        manifest_sha256: &str,
    ) -> Result<Option<usize>, EurekaError> {
        let row: Result<i64, rusqlite::Error> = self.conn.query_row(
            "SELECT entry_count FROM snapshot_manifests WHERE manifest_sha256 = ?1 ORDER BY id DESC LIMIT 1",
            params![manifest_sha256],
            |r| r.get(0),
        );
        match row {
            Ok(n) => usize::try_from(n).map(Some).map_err(|_| {
                EurekaError::ChainTamper(
                    format!("negative snapshot_manifests entry_count `{n}`").into_boxed_str(),
                )
            }),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(err) => Err(EurekaError::ConfigOrReplica(
                format!("snapshot_manifests query failed: {err}").into_boxed_str(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate2_ledger::schema_sql::SCHEMA_SQL;

    #[test]
    fn verify_table_chain_enforces_row_cap() -> Result<(), Box<dyn std::error::Error>> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        let cols = &[
            "protocol_id",
            "track",
            "t_cut",
            "protocol_sha256",
            "run_contract_sha256",
            "spec_json",
            "created_utc",
        ];
        let empty = verify_table_chain_conn(
            &conn,
            "protocol_registrations",
            GENESIS_PROTOCOL,
            cols,
            MAX_LEDGER_VERIFY_ROWS,
        )?;
        assert_eq!(empty, 0);

        let mut prev = GENESIS_PROTOCOL.to_owned();
        for idx in 1..=3_i64 {
            let pid = format!("proto_{idx}");
            let h = compute_row_hash(
                "protocol_registrations",
                &prev,
                &[
                    &pid,
                    "Track1BOffTargetDocking",
                    "2025-01-01",
                    "sha_p",
                    "sha_c",
                    "{}",
                    "2026-12-17T00:00:00Z",
                ],
            );
            conn.execute(
                "INSERT INTO protocol_registrations (protocol_id, track, t_cut, protocol_sha256, run_contract_sha256, spec_json, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    pid,
                    "Track1BOffTargetDocking",
                    "2025-01-01",
                    "sha_p",
                    "sha_c",
                    "{}",
                    "2026-12-17T00:00:00Z",
                    prev,
                    h.as_ref(),
                ],
            )?;
            prev = h.into_string();
        }

        let exact =
            verify_table_chain_conn(&conn, "protocol_registrations", GENESIS_PROTOCOL, cols, 3)?;
        assert_eq!(exact, 3);

        let Err(err) =
            verify_table_chain_conn(&conn, "protocol_registrations", GENESIS_PROTOCOL, cols, 2)
        else {
            return Err("row count > max_rows must fail closed".into());
        };
        assert!(matches!(err, EurekaError::ConfigOrReplica(_)));
        assert!(err.to_string().contains("verification row cap (2)"));

        for invalid_cap in [0, MAX_LEDGER_VERIFY_ROWS + 1] {
            let Err(cap_err) = verify_table_chain_conn(
                &conn,
                "protocol_registrations",
                GENESIS_PROTOCOL,
                cols,
                invalid_cap,
            ) else {
                return Err("out-of-range max_rows must fail closed".into());
            };
            assert!(matches!(cap_err, EurekaError::ConfigOrReplica(_)));
        }
        Ok(())
    }
}
