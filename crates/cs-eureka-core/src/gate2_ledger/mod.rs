//! Gate 2: Pre-Registered Hash-Chained Epistemic Ledger (`eureka.db`).
//!
//! Bundled SQLite with single-writer `WAL`, `synchronous=FULL`, `journal_size_limit=16777216`,
//! exclusive `flock`, `UPDATE`/`DELETE` `RAISE(ABORT)` triggers, `?mode=ro` read replicas,
//! provenance causal links, and fail-closed `ExitCode 5` SHA-256 chain verification.

pub mod novelty_batch;
pub mod reader;
pub mod schema_sql;
mod target;

pub use novelty_batch::{NoveltyBatchReceipt, NoveltyLedgerItem};
pub use reader::{EurekaLedgerReader, LedgerStatusReport, ProtocolRegistrationCheck};
use reader::{
    check_calibration_pass_conn, check_registered_protocol_conn, verify_ledger_conn,
    verify_once_and,
};
use schema_sql::{
    GENESIS_CERT, GENESIS_EVAL, GENESIS_MANIFEST, GENESIS_NOVELTY, GENESIS_PROTOCOL,
    GENESIS_VERDICT, GENESIS_WEAVE, IMMUTABLE_TABLES, SCHEMA_SQL,
};
pub(crate) use target::validate_ledger_target;
use target::{ImmediateTxGuard, ensure_regular_non_symlink_or_missing};

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};

use crate::gate0_biosecurity::{ensure_finite_f64, ensure_safe_dir_no_symlink, read_fd_bounded};
use crate::gate4_novelty::dossier::write_atomic_regular_file;
use crate::schema::{DiscoveryTrack, EurekaError, ModalityScope, WEAVE_SCHEMA_V2, sha256_hex};

/// Exclusive single-writer handle holding an OS `flock` on `<db>.lock`.
pub struct EurekaLedgerWriter {
    conn: Connection,
    _lock_file: File,
    db_path: PathBuf,
}

impl EurekaLedgerWriter {
    /// Opens or initializes `eureka.db` as an exclusive single writer (`WAL`, `synchronous=FULL`, `flock`).
    pub fn open_exclusive(db_path: &Path) -> Result<Self, EurekaError> {
        let path_str = db_path.to_string_lossy();
        if path_str.to_ascii_lowercase().starts_with("file:") {
            return Err(EurekaError::ConfigOrReplica(
                "writer open_exclusive rejects file: URI; pass a regular file path".into(),
            ));
        }
        let _ = validate_ledger_target(&path_str)?;
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_safe_dir_no_symlink(parent)?;
        }
        ensure_regular_non_symlink_or_missing(db_path)?;
        let lock_path = PathBuf::from(format!("{}.lock", db_path.display()));
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("cannot open ledger lock {}: {err}", lock_path.display())
                        .into_boxed_str(),
                )
            })?;
        lock_file.try_lock().map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("ledger single-writer flock busy: {err}").into_boxed_str(),
            )
        })?;
        ensure_regular_non_symlink_or_missing(db_path)?;
        for sidecar in ["-wal", "-shm"] {
            ensure_regular_non_symlink_or_missing(&PathBuf::from(format!(
                "{}{sidecar}",
                db_path.display()
            )))?;
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, flags).map_err(|err| {
            EurekaError::ConfigOrReplica(format!("sqlite open error: {err}").into_boxed_str())
        })?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA journal_size_limit = 16777216;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|err| {
            EurekaError::ConfigOrReplica(format!("sqlite pragma error: {err}").into_boxed_str())
        })?;
        conn.execute_batch(SCHEMA_SQL).map_err(|err| {
            EurekaError::ConfigOrReplica(format!("sqlite schema error: {err}").into_boxed_str())
        })?;
        for &(table, _) in IMMUTABLE_TABLES {
            let trig_sql = format!(
                "CREATE TRIGGER IF NOT EXISTS trg_no_upd_{table} BEFORE UPDATE ON {table}
                 BEGIN SELECT RAISE(ABORT, 'immutable eureka.db ledger: UPDATE forbidden'); END;
                 CREATE TRIGGER IF NOT EXISTS trg_no_del_{table} BEFORE DELETE ON {table}
                 BEGIN SELECT RAISE(ABORT, 'immutable eureka.db ledger: DELETE forbidden'); END;"
            );
            conn.execute_batch(&trig_sql).map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("sqlite trigger setup failed: {err}").into_boxed_str(),
                )
            })?;
        }
        Ok(Self {
            conn,
            _lock_file: lock_file,
            db_path: db_path.to_path_buf(),
        })
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Executes `op` inside an atomic SQLite `BEGIN IMMEDIATE ... COMMIT` (rolling back on error).
    pub fn with_immediate_tx<T, F>(&self, op: F) -> Result<T, EurekaError>
    where
        F: FnOnce(&Self) -> Result<T, EurekaError>,
    {
        let guard = ImmediateTxGuard::begin(&self.conn)?;
        let out = op(self)?;
        guard.commit()?;
        Ok(out)
    }

    /// Recomputes every row's SHA-256 hash chain and checks triggers inside the writer connection.
    pub fn verify_ledger(&self) -> Result<LedgerStatusReport, EurekaError> {
        let disp = self.db_path.to_string_lossy();
        verify_ledger_conn(&self.conn, &disp)
    }

    /// Verifies pre-registered protocol inside the writer's locked connection (zero TOCTOU).
    pub fn verify_registered_protocol(
        &self,
        protocol_id: &str,
        track: DiscoveryTrack,
        t_cut: &str,
        protocol_sha256: &str,
    ) -> Result<(), EurekaError> {
        let disp = self.db_path.to_string_lossy();
        verify_once_and(&self.conn, &disp, |conn| {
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

    /// Verifies calibration `PASS` inside the writer's locked connection (zero TOCTOU).
    pub fn require_calibration_pass(
        &self,
        track: DiscoveryTrack,
        scope: ModalityScope,
    ) -> Result<Box<str>, EurekaError> {
        let disp = self.db_path.to_string_lossy();
        verify_once_and(&self.conn, &disp, |conn| {
            check_calibration_pass_conn(conn, track, scope)
        })
    }

    /// Atomically verifies ledger integrity once, then confirms calibration `PASS` and pre-registered protocol.
    pub fn verify_calibration_and_protocol(
        &self,
        cal_track: DiscoveryTrack,
        cal_scope: ModalityScope,
        protocol: ProtocolRegistrationCheck<'_>,
    ) -> Result<Box<str>, EurekaError> {
        let disp = self.db_path.to_string_lossy();
        verify_once_and(&self.conn, &disp, |conn| {
            let cert_id = check_calibration_pass_conn(conn, cal_track, cal_scope)?;
            check_registered_protocol_conn(conn, protocol)?;
            Ok(cert_id)
        })
    }

    fn last_hash(&self, table: &str, genesis: &str) -> Result<Box<str>, EurekaError> {
        let sql = format!("SELECT record_hash FROM {table} ORDER BY id DESC LIMIT 1");
        let res: Result<String, rusqlite::Error> = self.conn.query_row(&sql, [], |r| r.get(0));
        match res {
            Ok(h) => Ok(h.into_boxed_str()),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(genesis.into()),
            Err(err) => Err(EurekaError::ConfigOrReplica(
                format!("read tail hash for {table} failed: {err}").into_boxed_str(),
            )),
        }
    }

    /// Appends a pre-registered protocol row (`protocol_registrations`, genesis `e000...`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_protocol_registration(
        &self,
        protocol_id: &str,
        track: DiscoveryTrack,
        t_cut: &str,
        protocol_sha256: &str,
        run_contract_sha256: &str,
        spec_json: &str,
        created_utc: &str,
    ) -> Result<Box<str>, EurekaError> {
        let prev = self.last_hash("protocol_registrations", GENESIS_PROTOCOL)?;
        let fields = [
            protocol_id,
            track.as_str(),
            t_cut,
            protocol_sha256,
            run_contract_sha256,
            spec_json,
            created_utc,
        ];
        let hash = compute_row_hash("protocol_registrations", &prev, &fields);
        self.conn
            .execute(
                "INSERT INTO protocol_registrations
                 (protocol_id, track, t_cut, protocol_sha256, run_contract_sha256, spec_json, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    protocol_id,
                    track.as_str(),
                    t_cut,
                    protocol_sha256,
                    run_contract_sha256,
                    spec_json,
                    created_utc,
                    prev.as_ref(),
                    hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::GateBlocked(
                    format!("protocol registration failed (`{protocol_id}`): {err}").into_boxed_str(),
                )
            })?;
        Ok(hash)
    }

    /// Appends a snapshot manifest record (`snapshot_manifests`, genesis `e111...`).
    pub fn record_snapshot_manifest(
        &self,
        manifest_id: &str,
        protocol_id: &str,
        manifest_sha256: &str,
        entry_count: usize,
        science_skills_commit: &str,
        created_utc: &str,
    ) -> Result<Box<str>, EurekaError> {
        let prev = self.last_hash("snapshot_manifests", GENESIS_MANIFEST)?;
        let cnt_str = entry_count.to_string();
        let fields = [
            manifest_id,
            protocol_id,
            manifest_sha256,
            &cnt_str,
            science_skills_commit,
            created_utc,
        ];
        let hash = compute_row_hash("snapshot_manifests", &prev, &fields);
        let cnt_i64 = i64::try_from(entry_count).map_err(|_| {
            EurekaError::MalformedPayload("snapshot manifest entry_count exceeds i64".into())
        })?;
        self.conn
            .execute(
                "INSERT INTO snapshot_manifests
                 (manifest_id, protocol_id, manifest_sha256, entry_count, science_skills_commit, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    manifest_id,
                    protocol_id,
                    manifest_sha256,
                    cnt_i64,
                    science_skills_commit,
                    created_utc,
                    prev.as_ref(),
                    hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::ConfigOrReplica(format!("insert snapshot_manifests failed: {err}").into_boxed_str())
            })?;
        Ok(hash)
    }

    /// Appends an evaluation run record (`evaluations`, genesis `e222...`).
    pub fn record_evaluation(
        &self,
        eval_id: &str,
        protocol_id: &str,
        scope: ModalityScope,
        results_sha256: &str,
        summary_json: &str,
        created_utc: &str,
    ) -> Result<Box<str>, EurekaError> {
        let prev = self.last_hash("evaluations", GENESIS_EVAL)?;
        let fields = [
            eval_id,
            protocol_id,
            scope.as_str(),
            results_sha256,
            summary_json,
            created_utc,
        ];
        let hash = compute_row_hash("evaluations", &prev, &fields);
        self.conn
            .execute(
                "INSERT INTO evaluations
                 (eval_id, protocol_id, modality_scope, results_sha256, summary_json, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    eval_id,
                    protocol_id,
                    scope.as_str(),
                    results_sha256,
                    summary_json,
                    created_utc,
                    prev.as_ref(),
                    hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::ConfigOrReplica(format!("insert evaluations failed: {err}").into_boxed_str())
            })?;
        Ok(hash)
    }

    /// Appends a Gate 4 novelty audit record (`novelty_audits`, genesis `e333...`).
    pub fn record_novelty_audit(
        &self,
        audit_id: &str,
        protocol_id: &str,
        pair_id: &str,
        verdict: &str,
        sources_json: &str,
        created_utc: &str,
    ) -> Result<Box<str>, EurekaError> {
        let prev = self.last_hash("novelty_audits", GENESIS_NOVELTY)?;
        let fields = [
            audit_id,
            protocol_id,
            pair_id,
            verdict,
            sources_json,
            created_utc,
        ];
        let hash = compute_row_hash("novelty_audits", &prev, &fields);
        self.conn
            .execute(
                "INSERT INTO novelty_audits
                 (audit_id, protocol_id, pair_id, verdict, sources_json, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    audit_id,
                    protocol_id,
                    pair_id,
                    verdict,
                    sources_json,
                    created_utc,
                    prev.as_ref(),
                    hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::ConfigOrReplica(format!("insert novelty_audits failed: {err}").into_boxed_str())
            })?;
        Ok(hash)
    }

    /// Appends a sealed verdict + provenance link (`verdicts` + `causal_weave_links`) atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn record_verdict_and_weave(
        &self,
        verdict_id: &str,
        protocol_id: &str,
        pair_id: &str,
        scope: ModalityScope,
        novelty_verdict: &str,
        q_bh_fdr: f64,
        dossier_sha256: &str,
        created_utc: &str,
        causal_parent_owner: &str,
        causal_parent_hash: &str,
    ) -> Result<Box<str>, EurekaError> {
        self.with_immediate_tx(|writer| {
            writer.record_verdict_and_weave_in_tx(
                verdict_id,
                protocol_id,
                pair_id,
                scope,
                novelty_verdict,
                q_bh_fdr,
                dossier_sha256,
                created_utc,
                causal_parent_owner,
                causal_parent_hash,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_verdict_and_weave_in_tx(
        &self,
        verdict_id: &str,
        protocol_id: &str,
        pair_id: &str,
        scope: ModalityScope,
        novelty_verdict: &str,
        q_bh_fdr: f64,
        dossier_sha256: &str,
        created_utc: &str,
        causal_parent_owner: &str,
        causal_parent_hash: &str,
    ) -> Result<Box<str>, EurekaError> {
        let q_val = ensure_finite_f64(q_bh_fdr, "q_bh_fdr")?;
        if !(0.0..=1.0).contains(&q_val) {
            return Err(EurekaError::MalformedPayload(
                "q_bh_fdr must be within [0.0, 1.0]".into(),
            ));
        }
        let q_clean = if q_val == 0.0 { 0.0 } else { q_val };
        let q_str = format!("{q_clean:.12}");
        let q_rounded: f64 = q_str.parse().map_err(|err| {
            EurekaError::MalformedPayload(
                format!("q_bh_fdr format parse failed: {err}").into_boxed_str(),
            )
        })?;

        let prev_v = self.last_hash("verdicts", GENESIS_VERDICT)?;
        let v_fields = [
            verdict_id,
            protocol_id,
            pair_id,
            scope.as_str(),
            novelty_verdict,
            &q_str,
            dossier_sha256,
            created_utc,
        ];
        let v_hash = compute_row_hash("verdicts", &prev_v, &v_fields);
        self.conn
            .execute(
                "INSERT INTO verdicts
                 (verdict_id, protocol_id, pair_id, modality_scope, novelty_verdict, q_bh_fdr, dossier_sha256, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    verdict_id,
                    protocol_id,
                    pair_id,
                    scope.as_str(),
                    novelty_verdict,
                    q_rounded,
                    dossier_sha256,
                    created_utc,
                    prev_v.as_ref(),
                    v_hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("insert verdicts failed: {err}").into_boxed_str(),
                )
            })?;

        let meta_blob = serde_json::json!({
            "agent_id": "cs-eureka-engine",
            "causal_parent_hash": causal_parent_hash,
            "causal_parent_owner": causal_parent_owner,
            "domain": "cs-eureka",
            "dyad": "operator<->engine",
            "pair_id": pair_id,
            "protocol_id": protocol_id,
            "schema": WEAVE_SCHEMA_V2,
            "verdict_hash": v_hash.as_ref(),
        })
        .to_string();
        let meta_digest = sha256_hex(meta_blob.as_bytes());
        let weave_id = format!("wv_{verdict_id}");
        let prev_w = self.last_hash("causal_weave_links", GENESIS_WEAVE)?;
        let w_fields = [
            weave_id.as_str(),
            causal_parent_owner,
            causal_parent_hash,
            &meta_blob,
            meta_digest.as_ref(),
            created_utc,
        ];
        let w_hash = compute_row_hash("causal_weave_links", &prev_w, &w_fields);
        self.conn
            .execute(
                "INSERT INTO causal_weave_links
                 (weave_id, causal_parent_owner, causal_parent_hash, source_meta_blob, source_meta_digest, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    weave_id,
                    causal_parent_owner,
                    causal_parent_hash,
                    meta_blob,
                    meta_digest.as_ref(),
                    created_utc,
                    prev_w.as_ref(),
                    w_hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("insert causal_weave_links failed: {err}").into_boxed_str(),
                )
            })?;
        Ok(v_hash)
    }

    /// Appends a sealed `BacktestCalibrationCert` (`calibration_certs`, genesis `e555...`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_calibration_cert(
        &self,
        cert_id: &str,
        protocol_id: &str,
        track: DiscoveryTrack,
        scope: ModalityScope,
        t_cut: &str,
        verdict: &str,
        cert_sha256: &str,
        results_sha256: &str,
        cert_json: &str,
        created_utc: &str,
    ) -> Result<Box<str>, EurekaError> {
        let prev = self.last_hash("calibration_certs", GENESIS_CERT)?;
        let fields = [
            cert_id,
            protocol_id,
            track.as_str(),
            scope.as_str(),
            t_cut,
            verdict,
            cert_sha256,
            results_sha256,
            cert_json,
            created_utc,
        ];
        let hash = compute_row_hash("calibration_certs", &prev, &fields);
        self.conn
            .execute(
                "INSERT INTO calibration_certs
                 (cert_id, protocol_id, track, modality_scope, t_cut, verdict, cert_sha256, results_sha256, cert_json, created_utc, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    cert_id,
                    protocol_id,
                    track.as_str(),
                    scope.as_str(),
                    t_cut,
                    verdict,
                    cert_sha256,
                    results_sha256,
                    cert_json,
                    created_utc,
                    prev.as_ref(),
                    hash.as_ref()
                ],
            )
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("insert calibration_certs failed: {err}").into_boxed_str(),
                )
            })?;
        Ok(hash)
    }

    /// Creates an atomic cold backup via `VACUUM INTO` plus `.sha256` receipt.
    pub fn vacuum_into_backup(&self, backup_path: &Path) -> Result<Box<str>, EurekaError> {
        let raw_str = backup_path.to_str().ok_or_else(|| {
            EurekaError::ConfigOrReplica("backup path must be valid UTF-8".into())
        })?;
        if raw_str.trim().to_ascii_lowercase().starts_with("file:") {
            return Err(EurekaError::ConfigOrReplica(
                "backup path must be a regular file path (not file: URI)".into(),
            ));
        }
        let safe_backup = validate_ledger_target(raw_str)?;
        ensure_regular_non_symlink_or_missing(&safe_backup)?;
        if let Some(parent) = safe_backup.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_safe_dir_no_symlink(parent)?;
        }
        let escaped = safe_backup.to_string_lossy().replace('\'', "''");
        self.conn
            .execute(&format!("VACUUM INTO '{escaped}'"), [])
            .map_err(|err| {
                EurekaError::ConfigOrReplica(format!("VACUUM INTO failed: {err}").into_boxed_str())
            })?;
        let backup_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&safe_backup)
            .map_err(|err| {
                EurekaError::ConfigOrReplica(format!("open backup failed: {err}").into_boxed_str())
            })?;
        let raw = read_fd_bounded(backup_file, 512 * 1024 * 1024)?;
        let digest = sha256_hex(&raw);
        let sha_file = PathBuf::from(format!("{}.sha256", safe_backup.display()));
        let fname = safe_backup
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("eureka.db");
        write_atomic_regular_file(&sha_file, format!("{digest}  {fname}\n").as_bytes())?;
        Ok(digest)
    }
}

pub(crate) fn compute_row_hash(table: &str, prev_hash: &str, fields: &[&str]) -> Box<str> {
    let mut hasher = Sha256::new();
    hasher.update(b"cs-eureka-ledger/v1\0");
    hasher.update(table.as_bytes());
    hasher.update(b"\0");
    hasher.update(prev_hash.as_bytes());
    for field in fields {
        hasher.update(b"\0");
        let len_bytes = field.len().to_le_bytes();
        hasher.update(len_bytes);
        hasher.update(field.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.into_boxed_str()
}
