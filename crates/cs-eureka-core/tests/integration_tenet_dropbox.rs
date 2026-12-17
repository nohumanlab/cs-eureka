use std::error::Error;
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use cs_eureka_core::gate2_ledger::schema_sql::{GENESIS_VERDICT, GENESIS_WEAVE};
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::schema::{
    DiscoveryTrack, EUREKA_EXTRA_FORBIDDEN_DBS, EurekaExitCode, FORBIDDEN_SECRET_TEXT_MARKERS,
    MAX_INPUT_BYTES, ModalityScope, redact_error_text, scan_firewall_markers,
};
use cs_eureka_core::tenet_dropbox::{
    EurekaSteppingStoneReceiptV1, TenetExportOutcome, compute_canonical_envelope_digest_hex,
    export_eureka_receipt_dropbox, export_eureka_receipt_dropbox_with_flag_and_lock_timeout,
    read_and_verify_eureka_receipt, scan_decoded_json_firewall,
};
use cs_eureka_policy::tenet::{
    EUREKA_RECEIPT_DROPBOX_REL, INVERTED_STEPPING_STONE_SCHEMA_V1, TENET_DROPBOX_FILE_MODE,
};
use cs_eureka_policy::{MAX_RECEIPT_BYTES, tenet_spine_enabled_for_value};
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_ledger_with_verdict(db_path: &Path) -> Result<(), Box<dyn Error>> {
    let writer = EurekaLedgerWriter::open_exclusive(db_path)?;
    let reg_hash = writer.record_protocol_registration(
        "proto_tenet_1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        "2024-12-31T23:59:59Z",
        &"a".repeat(64),
        &"b".repeat(64),
        "{}",
        "2026-12-14T10:00:00Z",
    )?;
    let _ = writer.record_verdict_and_weave(
        "verd_tenet_1",
        "proto_tenet_1",
        "drug_a__dis_b",
        ModalityScope::Track1AKnownTargetPathway,
        "CandidateNovelInSilico",
        0.0025,
        &"c".repeat(64),
        "2026-12-14T10:01:00Z",
        "cs-eureka-engine",
        &reg_hash,
    )?;
    Ok(())
}

#[test]
fn ssot_constants_and_unified_firewall_markers_match_p0b() {
    assert_eq!(MAX_INPUT_BYTES as u64, MAX_RECEIPT_BYTES);
    assert!(EUREKA_EXTRA_FORBIDDEN_DBS.contains(&"restricted_external.db"));
    assert_eq!(
        scan_firewall_markers("/tmp/test/restricted_external.db"),
        Some("restricted_external.db")
    );
    for &marker in FORBIDDEN_SECRET_TEXT_MARKERS {
        let payload = format!(r#"{{"path":"/safe/{marker}"}}"#);
        assert!(
            scan_firewall_markers(&payload).is_some(),
            "expected SSOT secret marker `{marker}` to be blocked"
        );
    }
    let scrubbed = redact_error_text("read /home/u/.ssh/id_ed25519 and restricted_external.db");
    assert!(!scrubbed.contains("id_ed25519"));
    assert!(!scrubbed.contains("restricted_external.db"));
    assert!(scan_firewall_markers(r#"{"note":"respond.db pilot.envelope.json"}"#).is_none());
    assert!(!tenet_spine_enabled_for_value(Some("off")));
    assert!(!tenet_spine_enabled_for_value(Some(" 0 ")));
    assert!(!tenet_spine_enabled_for_value(Some("FALSE")));
    assert!(tenet_spine_enabled_for_value(None));
}

fn rewrite_weave_row1_genesis(
    db_path: &Path,
    prev_hash: &str,
    new_hash: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let conn = Connection::open(db_path)?;
    conn.execute_batch("DROP TRIGGER trg_no_upd_causal_weave_links;")?;
    if let Some(hash) = new_hash {
        conn.execute(
            "UPDATE causal_weave_links SET prev_hash = ?1, record_hash = ?2 WHERE id = 1",
            rusqlite::params![prev_hash, hash],
        )?;
    } else {
        conn.execute(
            "UPDATE causal_weave_links SET prev_hash = ?1 WHERE id = 1",
            rusqlite::params![prev_hash],
        )?;
    }
    conn.execute_batch(
        "CREATE TRIGGER trg_no_upd_causal_weave_links BEFORE UPDATE ON causal_weave_links
         BEGIN SELECT RAISE(ABORT, 'immutable eureka.db ledger: UPDATE forbidden'); END;",
    )?;
    Ok(())
}

#[test]
fn genesis_weave_for_new_chains_and_legacy_genesis_verdict_compat() -> Result<(), Box<dyn Error>> {
    // 1. Fresh DB starts causal_weave_links with GENESIS_WEAVE (e666...) distinct from verdicts (e444...).
    let tmp = TempDir::new()?;
    let fresh_db = tmp.path().join("fresh.db");
    seed_ledger_with_verdict(&fresh_db)?;

    let raw_conn = Connection::open(&fresh_db)?;
    let (v_prev, w_prev): (String, String) = raw_conn.query_row(
        "SELECT (SELECT prev_hash FROM verdicts WHERE id=1),
                (SELECT prev_hash FROM causal_weave_links WHERE id=1)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(v_prev, GENESIS_VERDICT);
    assert_eq!(w_prev, GENESIS_WEAVE);
    assert_ne!(v_prev, w_prev);
    drop(raw_conn);

    let reader = EurekaLedgerReader::open_readonly(fresh_db.to_str().ok_or("non-utf8")?)?;
    assert!(reader.verify_ledger()?.chain_verified);
    drop(reader);

    // 2. Legacy historical chain whose causal_weave_links row 1 used GENESIS_VERDICT (e444...) still verifies
    //    AND appending a new row chains seamlessly from row 1's record_hash without ALTER TABLE.
    let legacy_db = tmp.path().join("legacy.db");
    seed_ledger_with_verdict(&legacy_db)?;
    let leg_conn = Connection::open(&legacy_db)?;
    let (weave_id, owner, p_hash, blob, digest, utc): (String, String, String, String, String, String) = leg_conn.query_row(
        "SELECT weave_id, causal_parent_owner, causal_parent_hash, source_meta_blob, source_meta_digest, created_utc
         FROM causal_weave_links WHERE id=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    )?;
    drop(leg_conn);
    let hasher_fields = [
        weave_id.as_str(),
        owner.as_str(),
        p_hash.as_str(),
        blob.as_str(),
        digest.as_str(),
        utc.as_str(),
    ];
    let recomputed_legacy_hash = compute_legacy_weave_row_hash(GENESIS_VERDICT, &hasher_fields);
    rewrite_weave_row1_genesis(&legacy_db, GENESIS_VERDICT, Some(&recomputed_legacy_hash))?;

    let leg_reader = EurekaLedgerReader::open_readonly(legacy_db.to_str().ok_or("non-utf8")?)?;
    assert!(leg_reader.verify_ledger()?.chain_verified);
    drop(leg_reader);

    // Appending a 2nd row to legacy DB continues from row 1's record_hash cleanly.
    let leg_writer = EurekaLedgerWriter::open_exclusive(&legacy_db)?;
    leg_writer.record_verdict_and_weave(
        "verd_tenet_2",
        "proto_tenet_1",
        "drug_a__dis_c",
        ModalityScope::Track1AKnownTargetPathway,
        "KnownPublished",
        0.05,
        &"d".repeat(64),
        "2026-12-14T10:02:00Z",
        "cs-eureka-engine",
        &"a".repeat(64),
    )?;
    drop(leg_writer);
    let leg_reader2 = EurekaLedgerReader::open_readonly(legacy_db.to_str().ok_or("non-utf8")?)?;
    assert_eq!(
        leg_reader2
            .verify_ledger()?
            .table_counts
            .get("causal_weave_links"),
        Some(&2)
    );
    drop(leg_reader2);

    // 3. Corrupting row 1's prev_hash to an arbitrary 3rd genesis fails with ChainTamper (ExitCode 5).
    rewrite_weave_row1_genesis(&fresh_db, &"0".repeat(64), None)?;
    let bad_reader = EurekaLedgerReader::open_readonly(fresh_db.to_str().ok_or("non-utf8")?)?;
    assert_eq!(
        bad_reader.verify_ledger().err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    Ok(())
}

fn compute_legacy_weave_row_hash(prev_hash: &str, fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cs-eureka-ledger/v1\0");
    hasher.update(b"causal_weave_links");
    hasher.update(b"\0");
    hasher.update(prev_hash.as_bytes());
    for field in fields {
        hasher.update(b"\0");
        hasher.update(field.len().to_le_bytes());
        hasher.update(field.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn build_sample_packet(db_path: &Path) -> Result<EurekaSteppingStoneReceiptV1, Box<dyn Error>> {
    seed_ledger_with_verdict(db_path)?;
    let reader = EurekaLedgerReader::open_readonly(db_path.to_str().ok_or("non-utf8")?)?;
    let src = reader.fetch_verdict_receipt_source(None)?;
    let pkt = EurekaSteppingStoneReceiptV1::from_verdict_source(src)?;
    assert_eq!(pkt.schema.as_ref(), INVERTED_STEPPING_STONE_SCHEMA_V1);
    assert!(!pkt.auto_deploy);
    Ok(pkt)
}

#[test]
fn dropbox_exporter_writes_atomic_0444_and_verifies_receipt() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let pkt = build_sample_packet(&tmp.path().join("eureka.db"))?;
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws)?;

    // 1. Disabled via spine_enabled=false -> zero files written.
    let disabled = export_eureka_receipt_dropbox_with_flag_and_lock_timeout(
        &ws,
        Some("noop.json"),
        &pkt,
        true,
        false,
        Duration::from_millis(50),
    )?;
    assert_eq!(disabled, TenetExportOutcome::DisabledByEnv);
    assert!(!ws.join(EUREKA_RECEIPT_DROPBOX_REL).exists());

    // 2. DryRun writes nothing to disk.
    let dry = export_eureka_receipt_dropbox(&ws, None, &pkt, false)?;
    assert!(matches!(dry, TenetExportOutcome::DryRun { .. }));
    assert!(!ws.join(EUREKA_RECEIPT_DROPBOX_REL).exists());

    // 3. Live write creates 0444 file and passes strict read_and_verify_eureka_receipt.
    let written = export_eureka_receipt_dropbox(&ws, Some("rcpt_001.json"), &pkt, true)?;
    let written_path = match written {
        TenetExportOutcome::Written {
            path,
            rel_path,
            digest_sha256_hex,
            bytes_written,
            ..
        } => {
            assert_eq!(rel_path.as_ref(), "memory/eureka_receipts/rcpt_001.json");
            assert_eq!(digest_sha256_hex, pkt.digest_sha256_hex);
            assert!(bytes_written > 0);
            path
        }
        other => return Err(format!("expected Written, got {other:?}").into()),
    };
    #[cfg(unix)]
    assert_eq!(
        fs::symlink_metadata(&written_path)?.permissions().mode() & 0o777,
        TENET_DROPBOX_FILE_MODE
    );
    assert_eq!(read_and_verify_eureka_receipt(&written_path, true)?, pkt);

    // 4. Atomic overwrite of existing 0444 file succeeds cleanly with zero .tmp.* leftovers.
    let second = export_eureka_receipt_dropbox(&ws, Some("rcpt_001.json"), &pkt, true)?;
    assert!(matches!(second, TenetExportOutcome::Written { .. }));
    let leftovers: Vec<_> = fs::read_dir(ws.join(EUREKA_RECEIPT_DROPBOX_REL))?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty());

    // 5. Unsafe filenames rejected fail-closed.
    for bad_name in [
        "../escape.json",
        "sub/nested.json",
        "bad\\x.json",
        "notjson.txt",
        "",
    ] {
        assert!(
            export_eureka_receipt_dropbox(&ws, Some(bad_name), &pkt, true).is_err(),
            "expected filename rejection for `{bad_name}`"
        );
    }
    Ok(())
}

#[test]
fn dropbox_exporter_rejects_tamper_autodeploy_and_decoded_json_dlp() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let pkt = build_sample_packet(&tmp.path().join("eureka.db"))?;
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws)?;
    let TenetExportOutcome::Written {
        path: written_path, ..
    } = export_eureka_receipt_dropbox(&ws, Some("rcpt_001.json"), &pkt, true)?
    else {
        return Err("expected Written".into());
    };
    let raw_ok = fs::read_to_string(&written_path)?;

    let writable_path = tmp.path().join("writable.json");
    fs::write(&writable_path, &raw_ok)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&writable_path, fs::Permissions::from_mode(0o644))?;
        assert_eq!(
            read_and_verify_eureka_receipt(&writable_path, true)
                .err()
                .map(|e| e.exit_code()),
            Some(EurekaExitCode::ChainTamper)
        );
    }
    let tampered_path = tmp.path().join("tampered.json");
    fs::write(
        &tampered_path,
        raw_ok.replace("drug_a__dis_b", "tampered_pair"),
    )?;
    #[cfg(unix)]
    fs::set_permissions(&tampered_path, fs::Permissions::from_mode(0o444))?;
    assert_eq!(
        read_and_verify_eureka_receipt(&tampered_path, true)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );

    let mut autodeploy_val: Value = serde_json::from_str(&raw_ok)?;
    autodeploy_val["auto_deploy"] = Value::Bool(true);
    if let Some(obj) = autodeploy_val.as_object() {
        let forged_digest = compute_canonical_envelope_digest_hex(obj);
        autodeploy_val["digest_sha256_hex"] = Value::String(forged_digest.to_string());
    }
    let autodeploy_path = tmp.path().join("autodeploy.json");
    fs::write(&autodeploy_path, serde_json::to_vec(&autodeploy_val)?)?;
    #[cfg(unix)]
    fs::set_permissions(&autodeploy_path, fs::Permissions::from_mode(0o444))?;
    assert!(read_and_verify_eureka_receipt(&autodeploy_path, true).is_err());

    for smuggled in [
        format!(
            r#"{{"schema":"{INVERTED_STEPPING_STONE_SCHEMA_V1}","auto_deploy":false,"note":"\u0073ecrets.db"}}"#
        ),
        format!(
            r#"{{"schema":"{INVERTED_STEPPING_STONE_SCHEMA_V1}","auto_deploy":false,"note":"\/var\/run\/secrets\/k"}}"#
        ),
        format!(
            r#"{{"schema":"{INVERTED_STEPPING_STONE_SCHEMA_V1}","auto_deploy":false,"\u0073ecrets.db":"ok"}}"#
        ),
        format!(
            r#"{{"schema":"{INVERTED_STEPPING_STONE_SCHEMA_V1}","auto_deploy":false,"note":"\u002eenv","note":"clean"}}"#
        ),
    ] {
        let parsed: Value = serde_json::from_str(&smuggled)?;
        assert!(
            scan_decoded_json_firewall(&smuggled, &parsed).is_err(),
            "expected decoded-JSON DLP block for `{smuggled}`"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn dropbox_exporter_rejects_symlinks_and_held_flock() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let pkt = build_sample_packet(&tmp.path().join("eureka.db"))?;
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws)?;
    let TenetExportOutcome::Written {
        path: written_path, ..
    } = export_eureka_receipt_dropbox(&ws, Some("rcpt_001.json"), &pkt, true)?
    else {
        return Err("expected Written".into());
    };

    let evil_dir = tmp.path().join("evil_target");
    fs::create_dir_all(evil_dir.join("eureka_receipts"))?;
    let sym_ws = tmp.path().join("sym_ws");
    fs::create_dir_all(&sym_ws)?;
    std::os::unix::fs::symlink(&evil_dir, sym_ws.join("memory"))?;
    assert!(export_eureka_receipt_dropbox(&sym_ws, Some("x.json"), &pkt, true).is_err());
    assert!(!evil_dir.join("eureka_receipts/x.json").exists());

    let leaf_link = ws.join(EUREKA_RECEIPT_DROPBOX_REL).join("leaf_link.json");
    std::os::unix::fs::symlink(&written_path, &leaf_link)?;
    assert!(export_eureka_receipt_dropbox(&ws, Some("leaf_link.json"), &pkt, true).is_err());
    assert!(read_and_verify_eureka_receipt(&leaf_link, false).is_err());

    let busy_lock = ws.join(EUREKA_RECEIPT_DROPBOX_REL).join("busy.json.lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&busy_lock)?;
    lock_file.try_lock()?;
    let lock_res = export_eureka_receipt_dropbox_with_flag_and_lock_timeout(
        &ws,
        Some("busy.json"),
        &pkt,
        true,
        true,
        Duration::from_millis(30),
    );
    assert!(lock_res.is_err());
    assert!(
        !ws.join(EUREKA_RECEIPT_DROPBOX_REL)
            .join("busy.json")
            .exists()
    );
    drop(lock_file);

    if Path::new("/var/tmp").is_dir() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let ext_root = PathBuf::from(format!(
            "/var/tmp/cs_eureka_tenet_vt_{}_{nanos}",
            std::process::id()
        ));
        let _cleanup = DirGuard(ext_root.clone());
        let ext_evil = ext_root.join("evil");
        fs::create_dir_all(ext_evil.join("eureka_receipts"))?;
        let ext_ws = ext_root.join("ws");
        fs::create_dir_all(&ext_ws)?;
        std::os::unix::fs::symlink(&ext_evil, ext_ws.join("memory"))?;
        assert!(export_eureka_receipt_dropbox(&ext_ws, Some("p.json"), &pkt, true).is_err());
        assert!(!ext_evil.join("eureka_receipts/p.json").exists());
    }
    Ok(())
}
