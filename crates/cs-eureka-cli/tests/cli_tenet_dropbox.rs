use std::error::Error;
use std::fs;
use std::process::Command;

use cs_eureka_core::gate2_ledger::EurekaLedgerWriter;
use cs_eureka_core::schema::{DiscoveryTrack, ModalityScope};
use tempfile::TempDir;

#[test]
fn cli_binary_export_tenet_receipt_env_rollback_live_and_verify() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("cli_e2e.db");
    let writer = EurekaLedgerWriter::open_exclusive(&db_path)?;
    let reg_hash = writer.record_protocol_registration(
        "proto_cli_e2e",
        DiscoveryTrack::DrugRepurposingRareDisease,
        "2024-12-31T23:59:59Z",
        &"a".repeat(64),
        &"b".repeat(64),
        "{}",
        "2026-12-14T10:00:00Z",
    )?;
    let _ = writer.record_verdict_and_weave(
        "verd_cli_e2e",
        "proto_cli_e2e",
        "drug_e2e__dis_e2e",
        ModalityScope::Track1AKnownTargetPathway,
        "CandidateNovelInSilico",
        0.001,
        &"c".repeat(64),
        "2026-12-14T10:01:00Z",
        "cs-eureka-engine",
        &reg_hash,
    )?;
    drop(writer);

    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws)?;
    let ws_str = ws.to_str().ok_or("non-utf8 workspace")?;
    let db_uri = format!("file:{}?mode=ro", db_path.display());
    let bin = env!("CARGO_BIN_EXE_cs-eureka");

    // 1. CS_EUREKA_RECEIPT_SPINE=off -> clean no-op exit 0, zero files created.
    let off_out = Command::new(bin)
        .env("CS_EUREKA_RECEIPT_SPINE", "off")
        .args([
            "export-tenet-receipt",
            "--db",
            &db_uri,
            "--workspace-root",
            ws_str,
            "--live",
            "--json",
        ])
        .output()?;
    assert!(off_out.status.success());
    let off_json: serde_json::Value = serde_json::from_slice(&off_out.stdout)?;
    assert_eq!(off_json["status"], "disabled_by_env");
    assert!(!ws.join("memory/eureka_receipts").exists());

    // 2. --live writes 0444 dropbox packet & --verify exits 0.
    let live_out = Command::new(bin)
        .args([
            "export-tenet-receipt",
            "--db",
            &db_uri,
            "--workspace-root",
            ws_str,
            "--filename",
            "e2e_001.json",
            "--live",
            "--json",
        ])
        .output()?;
    assert!(live_out.status.success());
    let live_json: serde_json::Value = serde_json::from_slice(&live_out.stdout)?;
    assert_eq!(live_json["status"], "written");
    let written_path = live_json["path"].as_str().ok_or("missing path")?;

    let ver_out = Command::new(bin)
        .args(["export-tenet-receipt", "--verify", written_path, "--json"])
        .output()?;
    assert!(ver_out.status.success());
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_out.stdout)?;
    assert_eq!(ver_json["verified"], true);
    assert_eq!(ver_json["auto_deploy"], false);
    Ok(())
}

#[test]
fn cli_binary_export_tenet_receipt_env_off_ignores_missing_db() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let missing_db = tmp.path().join("nonexistent_dir/missing_eureka.db");
    let ws = tmp.path().join("ws_missing_db");
    fs::create_dir_all(&ws)?;
    let missing_str = missing_db.to_str().ok_or("non-utf8 db path")?;
    let ws_str = ws.to_str().ok_or("non-utf8 workspace")?;
    let bin = env!("CARGO_BIN_EXE_cs-eureka");

    let out = Command::new(bin)
        .env("CS_EUREKA_RECEIPT_SPINE", "off")
        .args([
            "export-tenet-receipt",
            "--db",
            missing_str,
            "--workspace-root",
            ws_str,
            "--live",
            "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "expected exit 0 when CS_EUREKA_RECEIPT_SPINE=off with missing --db, got {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["status"], "disabled_by_env");
    assert!(!ws.join("memory/eureka_receipts").exists());

    // Also verify populated DB with zero verdicts returns DisabledByEnv when CS_EUREKA_RECEIPT_SPINE=0.
    let empty_db = tmp.path().join("empty_no_verdicts.db");
    let writer = EurekaLedgerWriter::open_exclusive(&empty_db)?;
    drop(writer);
    let empty_str = empty_db.to_str().ok_or("non-utf8 empty db path")?;
    let out_empty = Command::new(bin)
        .env("CS_EUREKA_RECEIPT_SPINE", "0")
        .args([
            "export-tenet-receipt",
            "--db",
            empty_str,
            "--workspace-root",
            ws_str,
            "--json",
        ])
        .output()?;
    assert!(out_empty.status.success());
    let parsed_empty: serde_json::Value = serde_json::from_slice(&out_empty.stdout)?;
    assert_eq!(parsed_empty["ok"], true);
    assert_eq!(parsed_empty["status"], "disabled_by_env");
    assert!(!ws.join("memory/eureka_receipts").exists());
    Ok(())
}
