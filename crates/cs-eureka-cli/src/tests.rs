use super::*;
use cs_eureka_core::schema::{DiscoveryTrack, ModalityScope};
use std::error::Error;
use std::fs;
use tempfile::TempDir;

#[test]
#[allow(clippy::too_many_lines)]
fn cli_register_and_backtest_enforce_gate0_and_tcut() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("cli_test.db");

    let bad_proto = tmp.path().join("bad_pathogen.json");
    fs::write(
        &bad_proto,
        r#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","diseases":[{"name":"Yersinia pestis repurposing"}]}"#,
    )?;
    let args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        bad_proto.to_string_lossy().into_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_register(&args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );

    let mismatch_proto = tmp.path().join("mismatch.json");
    fs::write(
        &mismatch_proto,
        r#"{"track":"FormalMathAlgorithm","t_cut":"2024-12-31T23:59:59Z"}"#,
    )?;
    let mm_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        mismatch_proto.to_string_lossy().into_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_register(&mm_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let bad_tcut = tmp.path().join("bad_tcut.json");
    fs::write(
        &bad_tcut,
        r#"{"track":"DrugRepurposingRareDisease","t_cut":"bad"}"#,
    )?;
    let tc_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        bad_tcut.to_string_lossy().into_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_register(&tc_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let ok_proto = tmp.path().join("ok_proto.json");
    fs::write(
        &ok_proto,
        r#"{"schema":"cs-eureka/p1-protocol/v2","track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","t_cut_year":2024}"#,
    )?;
    let bad_id_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        ok_proto.to_string_lossy().into_owned(),
        "--protocol-id".to_owned(),
        "ricin_test".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_register(&bad_id_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );

    let ok_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        ok_proto.to_string_lossy().into_owned(),
        "--protocol-id".to_owned(),
        "proto_cli_ok".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert!(cmd_register(&ok_args).is_ok());

    let man_path = tmp.path().join("man.json");
    fs::write(
        &man_path,
        r#"{"schema":"cs-eureka/snapshot-manifest/v2","protocol_sha256":"deadbeef","entries":{}}"#,
    )?;
    let bt_args = vec![
        "--protocol-file".to_owned(),
        bad_proto.to_string_lossy().into_owned(),
        "--manifest".to_owned(),
        man_path.to_string_lossy().into_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_backtest(&bt_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    Ok(())
}

#[test]
fn cli_register_protocol_alias_and_tcut_year_type() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("alias_test.db");
    let ok_proto = tmp.path().join("ok_proto.json");
    fs::write(
        &ok_proto,
        r#"{"schema":"cs-eureka/p1-protocol/v2","track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","t_cut_year":2024}"#,
    )?;
    let alias_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        ok_proto.to_string_lossy().into_owned(),
        "--protocol".to_owned(),
        "proto_cli_alias".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert!(cmd_register(&alias_args).is_ok());

    let conflict_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        ok_proto.to_string_lossy().into_owned(),
        "--protocol".to_owned(),
        "proto_a".to_owned(),
        "--protocol-id".to_owned(),
        "proto_b".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_register(&conflict_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let bad_year_proto = tmp.path().join("bad_year_proto.json");
    fs::write(
        &bad_year_proto,
        r#"{"schema":"cs-eureka/p1-protocol/v2","track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","t_cut_year":"2024"}"#,
    )?;
    let bad_year_args = vec![
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        bad_year_proto.to_string_lossy().into_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_register(&bad_year_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    Ok(())
}

#[test]
fn cli_backtest_requires_registration_and_novelty_hardlocks() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("reg_check.db");
    let ok_proto = tmp.path().join("ok_proto.json");
    fs::write(
        &ok_proto,
        r#"{"schema":"cs-eureka/p1-protocol/v2","track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","t_cut_year":2024}"#,
    )?;
    cmd_register(&[
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        ok_proto.to_string_lossy().into_owned(),
        "--protocol-id".to_owned(),
        "proto_cli_ok".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ])?;

    let man_path = tmp.path().join("man.json");
    fs::write(
        &man_path,
        r#"{"schema":"cs-eureka/snapshot-manifest/v2","protocol_sha256":"deadbeef","entries":{}}"#,
    )?;
    let unreg_bt = vec![
        "--protocol-file".to_owned(),
        ok_proto.to_string_lossy().into_owned(),
        "--manifest".to_owned(),
        man_path.to_string_lossy().into_owned(),
        "--protocol".to_owned(),
        "never_registered".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_backtest(&unreg_bt).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );

    let mutated_proto = tmp.path().join("mutated_proto.json");
    fs::write(
        &mutated_proto,
        r#"{"schema":"cs-eureka/p1-protocol/v2","track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","t_cut_year":2024,"extra":"hark"}"#,
    )?;
    let hark_bt = vec![
        "--protocol-file".to_owned(),
        mutated_proto.to_string_lossy().into_owned(),
        "--manifest".to_owned(),
        man_path.to_string_lossy().into_owned(),
        "--protocol".to_owned(),
        "proto_cli_ok".to_owned(),
        "--db".to_owned(),
        db_path.to_string_lossy().into_owned(),
    ];
    assert_eq!(
        cmd_backtest(&hark_bt).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );

    let nov_dir = tmp.path().join("nov_out");
    assert_eq!(
        cmd_novelty(&[
            "--protocol".to_owned(),
            "ricin_nov".to_owned(),
            "--out".to_owned(),
            nov_dir.to_string_lossy().into_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    assert_eq!(
        cmd_novelty(&[
            "--protocol".to_owned(),
            "proto_cli_ok".to_owned(),
            "--out".to_owned(),
            nov_dir.to_string_lossy().into_owned(),
            "--live".to_owned(),
            "--db".to_owned(),
            db_path.to_string_lossy().into_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    Ok(())
}

#[test]
fn cli_collect_enforces_gate0_and_0600_key() {
    assert_eq!(
        cmd_collect(&[
            "--source".to_owned(),
            "alphagenome".to_owned(),
            "--live".to_owned()
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert_eq!(
        cmd_collect(&[
            "--source".to_owned(),
            "openfda".to_owned(),
            "--key-name".to_owned(),
            "LD_PRELOAD".to_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert_eq!(
        cmd_collect(&["--protocol".to_owned(), "ricin_probe".to_owned()])
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    assert_eq!(
        cmd_collect(&["--protocol-id".to_owned(), "ricin_probe".to_owned()])
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    assert_eq!(
        cmd_collect(&[
            "--protocol".to_owned(),
            "proto_a".to_owned(),
            "--protocol-id".to_owned(),
            "proto_b".to_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    assert_eq!(
        cmd_sweep(&["--protocol-id".to_owned(), "ricin_sweep".to_owned()])
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    assert_eq!(
        cmd_sweep(&[
            "--protocol".to_owned(),
            "proto_a".to_owned(),
            "--protocol-id".to_owned(),
            "proto_b".to_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    assert_eq!(
        cmd_novelty(&[
            "--protocol-id".to_owned(),
            "ricin_nov".to_owned(),
            "--out".to_owned(),
            "/tmp/unused_nov_out".to_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    assert_eq!(
        cmd_novelty(&[
            "--protocol".to_owned(),
            "proto_a".to_owned(),
            "--protocol-id".to_owned(),
            "proto_b".to_owned(),
            "--out".to_owned(),
            "/tmp/unused_nov_out".to_owned(),
        ])
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
}

#[test]
fn persist_backtest_to_ledger_rolls_back_on_duplicate_scope() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let tx_db = tmp.path().join("bt_tx.db");
    let mk_metrics = || cs_eureka_core::gate3_stats::scorer::RankingMetrics {
        total_pairs: 0,
        positives: 0,
        decoys: 0,
        auroc: 0.0,
        auprc: 0.0,
        recall_at_5: 0.0,
        recall_at_10: 0.0,
        positive_ranks: std::collections::BTreeMap::new(),
    };
    let mk_fdr = || cs_eureka_core::gate3_stats::coupled_null::FdrSummary {
        positive_fdr_hits: 0,
        positive_total: 0,
        decoy_false_positives_at_q05: 0,
        decoy_total: 0,
        empirical_decoy_fpr_at_q05: 0.0,
    };
    let mk_cert = |scope: ModalityScope| cs_eureka_core::gate3_stats::ScopeCalibrationCert {
        scope,
        panel_a: mk_metrics(),
        panel_a_fdr: mk_fdr(),
        panel_b_holdout: mk_metrics(),
        panel_b_fdr: mk_fdr(),
        combined: mk_metrics(),
        combined_fdr: mk_fdr(),
        gate_checks: cs_eureka_core::gate3_stats::GateChecksSummary {
            checks: std::collections::BTreeMap::new(),
            all_passed: false,
        },
        verdict: "NEEDS_RECALIBRATION".into(),
    };
    let dup_scope_report = cs_eureka_core::gate3_stats::BacktestCalibrationReport {
        schema: "cs-eureka/backtest-report/v3".into(),
        track: DiscoveryTrack::DrugRepurposingRareDisease,
        t_cut: "2024-12-31T23:59:59Z".into(),
        science_skills_commit: "370f8f33e5bb27dffe8289ea9bdec436686613ce".into(),
        protocol_sha256: "aaaa".into(),
        snapshot_manifest_sha256: "bbbbbbbbbbbbbbbb".into(),
        results_sha256: "cccc".into(),
        cert_sha256: "dddd".into(),
        snapshots_verified: 0,
        full_unfiltered: mk_cert(ModalityScope::FullUnfiltered),
        track1a_known_target_pathway: mk_cert(ModalityScope::FullUnfiltered),
        naive_combined_auroc: 0.0,
        leakage_audit_combined:
            cs_eureka_core::gate3_stats::disease_profile::TemporalLeakageAudit::default(),
        gate4_caught_count: 0,
        gate4_total_positives: 0,
        gate4_catch_rate: 0.0,
        gate4_decoy_false_hits: 0,
        gate4_results: Vec::new(),
        ranked_combined: Vec::new(),
    };
    assert!(persist_backtest_to_ledger(&tx_db, "dup_p", &dup_scope_report).is_err());
    let reader = EurekaLedgerReader::open_readonly(tx_db.to_str().ok_or("non-utf8")?)?;
    let status = reader.verify_ledger()?;
    assert_eq!(status.table_counts.get("snapshot_manifests"), Some(&0));
    assert_eq!(status.table_counts.get("evaluations"), Some(&0));
    assert_eq!(status.table_counts.get("calibration_certs"), Some(&0));
    Ok(())
}

#[test]
fn cli_export_tenet_receipt_dry_run_live_and_verify() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("cli_tenet.db");
    let writer = EurekaLedgerWriter::open_exclusive(&db_path)?;
    let reg_hash = writer.record_protocol_registration(
        "proto_cli_tenet",
        DiscoveryTrack::DrugRepurposingRareDisease,
        "2024-12-31T23:59:59Z",
        &"a".repeat(64),
        &"b".repeat(64),
        "{}",
        "2026-12-14T10:00:00Z",
    )?;
    let _ = writer.record_verdict_and_weave(
        "verd_cli_1",
        "proto_cli_tenet",
        "drug_cli__dis_cli",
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
    let db_uri = format!("file:{}?mode=ro", db_path.display());

    // 1. Default (--dry-run) -> zero writes.
    let dry_res = cmd_export_tenet_receipt(&[
        "--db".to_owned(),
        db_uri.clone(),
        "--workspace-root".to_owned(),
        ws.to_string_lossy().into_owned(),
    ])?;
    assert_eq!(dry_res["status"], "dry_run");
    assert!(!ws.join("memory/eureka_receipts").exists());

    // 2. --live -> writes 0444 dropbox file and --verify passes.
    let live_res = cmd_export_tenet_receipt(&[
        "--db".to_owned(),
        db_uri,
        "--workspace-root".to_owned(),
        ws.to_string_lossy().into_owned(),
        "--filename".to_owned(),
        "cli_001.json".to_owned(),
        "--live".to_owned(),
    ])?;
    assert_eq!(live_res["status"], "written");
    let written_path = live_res["path"].as_str().ok_or("missing path")?;
    let verify_res = cmd_export_tenet_receipt(&["--verify".to_owned(), written_path.to_owned()])?;
    assert_eq!(verify_res["verified"], true);
    assert_eq!(verify_res["auto_deploy"], false);
    Ok(())
}
