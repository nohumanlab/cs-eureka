use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use cs_eureka_core::gate1_snapshot::{
    SnapshotStore, load_0600_secret_key, write_atomic_snapshot_blob,
};
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::gate3_stats::disease_profile::{DiseaseExtractCfg, extract_disease_profile};
use cs_eureka_core::gate3_stats::profile::{DiseaseSpec, DrugSpec, extract_drug_profile};
use cs_eureka_core::gate3_stats::{ProteinFamilyPolicy, run_backtest_from_store};
use cs_eureka_core::gate4_novelty::{Gate4PairRequest, evaluate_gate4_pair};
use cs_eureka_core::schema::{
    EurekaExitCode, ModalityScope, NoveltyVerdict, parse_pubmed_ymd, parse_ymd_prefix, sha256_hex,
    validate_t_cut_with_year,
};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;

#[test]
fn f4_empty_and_malformed_pubdate_dropped() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("f4_snaps");
    let ev_payload = json!({
        "disease": {
            "evidences": {
                "rows": [
                    {
                        "datasourceId": "orphanet",
                        "publicationYear": null,
                        "publicationDate": "",
                        "score": 0.99,
                        "target": {"approvedSymbol": "FAKE_EMPTY_PD"}
                    },
                    {
                        "datasourceId": "orphanet",
                        "publicationYear": 2020,
                        "publicationDate": "bad-date",
                        "score": 0.99,
                        "target": {"approvedSymbol": "FAKE_BAD_PD"}
                    },
                    {
                        "datasourceId": "orphanet",
                        "publicationYear": null,
                        "publicationDate": "2024-06-15",
                        "score": 0.90,
                        "target": {"approvedSymbol": "RPS19"}
                    },
                    {
                        "datasourceId": "orphanet",
                        "publicationYear": 2024,
                        "publicationDate": "2025-01-10",
                        "score": 0.95,
                        "target": {"approvedSymbol": "POST_TCUT_GENE"}
                    }
                ]
            }
        }
    });
    let ev_bytes = serde_json::to_vec(&ev_payload)?;
    let (ev_sha, ev_blob) = write_atomic_snapshot_blob(&snap_root, &ev_bytes)?;
    let ev_rel = ev_blob
        .strip_prefix(&snap_root)?
        .to_string_lossy()
        .into_owned();
    let man_path = tmp.path().join("manifest.json");
    let man_json = json!({
        "schema": "cs-eureka/snapshot-manifest/v2",
        "protocol_sha256": "deadbeef",
        "entries": {
            "opentargets::evidences_v2::MONDO_TEST::0": {
                "source_id": "opentargets",
                "query_key": "opentargets::evidences_v2::MONDO_TEST::0",
                "sha256": ev_sha.as_ref(),
                "rel_path": ev_rel,
                "bytes": ev_bytes.len(),
                "ok": true
            }
        }
    });
    fs::write(&man_path, serde_json::to_vec(&man_json)?)?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let mut mend_sources = BTreeSet::new();
    mend_sources.insert("orphanet".into());
    let retro_sources = BTreeSet::new();
    let retro_dates = BTreeMap::new();
    let dis_spec = DiseaseSpec {
        disease_id: "test_dis".into(),
        mondo_id: "MONDO_TEST".into(),
        name: "Test rare disease".into(),
        panel: Some("B".into()),
        pubmed_query_terms: "\"diamond-blackfan anemia\"".into(),
        ct_condition: None,
        orphanet_id: None,
        efo_id: None,
        causal_genes: Vec::new(),
        causal_genes_hint: Vec::new(),
    };
    let dis_prof = extract_disease_profile(
        &dis_spec,
        &store,
        &DiseaseExtractCfg {
            mend_sources: &mend_sources,
            retro_sources: &retro_sources,
            min_mend_score: 0.6,
            retro_dates: &retro_dates,
            t_cut_year: 2024,
            t_cut_date_prefix: "2024-12-31",
        },
    )?;
    assert_eq!(dis_prof.audit.undated_dropped, 2);
    assert_eq!(dis_prof.audit.dated_clean_mendelian, 1);
    assert_eq!(dis_prof.audit.dated_dropped_post_tcut, 1);
    assert!(dis_prof.mend_scores.contains_key("RPS19"));
    assert!(!dis_prof.mend_scores.contains_key("FAKE_BAD_PD"));
    Ok(())
}

#[test]
fn pubmed_ymd_rejects_ranges_and_trailing_tokens() {
    assert!(parse_pubmed_ymd(Some("2024 Jan-Dec")).is_none());
    assert!(parse_pubmed_ymd(Some("2024 Jan 15 extra")).is_none());
    assert_eq!(
        parse_pubmed_ymd(Some("2024 May")).as_deref(),
        Some("2024-05-31")
    );
}

#[test]
fn midyear_tcut_blocks_year_only_ot_and_chembl_leaks() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("mid_snaps");
    let ev_bytes = serde_json::to_vec(&json!({
        "disease": {"evidences": {"rows": [
            {"datasourceId": "orphanet", "publicationYear": 2024, "publicationDate": null, "score": 0.9, "target": {"approvedSymbol": "LEAK_Y"}}
        ]}}
    }))?;
    let (ev_sha, ev_blob) = write_atomic_snapshot_blob(&snap_root, &ev_bytes)?;
    let mol_bytes = serde_json::to_vec(&json!({"first_approval": 2024, "max_phase": 4.0}))?;
    let (mol_sha, mol_blob) = write_atomic_snapshot_blob(&snap_root, &mol_bytes)?;
    let mech_bytes = serde_json::to_vec(&json!({"mechanisms": []}))?;
    let (mech_sha, mech_blob) = write_atomic_snapshot_blob(&snap_root, &mech_bytes)?;
    let act_bytes = serde_json::to_vec(
        &json!({"activities": [{"document_year": 2024, "pchembl_value": 8.0, "target_chembl_id": "T1"}]}),
    )?;
    let (act_sha, act_blob) = write_atomic_snapshot_blob(&snap_root, &act_bytes)?;
    let tgt_bytes = serde_json::to_vec(
        &json!({"targets": [{"target_chembl_id": "T1", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE1", "syn_type": "GENE_SYMBOL"}]}]}]}),
    )?;
    let (tgt_sha, tgt_blob) = write_atomic_snapshot_blob(&snap_root, &tgt_bytes)?;
    let null_bytes = b"{}";
    let (null_sha, null_blob) = write_atomic_snapshot_blob(&snap_root, null_bytes)?;
    let rel = |p: &std::path::Path| {
        p.strip_prefix(&snap_root)
            .map(|r| r.to_string_lossy().into_owned())
    };
    let mk_ent = |k: &str, s: &str, r: String, b: usize| json!({"source_id": "s", "query_key": k, "sha256": s, "rel_path": r, "bytes": b, "ok": true});
    let man_path = tmp.path().join("manifest.json");
    fs::write(
        &man_path,
        serde_json::to_vec(&json!({
            "schema": "cs-eureka/snapshot-manifest/v2", "protocol_sha256": "deadbeef",
            "entries": {
                "opentargets::evidences_v2::M_MID::0": mk_ent("opentargets::evidences_v2::M_MID::0", &ev_sha, rel(&ev_blob)?, ev_bytes.len()),
                "chembl::molecule::C_MID": mk_ent("chembl::molecule::C_MID", &mol_sha, rel(&mol_blob)?, mol_bytes.len()),
                "chembl::mechanism::C_MID": mk_ent("chembl::mechanism::C_MID", &mech_sha, rel(&mech_blob)?, mech_bytes.len()),
                "chembl::activity_p5::C_MID": mk_ent("chembl::activity_p5::C_MID", &act_sha, rel(&act_blob)?, act_bytes.len()),
                "chembl::targets_batch_v2::0": mk_ent("chembl::targets_batch_v2::0", &tgt_sha, rel(&tgt_blob)?, tgt_bytes.len()),
                "chembl::warning::C_MID": mk_ent("chembl::warning::C_MID", &null_sha, rel(&null_blob)?, null_bytes.len()),
                "openfda::label::d_mid": mk_ent("openfda::label::d_mid", &null_sha, rel(&null_blob)?, null_bytes.len()),
                "opentargets::drug::C_MID": mk_ent("opentargets::drug::C_MID", &null_sha, rel(&null_blob)?, null_bytes.len())
            }
        }))?,
    )?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let dis_spec = DiseaseSpec {
        disease_id: "d".into(),
        mondo_id: "M_MID".into(),
        name: "D".into(),
        panel: Some("B".into()),
        pubmed_query_terms: "D".into(),
        ct_condition: None,
        orphanet_id: None,
        efo_id: None,
        causal_genes: Vec::new(),
        causal_genes_hint: Vec::new(),
    };
    let mut mend_sources = BTreeSet::new();
    mend_sources.insert("orphanet".into());
    let dprof_mid = extract_disease_profile(
        &dis_spec,
        &store,
        &DiseaseExtractCfg {
            mend_sources: &mend_sources,
            retro_sources: &BTreeSet::new(),
            min_mend_score: 0.6,
            retro_dates: &BTreeMap::new(),
            t_cut_year: 2024,
            t_cut_date_prefix: "2024-06-15",
        },
    )?;
    assert!(!dprof_mid.mend_scores.contains_key("LEAK_Y"));
    let dr_spec = DrugSpec {
        drug_id: "d_mid".into(),
        chembl_id: "C_MID".into(),
        first_approval_year: Some(2024),
        inchikey: None,
        original_indication: None,
        panel: Some("B".into()),
        pubchem_cid: None,
        search_terms: Vec::new(),
    };
    let mut target_map = BTreeMap::new();
    target_map.insert(
        "T1".into(),
        serde_json::from_slice::<serde_json::Value>(&tgt_bytes)?["targets"][0].clone(),
    );
    let dr_mid = extract_drug_profile(
        &dr_spec,
        &store,
        &target_map,
        2024,
        "2024-06-15",
        ProteinFamilyPolicy::default(),
    )?;
    assert!(!dr_mid.pre_tcut_fda);
    assert!(dr_mid.pc_eff.is_empty());
    Ok(())
}

#[test]
fn f4_gate4_midyear_cutoff_filters_partial_dates() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("f4_g4_snaps");
    let pm_bytes = serde_json::to_vec(&json!([
        {"pmid": "1", "pubdate": "2024", "title": "nilotinib dba", "abstract": "diamond-blackfan anemia"},
        {"pmid": "2", "pubdate": "2024 Winter", "title": "nilotinib dba", "abstract": "diamond-blackfan anemia"},
        {"pmid": "3", "pubdate": "2024 May 10", "title": "nilotinib dba", "abstract": "diamond-blackfan anemia"}
    ]))?;
    let (pm_sha, pm_blob) = write_atomic_snapshot_blob(&snap_root, &pm_bytes)?;
    let pm_rel = pm_blob
        .strip_prefix(&snap_root)?
        .to_string_lossy()
        .into_owned();

    let ct_bytes = serde_json::to_vec(&json!({
        "studies": [
            {
                "protocolSection": {
                    "identificationModule": {"nctId": "NCT_LEAK_YM", "briefTitle": "nilotinib in diamond-blackfan"},
                    "statusModule": {"startDateStruct": {"date": "2024-06"}},
                    "conditionsModule": {"conditions": ["diamond-blackfan anemia"]},
                    "armsInterventionsModule": {"interventions": [{"name": "nilotinib"}]}
                }
            },
            {
                "protocolSection": {
                    "identificationModule": {"nctId": "NCT_NON_ISO", "briefTitle": "nilotinib in diamond-blackfan"},
                    "statusModule": {"startDateStruct": {"date": "01-15-2026"}},
                    "conditionsModule": {"conditions": ["diamond-blackfan anemia"]},
                    "armsInterventionsModule": {"interventions": [{"name": "nilotinib"}]}
                }
            }
        ]
    }))?;
    let (ct_sha, ct_blob) = write_atomic_snapshot_blob(&snap_root, &ct_bytes)?;
    let ct_rel = ct_blob
        .strip_prefix(&snap_root)?
        .to_string_lossy()
        .into_owned();

    let man_path = tmp.path().join("manifest.json");
    let man_json = json!({
        "schema": "cs-eureka/snapshot-manifest/v2",
        "protocol_sha256": "deadbeef",
        "entries": {
            "pubmed::novelty_pm_abs_v2::pair_mid": {
                "source_id": "pubmed",
                "query_key": "pubmed::novelty_pm_abs_v2::pair_mid",
                "sha256": pm_sha.as_ref(),
                "rel_path": pm_rel,
                "bytes": pm_bytes.len(),
                "ok": true
            },
            "clinicaltrials::novelty_ct_v2::pair_mid": {
                "source_id": "clinicaltrials",
                "query_key": "clinicaltrials::novelty_ct_v2::pair_mid",
                "sha256": ct_sha.as_ref(),
                "rel_path": ct_rel,
                "bytes": ct_bytes.len(),
                "ok": true
            }
        }
    });
    fs::write(&man_path, serde_json::to_vec(&man_json)?)?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let dis_spec = DiseaseSpec {
        disease_id: "test_dis".into(),
        mondo_id: "MONDO_TEST".into(),
        name: "Test rare disease".into(),
        panel: Some("B".into()),
        pubmed_query_terms: "\"diamond-blackfan anemia\"".into(),
        ct_condition: None,
        orphanet_id: None,
        efo_id: None,
        causal_genes: Vec::new(),
        causal_genes_hint: Vec::new(),
    };
    let drug_spec = DrugSpec {
        drug_id: "nilotinib".into(),
        chembl_id: "CHEMBL255863".into(),
        first_approval_year: Some(2007),
        inchikey: None,
        original_indication: None,
        panel: Some("A".into()),
        pubchem_cid: None,
        search_terms: vec!["nilotinib".into()],
    };
    let g4 = evaluate_gate4_pair(
        &Gate4PairRequest {
            pair_id: "pair_mid",
            panel: "A",
            drug: &drug_spec,
            disease: &dis_spec,
            mend_genes: &[],
            crosswalks: &[],
            t_cut_date: "2024-06-15",
        },
        &store,
    )?;
    assert_eq!(g4.pre_tcut_view.pubmed_hits, vec!["3".into()]);
    assert_eq!(g4.pre_tcut_view.clinicaltrials_hits, [] as [Box<str>; 0]);
    assert_eq!(g4.pre_tcut_view.verdict, NoveltyVerdict::KnownPublished);
    Ok(())
}

#[test]
fn f4_malformed_tcut_and_scoring_bounds_fail_closed() -> Result<(), Box<dyn Error>> {
    assert!(parse_ymd_prefix("").is_none());
    assert!(parse_ymd_prefix("   ").is_none());
    assert!(parse_ymd_prefix("2024").is_none());
    assert!(parse_ymd_prefix("2024-13-01").is_none());
    assert_eq!(parse_ymd_prefix("2024-12-31T23:59:59Z"), Some("2024-12-31"));
    assert!(validate_t_cut_with_year("2024-12-31T23:59:59Z", 2024).is_ok());
    assert_eq!(
        validate_t_cut_with_year("short", 2024)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("f4_bad_snaps");
    fs::create_dir_all(&snap_root)?;
    let man_path = tmp.path().join("manifest.json");
    fs::write(
        &man_path,
        r#"{"schema":"cs-eureka/snapshot-manifest/v2","protocol_sha256":"deadbeef","entries":{}}"#,
    )?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let bad_tcut_proto = json!({
        "schema": "cs-eureka/p1-protocol/v2",
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2024",
        "t_cut_year": 2024,
        "drugs": [],
        "diseases": [],
        "panel_a": {"positives": [], "decoys": []},
        "panel_b": {"positives": [], "decoys": []},
        "scoring_specification": {
            "axes": [
                {"id": "axis1_mendelian_genetics_and_disamb_lit", "weight": 0.3},
                {"id": "axis2_selectivity_potency_moa", "weight": 0.25},
                {"id": "axis3_causal_uniprot_reactome_idf_and_string700", "weight": 0.25},
                {"id": "axis4_fda_safety_feasibility", "weight": 0.2}
            ],
            "constants": {
                "mendelian_sources": ["orphanet"],
                "retroactive_audit_sources": [],
                "min_mendelian_score": 0.6,
                "orthogonality_active_threshold": 0.15,
                "orthogonality_min_active_axes": 3,
                "orthogonality_under3_penalty": 0.5,
                "reactome_max_entities": 250,
                "reactome_total_pathways": 2700.0,
                "string_min_score": 0.7
            },
            "statistical_tests": {
                "fdr_alpha": 0.05,
                "permutation_iterations": 100,
                "permutation_seed": 42
            },
            "calibration_pass_gates": {
                "combined_min_auroc": 0.75,
                "panel_b_min_auroc": 0.75,
                "combined_min_recall_at_10": 0.5,
                "panel_b_min_recall_at_5_or_10": {"recall_at_5": 0.4, "recall_at_10": 0.5},
                "max_empirical_decoy_fpr_at_q05_panel_a": 0.05,
                "max_empirical_decoy_fpr_at_q05_panel_b": 0.05,
                "min_gate4_current_2026_catch_rate": 1.0
            }
        }
    });
    assert_eq!(
        run_backtest_from_store(&serde_json::to_vec(&bad_tcut_proto)?, &store)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let mut bad_denom = bad_tcut_proto;
    bad_denom["t_cut"] = json!("2024-12-31T23:59:59Z");
    bad_denom["scoring_specification"]["constants"]["reactome_total_pathways"] = json!(10.0);
    assert_eq!(
        run_backtest_from_store(&serde_json::to_vec(&bad_denom)?, &store)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    Ok(())
}

#[test]
fn f5_ledger_symlink_uri_and_tx_rollback() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let dangling_target = tmp.path().join("never_created.db");
    let dangling_link = tmp.path().join("dangling_eureka.db");
    std::os::unix::fs::symlink(&dangling_target, &dangling_link)?;
    assert_eq!(
        EurekaLedgerWriter::open_exclusive(&dangling_link)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert!(
        !dangling_target.exists(),
        "open_exclusive followed dangling symlink"
    );
    assert_eq!(
        EurekaLedgerReader::open_readonly(dangling_link.to_str().ok_or("non-utf8")?)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert_eq!(
        EurekaLedgerWriter::open_exclusive(&PathBuf::from("file:/tmp/bad_writer.db"))
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );

    let tx_db = tmp.path().join("tx_test.db");
    let writer = EurekaLedgerWriter::open_exclusive(&tx_db)?;
    let nan_res = writer.record_verdict_and_weave(
        "verd_nan",
        "p1",
        "pair_nan",
        ModalityScope::Track1AKnownTargetPathway,
        "CandidateNovelInSilico",
        f64::NAN,
        "sha",
        "2026-12-13T18:00:00Z",
        "cs-eureka-engine",
        "e0",
    );
    assert_eq!(
        nan_res.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    drop(writer);

    let multi_uri = format!("file:{}?mode=ro&mode=rw", tx_db.display());
    assert_eq!(
        EurekaLedgerReader::open_readonly(&multi_uri)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert_eq!(
        EurekaLedgerReader::open_readonly("file:/tmp/%73ecrets.db?mode=ro")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );

    let seed_conn = Connection::open(&tx_db)?;
    seed_conn.execute(
        "INSERT INTO causal_weave_links (weave_id, causal_parent_owner, causal_parent_hash, source_meta_blob, source_meta_digest, created_utc, prev_hash, record_hash)
         VALUES ('wv_verd_tx', 'cs-eureka-engine', 'e0', '{}', 'd', '2026-12-13T18:00:00Z', 'prev', 'rec_conflict')",
        [],
    )?;
    drop(seed_conn);

    let writer2 = EurekaLedgerWriter::open_exclusive(&tx_db)?;
    let tx_fail = writer2.record_verdict_and_weave(
        "verd_tx",
        "p1",
        "pair_tx",
        ModalityScope::Track1AKnownTargetPathway,
        "KnownPublished",
        0.01,
        "sha",
        "2026-12-13T18:00:01Z",
        "cs-eureka-engine",
        "e0",
    );
    assert!(tx_fail.is_err());
    drop(writer2);

    let check_conn = Connection::open(&tx_db)?;
    let v_count: i64 = check_conn.query_row("SELECT COUNT(*) FROM verdicts", [], |r| r.get(0))?;
    assert_eq!(v_count, 0, "verdicts row leaked without rollback");
    Ok(())
}

#[test]
fn f6_0600_relative_vault_and_concurrent_blobs() -> Result<(), Box<dyn Error>> {
    for bad_rel in ["vault/api.key", "memory/api.key", "./vault/secret.conf"] {
        assert_eq!(
            load_0600_secret_key(&PathBuf::from(bad_rel), "API_KEY")
                .err()
                .map(|e| e.exit_code()),
            Some(EurekaExitCode::ConfigOrReplica)
        );
    }

    let tmp = TempDir::new()?;
    let conc_dir = tmp.path().join("conc_snaps");
    let shared_bytes = b"{\"concurrent_test\":1}\n";
    let expected_blob_sha = sha256_hex(shared_bytes);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(scope.spawn(|| write_atomic_snapshot_blob(&conc_dir, shared_bytes)));
        }
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| "thread panicked"))
            .collect::<Vec<_>>()
    });
    for res in results {
        let (sha, _path) = res??;
        assert_eq!(sha.as_ref(), expected_blob_sha.as_ref());
    }
    Ok(())
}
