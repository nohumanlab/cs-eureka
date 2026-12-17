use crate::live_cmds::{cmd_novelty, cmd_sweep};
use crate::{cmd_register, cmd_verify_ledger};
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::schema::{DiscoveryTrack, EurekaExitCode, ModalityScope};
use serde_json::json;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn seed_live_cli_snapshots(root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let snap_root = root.join("snaps");
    fs::create_dir_all(&snap_root)?;
    let mut entries = serde_json::Map::new();
    let mut put = |k: &str, v: serde_json::Value| -> Result<(), Box<dyn Error>> {
        let bytes = serde_json::to_vec(&v)?;
        let (sha, blob) =
            cs_eureka_core::gate1_snapshot::write_atomic_snapshot_blob(&snap_root, &bytes)?;
        let rel = blob.strip_prefix(root)?.to_string_lossy().into_owned();
        entries.insert(
            k.to_owned(),
            json!({"source_id": "test", "query_key": k, "sha256": sha.as_ref(), "rel_path": rel, "bytes": bytes.len(), "ok": true}),
        );
        Ok(())
    };
    put(
        "chembl::targets_batch_v2::0",
        json!({"targets": [
            {"target_chembl_id": "T1", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE1", "syn_type": "GENE_SYMBOL"}]}]},
            {"target_chembl_id": "T2", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE2", "syn_type": "GENE_SYMBOL"}]}]}
        ]}),
    )?;
    put(
        "opentargets::map_targets_v2::0",
        json!({"mapIds": {"mappings": [{"term": "GENE1", "hits": [{"object": {"approvedSymbol": "GENE1", "proteinIds": [{"source": "uniprot_swissprot", "id": "P1"}]}}]}]}}),
    )?;
    put(
        "reactome::up_target::P1",
        json!({"pathways": [{"stId": "R-HSA-1", "entities": {"total": 10}}]}),
    )?;
    put(
        "reactome::up_disease::dis1",
        json!({"pathways": [{"stId": "R-HSA-1", "entities": {"total": 10}}]}),
    )?;
    put(
        "opentargets::evidences_v2::MONDO_1::0",
        json!({"disease": {"evidences": {"rows": [{"datasourceId": "orphanet", "publicationYear": 2021, "publicationDate": "2021-01-01", "score": 0.95, "target": {"approvedSymbol": "GENE1"}}]}}}),
    )?;
    for (did, cid, tid) in [
        ("dr_cand", "C1", "T1"),
        ("dr_dec1", "C2", "T2"),
        ("dr_dec2", "C3", "T2"),
    ] {
        put(
            &format!("chembl::molecule::{cid}"),
            json!({"first_approval": 2015, "max_phase": 4.0}),
        )?;
        put(
            &format!("chembl::mechanism::{cid}"),
            json!({"mechanisms": [{"mec_id": 1, "target_chembl_id": tid}]}),
        )?;
        put(
            &format!("chembl::activity_p5::{cid}"),
            json!({"activities": [{"document_year": 2020, "pchembl_value": 9.0, "target_chembl_id": tid}]}),
        )?;
        put(
            &format!("chembl::warning::{cid}"),
            json!({"drug_warnings": []}),
        )?;
        put(
            &format!("openfda::label::{did}"),
            json!({"results": [{"openfda": {"substance_name": [did], "route": ["ORAL"]}}]}),
        )?;
        put(
            &format!("opentargets::drug::{cid}"),
            json!({"drug": {"drugWarnings": [], "indications": {"rows": []}}}),
        )?;
    }
    let man_path = root.join("manifest.json");
    fs::write(
        &man_path,
        serde_json::to_vec(
            &json!({"schema": "cs-eureka/snapshot-manifest/v2", "protocol_sha256": "x", "entries": entries}),
        )?,
    )?;
    Ok(man_path)
}

fn write_live_cli_protocol(root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let proto_path = root.join("live_proto.json");
    fs::write(
        &proto_path,
        serde_json::to_vec(&json!({
            "schema": "cs-eureka/p3-live-protocol/v1",
            "track": "DrugRepurposingRareDisease",
            "t_cut": "2026-12-14T00:00:00Z",
            "drugs": [
                {"drug_id": "dr_cand", "chembl_id": "C1"},
                {"drug_id": "dr_dec1", "chembl_id": "C2"},
                {"drug_id": "dr_dec2", "chembl_id": "C3"}
            ],
            "diseases": [{"disease_id": "dis1", "mondo_id": "MONDO_1", "name": "Dis1", "pubmed_query_terms": "\"Dis1\"", "causal_genes": [{"symbol": "GENE1"}]}],
            "pairs": [
                {"pair_id": "dr_cand__dis1", "drug_id": "dr_cand", "disease_id": "dis1", "role": "candidate"},
                {"pair_id": "dr_dec1__dis1", "drug_id": "dr_dec1", "disease_id": "dis1", "role": "decoy"},
                {"pair_id": "dr_dec2__dis1", "drug_id": "dr_dec2", "disease_id": "dis1", "role": "decoy"}
            ],
            "scoring_specification": {
                "axes": [
                    {"id": "axis1_mendelian_genetics_and_disamb_lit", "weight": 0.3},
                    {"id": "axis2_selectivity_potency_moa", "weight": 0.25},
                    {"id": "axis3_causal_uniprot_reactome_idf_and_string700", "weight": 0.25},
                    {"id": "axis4_fda_safety_feasibility", "weight": 0.2}
                ],
                "constants": {
                    "mendelian_sources": ["orphanet"], "retroactive_audit_sources": [],
                    "min_mendelian_score": 0.6, "orthogonality_active_threshold": 0.15,
                    "orthogonality_min_active_axes": 3, "orthogonality_under3_penalty": 0.5,
                    "reactome_max_entities": 250, "reactome_total_pathways": 2700.0, "string_min_score": 0.7
                },
                "statistical_tests": {"fdr_alpha": 0.50, "permutation_iterations": 100, "permutation_seed": 42}
            }
        }))?,
    )?;
    Ok(proto_path)
}

fn seed_passed_db(db: &Path, proto_path: &Path) -> Result<(), Box<dyn Error>> {
    let w = EurekaLedgerWriter::open_exclusive(db)?;
    w.record_calibration_cert(
        "cert_pass_t1a",
        "p1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        ModalityScope::Track1AKnownTargetPathway,
        "2024-12-31T23:59:59Z",
        "PASS",
        "csha",
        "rsha",
        "{}",
        "2026-12-14T00:00:00Z",
    )?;
    drop(w);
    cmd_register(&[
        "--track".to_owned(),
        "DrugRepurposingRareDisease".to_owned(),
        "--protocol-file".to_owned(),
        proto_path.to_string_lossy().into_owned(),
        "--protocol-id".to_owned(),
        "p3_e2e".to_owned(),
        "--db".to_owned(),
        db.to_string_lossy().into_owned(),
    ])?;
    Ok(())
}

#[test]
fn cli_live_sweep_enforces_hardlocks_and_caps() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let man_path = seed_live_cli_snapshots(tmp.path())?;
    let proto_path = write_live_cli_protocol(tmp.path())?;
    let db = tmp.path().join("db_lock.db");
    seed_passed_db(&db, &proto_path)?;

    let p_str = proto_path.to_string_lossy().into_owned();
    let m_str = man_path.to_string_lossy().into_owned();
    let d_str = db.to_string_lossy().into_owned();
    let mk_args = |scope: &str, pid: &str, proto: &str, extra: &[&str]| -> Vec<String> {
        let mut v = vec![
            "--live",
            "--scope",
            scope,
            "--protocol-id",
            pid,
            "--protocol-file",
            proto,
            "--manifest",
            &m_str,
            "--db",
            &d_str,
        ];
        v.extend_from_slice(extra);
        v.into_iter().map(str::to_owned).collect()
    };

    let cases = [
        (
            mk_args("FullUnfiltered", "p3_e2e", &p_str, &[]),
            EurekaExitCode::GateBlocked,
        ),
        (
            mk_args("Track1AKnownTargetPathway", "unreg_p3", &p_str, &[]),
            EurekaExitCode::GateBlocked,
        ),
        (
            mk_args(
                "Track1AKnownTargetPathway",
                "p3_e2e",
                &p_str,
                &["--max-candidates", "0"],
            ),
            EurekaExitCode::MalformedPayload,
        ),
        (
            mk_args(
                "Track1AKnownTargetPathway",
                "p3_e2e",
                &p_str,
                &["--t-cut", "2024-12-31T23:59:59Z"],
            ),
            EurekaExitCode::MalformedPayload,
        ),
    ];
    for (args, expected) in cases {
        assert_eq!(
            cmd_sweep(&args).err().map(|e| e.exit_code()),
            Some(expected)
        );
    }

    let bad_proto = tmp.path().join("bad_bio.json");
    fs::write(
        &bad_proto,
        r#"{"track":"DrugRepurposingRareDisease","t_cut":"2026-12-14T00:00:00Z","notes":"ricin screen"}"#,
    )?;
    let bad_args = mk_args(
        "Track1AKnownTargetPathway",
        "p3_e2e",
        &bad_proto.to_string_lossy(),
        &[],
    );
    assert_eq!(
        cmd_sweep(&bad_args).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
    Ok(())
}

#[test]
fn cli_live_sweep_and_novelty_full_e2e_deterministic() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let man_path = seed_live_cli_snapshots(tmp.path())?;
    let proto_path = write_live_cli_protocol(tmp.path())?;
    let db_a = tmp.path().join("db_a.db");
    let db_b = tmp.path().join("db_b.db");
    seed_passed_db(&db_a, &proto_path)?;
    seed_passed_db(&db_b, &proto_path)?;

    let out1 = tmp.path().join("sweep1.json");
    let out2 = tmp.path().join("sweep2.json");
    let sweep_args = |out: &Path, db: &Path| {
        vec![
            "--live".to_owned(),
            "--scope".to_owned(),
            "Track1AKnownTargetPathway".to_owned(),
            "--protocol-id".to_owned(),
            "p3_e2e".to_owned(),
            "--protocol-file".to_owned(),
            proto_path.to_string_lossy().into_owned(),
            "--manifest".to_owned(),
            man_path.to_string_lossy().into_owned(),
            "--out".to_owned(),
            out.to_string_lossy().into_owned(),
            "--db".to_owned(),
            db.to_string_lossy().into_owned(),
        ]
    };
    let res1 = cmd_sweep(&sweep_args(&out1, &db_a))?;
    let res2 = cmd_sweep(&sweep_args(&out2, &db_b))?;
    assert_eq!(res1["results_sha256"], res2["results_sha256"]);
    assert_eq!(fs::read(&out1)?, fs::read(&out2)?);

    let bad_sweep = tmp.path().join("bad_sweep.json");
    let mut sv: serde_json::Value = serde_json::from_slice(&fs::read(&out1)?)?;
    sv["ranked_all"][0]["final_score"] = json!(0.1234);
    fs::write(&bad_sweep, serde_json::to_vec(&sv)?)?;
    let nov_args = |sweep_p: &Path, out_d: &Path| {
        vec![
            "--live".to_owned(),
            "--scope".to_owned(),
            "Track1AKnownTargetPathway".to_owned(),
            "--protocol-id".to_owned(),
            "p3_e2e".to_owned(),
            "--protocol-file".to_owned(),
            proto_path.to_string_lossy().into_owned(),
            "--manifest".to_owned(),
            man_path.to_string_lossy().into_owned(),
            "--sweep-results".to_owned(),
            sweep_p.to_string_lossy().into_owned(),
            "--out".to_owned(),
            out_d.to_string_lossy().into_owned(),
            "--db".to_owned(),
            db_a.to_string_lossy().into_owned(),
        ]
    };
    assert_eq!(
        cmd_novelty(&nov_args(&bad_sweep, &tmp.path().join("nov_bad")))
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );

    let nov_dir = tmp.path().join("nov_ok");
    let nov_res = cmd_novelty(&nov_args(&out1, &nov_dir))?;
    assert_eq!(nov_res["novel_candidate_count"].as_u64(), Some(1));
    let nov_md = fs::read_to_string(nov_dir.join("novelty_dossier.md"))?;
    let nov_json = fs::read_to_string(nov_dir.join("novelty_dossier.json"))?;
    assert!(cs_eureka_core::schema::scan_firewall_markers(&nov_md).is_none());
    assert!(cs_eureka_core::schema::scan_firewall_markers(&nov_json).is_none());
    assert!(nov_md.contains("IN-SILICO CANDIDATE ONLY"));
    assert!(nov_md.contains("auto_deploy: false"));

    let verify = cmd_verify_ledger(&["--db".to_owned(), db_a.to_string_lossy().into_owned()])?;
    assert_eq!(verify["chain_verified"].as_bool(), Some(true));
    let status =
        EurekaLedgerReader::open_readonly(db_a.to_str().ok_or("non-utf8")?)?.verify_ledger()?;
    assert!(status.chain_verified);
    assert_eq!(status.trigger_count, 14);
    assert_eq!(status.table_counts.get("evaluations"), Some(&1));
    assert_eq!(status.table_counts.get("novelty_audits"), Some(&1));
    assert_eq!(status.table_counts.get("verdicts"), Some(&1));
    assert_eq!(status.table_counts.get("causal_weave_links"), Some(&1));
    Ok(())
}
