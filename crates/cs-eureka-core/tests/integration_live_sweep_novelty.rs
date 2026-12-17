use std::error::Error;
use std::fs;
use std::path::Path;

use cs_eureka_core::gate1_snapshot::{SnapshotStore, write_atomic_snapshot_blob};
use cs_eureka_core::gate3_stats::{
    LiveSweepConfig, run_live_sweep_from_store, verify_live_sweep_report_digest,
};
use cs_eureka_core::gate4_novelty::{
    LiveNoveltyConfig, LiveNoveltyDisposition, export_live_novelty_dossier, run_live_novelty_audit,
};
use cs_eureka_core::schema::{
    EurekaExitCode, ModalityScope, NoveltyVerdict, scan_firewall_markers, sha256_hex,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn add_snap(
    snap_root: &Path,
    entries: &mut serde_json::Map<String, Value>,
    key: &str,
    payload: &Value,
) -> Result<(), Box<dyn Error>> {
    let bytes = serde_json::to_vec(payload)?;
    let (sha, blob) = write_atomic_snapshot_blob(snap_root, &bytes)?;
    let rel = blob.strip_prefix(snap_root)?.to_string_lossy().into_owned();
    entries.insert(
        key.to_owned(),
        json!({
            "source_id": key.split("::").next().unwrap_or("test"),
            "query_key": key,
            "sha256": sha.as_ref(),
            "rel_path": rel,
            "bytes": bytes.len(),
            "ok": true
        }),
    );
    Ok(())
}

fn seed_core_pathway_snaps(
    snap_root: &Path,
    entries: &mut serde_json::Map<String, Value>,
) -> Result<(), Box<dyn Error>> {
    add_snap(
        snap_root,
        entries,
        "chembl::targets_batch_v2::0",
        &json!({
            "targets": [
                {"target_chembl_id": "T_NOV", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE_A", "syn_type": "GENE_SYMBOL"}]}]},
                {"target_chembl_id": "T_APP", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE_A", "syn_type": "GENE_SYMBOL"}]}]},
                {"target_chembl_id": "T_CT",  "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE_A", "syn_type": "GENE_SYMBOL"}]}]},
                {"target_chembl_id": "T_LIT", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE_A", "syn_type": "GENE_SYMBOL"}]}]},
                {"target_chembl_id": "T_WEAK","organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE_B", "syn_type": "GENE_SYMBOL"}]}]},
                {"target_chembl_id": "T_DEC", "organism": "Homo sapiens", "target_type": "SINGLE PROTEIN", "target_components": [{"target_component_synonyms": [{"component_synonym": "GENE_D", "syn_type": "GENE_SYMBOL"}]}]}
            ]
        }),
    )?;
    add_snap(
        snap_root,
        entries,
        "opentargets::map_targets_v2::0",
        &json!({
            "mapIds": {
                "mappings": [
                    {"term": "GENE_A", "hits": [{"object": {"approvedSymbol": "GENE_A", "proteinIds": [{"source": "uniprot_swissprot", "id": "P_A"}]}}]},
                    {"term": "GENE_B", "hits": [{"object": {"approvedSymbol": "GENE_B", "proteinIds": [{"source": "uniprot_swissprot", "id": "P_B"}]}}]},
                    {"term": "GENE_D", "hits": [{"object": {"approvedSymbol": "GENE_D", "proteinIds": [{"source": "uniprot_swissprot", "id": "P_D"}]}}]}
                ]
            }
        }),
    )?;
    add_snap(
        snap_root,
        entries,
        "reactome::up_target::P_A",
        &json!({"pathways": [{"stId": "R-HSA-1", "entities": {"total": 12}}]}),
    )?;
    add_snap(
        snap_root,
        entries,
        "reactome::up_disease::rare_dis_1",
        &json!({"pathways": [{"stId": "R-HSA-1", "entities": {"total": 12}}]}),
    )?;
    add_snap(
        snap_root,
        entries,
        "opentargets::evidences_v2::MONDO_RARE1::0",
        &json!({
            "disease": {
                "evidences": {
                    "rows": [
                        {"datasourceId": "orphanet", "publicationYear": 2022, "publicationDate": "2022-04-01", "score": 0.95, "target": {"approvedSymbol": "GENE_A"}}
                    ]
                }
            }
        }),
    )?;
    Ok(())
}

fn seed_drug_and_novelty_snaps(
    snap_root: &Path,
    entries: &mut serde_json::Map<String, Value>,
) -> Result<(), Box<dyn Error>> {
    let drugs = [
        ("drug_novel", "C_NOV", "T_NOV", true),
        ("drug_app", "C_APP", "T_APP", false),
        ("drug_ct", "C_CT", "T_CT", false),
        ("drug_lit", "C_LIT", "T_LIT", false),
        ("drug_weak", "C_WEAK", "T_WEAK", false),
        ("drug_dec1", "C_DEC1", "T_DEC", false),
        ("drug_dec2", "C_DEC2", "T_DEC", false),
        ("drug_dec3", "C_DEC3", "T_DEC", false),
        ("drug_dec4", "C_DEC4", "T_DEC", false),
    ];
    for (did, cid, tid, boxed) in drugs {
        add_snap(
            snap_root,
            entries,
            &format!("chembl::molecule::{cid}"),
            &json!({"first_approval": 2015, "max_phase": 4.0}),
        )?;
        add_snap(
            snap_root,
            entries,
            &format!("chembl::mechanism::{cid}"),
            &json!({"mechanisms": [{"mec_id": 1, "target_chembl_id": tid}]}),
        )?;
        let pval = if did == "drug_weak" { 6.1 } else { 8.9 };
        add_snap(
            snap_root,
            entries,
            &format!("chembl::activity_p5::{cid}"),
            &json!({"activities": [{"document_year": 2020, "pchembl_value": pval, "target_chembl_id": tid}]}),
        )?;
        let warns = if boxed {
            json!({"drug_warnings": [{"warning_type": "Black Box Warning", "warning_class": "hepatotoxicity"}]})
        } else {
            json!({"drug_warnings": []})
        };
        add_snap(
            snap_root,
            entries,
            &format!("chembl::warning::{cid}"),
            &warns,
        )?;
        add_snap(
            snap_root,
            entries,
            &format!("openfda::label::{did}"),
            &json!({"results": [{"openfda": {"substance_name": [did], "route": ["ORAL"]}}]}),
        )?;
        let ot_ind = if cid == "C_APP" {
            json!({"drug": {"drugWarnings": [], "indications": {"rows": [{"disease": {"id": "MONDO_RARE1", "name": "Rare Alpha Syndrome"}, "maxClinicalStage": "APPROVAL"}]}}})
        } else {
            json!({"drug": {"drugWarnings": [], "indications": {"rows": []}}})
        };
        add_snap(
            snap_root,
            entries,
            &format!("opentargets::drug::{cid}"),
            &ot_ind,
        )?;
        if cid == "C_APP" {
            add_snap(
                snap_root,
                entries,
                &format!("chembl::indication::{cid}"),
                &json!({"drug_indications": [{"efo_id": "MONDO:RARE1", "efo_term": "Rare Alpha Syndrome", "max_phase_for_ind": "4.0"}]}),
            )?;
        }
    }
    add_snap(
        snap_root,
        entries,
        "clinicaltrials::novelty_ct_v2::drug_ct__rare_dis_1",
        &json!({
            "studies": [{
                "protocolSection": {
                    "identificationModule": {"nctId": "NCT9990001", "briefTitle": "drug_ct in Rare Alpha Syndrome"},
                    "statusModule": {"startDateStruct": {"date": "2024-03-01"}},
                    "conditionsModule": {"conditions": ["Rare Alpha Syndrome"]},
                    "armsInterventionsModule": {"interventions": [{"name": "drug_ct"}]}
                }
            }]
        }),
    )?;
    add_snap(
        snap_root,
        entries,
        "pubmed::novelty_pm_abs_v2::drug_lit__rare_dis_1",
        &json!([{
            "pmid": "98765432",
            "pubdate": "2023 May 01",
            "title": "drug_lit ameliorates Rare Alpha Syndrome",
            "abstract": "Preclinical study of drug_lit in rare alpha syndrome."
        }]),
    )?;
    Ok(())
}

fn live_protocol_bytes() -> Result<Vec<u8>, Box<dyn Error>> {
    let proto = json!({
        "schema": "cs-eureka/p3-live-protocol/v1",
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2026-12-14T00:00:00Z",
        "t_cut_year": 2026,
        "science_skills_commit": "370f8f33e5bb27dffe8289ea9bdec436686613ce",
        "drugs": [
            {"drug_id": "drug_novel", "chembl_id": "C_NOV", "search_terms": ["drug_novel"]},
            {"drug_id": "drug_app", "chembl_id": "C_APP", "search_terms": ["drug_app"]},
            {"drug_id": "drug_ct", "chembl_id": "C_CT", "search_terms": ["drug_ct"]},
            {"drug_id": "drug_lit", "chembl_id": "C_LIT", "search_terms": ["drug_lit"]},
            {"drug_id": "drug_weak", "chembl_id": "C_WEAK", "search_terms": ["drug_weak"]},
            {"drug_id": "drug_dec1", "chembl_id": "C_DEC1"},
            {"drug_id": "drug_dec2", "chembl_id": "C_DEC2"},
            {"drug_id": "drug_dec3", "chembl_id": "C_DEC3"},
            {"drug_id": "drug_dec4", "chembl_id": "C_DEC4"}
        ],
        "diseases": [{
            "disease_id": "rare_dis_1",
            "mondo_id": "MONDO_RARE1",
            "name": "Rare Alpha Syndrome",
            "pubmed_query_terms": "\"Rare Alpha Syndrome\"",
            "causal_genes": [{"symbol": "GENE_A"}]
        }],
        "pairs": [
            {"pair_id": "drug_novel__rare_dis_1", "drug_id": "drug_novel", "disease_id": "rare_dis_1", "role": "candidate"},
            {"pair_id": "drug_app__rare_dis_1", "drug_id": "drug_app", "disease_id": "rare_dis_1", "role": "candidate"},
            {"pair_id": "drug_ct__rare_dis_1", "drug_id": "drug_ct", "disease_id": "rare_dis_1", "role": "candidate"},
            {"pair_id": "drug_lit__rare_dis_1", "drug_id": "drug_lit", "disease_id": "rare_dis_1", "role": "candidate"},
            {"pair_id": "drug_weak__rare_dis_1", "drug_id": "drug_weak", "disease_id": "rare_dis_1", "role": "candidate"},
            {"pair_id": "drug_dec1__rare_dis_1", "drug_id": "drug_dec1", "disease_id": "rare_dis_1", "role": "decoy"},
            {"pair_id": "drug_dec2__rare_dis_1", "drug_id": "drug_dec2", "disease_id": "rare_dis_1", "role": "decoy"},
            {"pair_id": "drug_dec3__rare_dis_1", "drug_id": "drug_dec3", "disease_id": "rare_dis_1", "role": "decoy"},
            {"pair_id": "drug_dec4__rare_dis_1", "drug_id": "drug_dec4", "disease_id": "rare_dis_1", "role": "decoy"}
        ],
        "scoring_specification": {
            "axes": [
                {"id": "axis1_mendelian_genetics_and_disamb_lit", "weight": 0.30},
                {"id": "axis2_selectivity_potency_moa", "weight": 0.25},
                {"id": "axis3_causal_uniprot_reactome_idf_and_string700", "weight": 0.25},
                {"id": "axis4_fda_safety_feasibility", "weight": 0.20}
            ],
            "constants": {
                "mendelian_sources": ["orphanet"],
                "retroactive_audit_sources": [],
                "min_mendelian_score": 0.60,
                "orthogonality_active_threshold": 0.15,
                "orthogonality_min_active_axes": 3,
                "orthogonality_under3_penalty": 0.50,
                "reactome_max_entities": 250,
                "reactome_total_pathways": 2700.0,
                "string_min_score": 0.70
            },
            "statistical_tests": {
                "fdr_alpha": 0.20,
                "permutation_iterations": 200,
                "permutation_seed": 42
            }
        }
    });
    Ok(serde_json::to_vec(&proto)?)
}

fn build_live_fixture(root: &Path) -> Result<(Vec<u8>, std::path::PathBuf), Box<dyn Error>> {
    let snap_root = root.join("snaps");
    fs::create_dir_all(&snap_root)?;
    let mut entries = serde_json::Map::new();
    seed_core_pathway_snaps(&snap_root, &mut entries)?;
    seed_drug_and_novelty_snaps(&snap_root, &mut entries)?;
    let man_path = root.join("manifest.json");
    fs::write(
        &man_path,
        serde_json::to_vec(&json!({
            "schema": "cs-eureka/snapshot-manifest/v2",
            "protocol_sha256": "live_fixture",
            "science_skills_commit": "370f8f33e5bb27dffe8289ea9bdec436686613ce",
            "entries": entries
        }))?,
    )?;
    Ok((live_protocol_bytes()?, man_path))
}

#[test]
fn live_sweep_caps_and_tamper_checks() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let (proto_bytes, man_path) = build_live_fixture(tmp.path())?;
    let store = SnapshotStore::open_readonly(&tmp.path().join("snaps"), &man_path)?;

    let cap_err = run_live_sweep_from_store(
        &proto_bytes,
        &store,
        &LiveSweepConfig {
            scope: ModalityScope::Track1AKnownTargetPathway,
            max_candidates: 2,
            t_cut_override: None,
        },
    )
    .err()
    .ok_or("exceeding max_candidates must fail")?;
    assert_eq!(cap_err.exit_code(), EurekaExitCode::MalformedPayload);

    let rep = run_live_sweep_from_store(
        &proto_bytes,
        &store,
        &LiveSweepConfig {
            scope: ModalityScope::Track1AKnownTargetPathway,
            max_candidates: 50,
            t_cut_override: None,
        },
    )?;
    let nov_cfg = LiveNoveltyConfig {
        scope: ModalityScope::Track1AKnownTargetPathway,
        top_k: 10,
    };

    let mut tampered = rep.clone();
    tampered.ranked_all[0].final_score = 0.9999;
    assert_eq!(
        verify_live_sweep_report_digest(&tampered)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );

    let mut tampered_alpha = rep.clone();
    tampered_alpha.fdr_alpha = 0.99;
    assert_eq!(
        run_live_novelty_audit(
            "p3_live_test",
            &proto_bytes,
            &tampered_alpha,
            &store,
            &nov_cfg
        )
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );

    let mut tampered_man = rep;
    tampered_man.snapshot_manifest_sha256 = "0000".repeat(16).into();
    assert_eq!(
        run_live_novelty_audit(
            "p3_live_test",
            &proto_bytes,
            &tampered_man,
            &store,
            &nov_cfg
        )
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    Ok(())
}

#[test]
fn live_novelty_fails_closed_on_degraded_primary_upstream_snapshot() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let (proto_bytes, man_path) = build_live_fixture(tmp.path())?;
    let store = SnapshotStore::open_readonly(&tmp.path().join("snaps"), &man_path)?;
    let rep = run_live_sweep_from_store(
        &proto_bytes,
        &store,
        &LiveSweepConfig {
            scope: ModalityScope::Track1AKnownTargetPathway,
            max_candidates: 50,
            t_cut_override: None,
        },
    )?;

    let empty_bytes = b"[]";
    let (sha, blob) = write_atomic_snapshot_blob(&tmp.path().join("snaps"), empty_bytes)?;
    let rel = blob
        .strip_prefix(tmp.path().join("snaps"))?
        .to_string_lossy()
        .into_owned();
    let mut man_val: Value = serde_json::from_slice(&fs::read(&man_path)?)?;
    man_val["entries"]["pubmed::novelty_pm_abs_v2::drug_novel__rare_dis_1"] = json!({
        "source_id": "pubmed",
        "query_key": "pubmed::novelty_pm_abs_v2::drug_novel__rare_dis_1",
        "sha256": sha.as_ref(),
        "rel_path": rel,
        "bytes": empty_bytes.len(),
        "ok": false
    });
    let deg_man = tmp.path().join("manifest_degraded.json");
    fs::write(&deg_man, serde_json::to_vec(&man_val)?)?;
    let deg_store = SnapshotStore::open_readonly(&tmp.path().join("snaps"), &deg_man)?;
    let mut rep_for_deg = rep;
    rep_for_deg.snapshot_manifest_sha256 = deg_store.manifest_sha256().into();
    let err = run_live_novelty_audit(
        "p3_live_test",
        &proto_bytes,
        &rep_for_deg,
        &deg_store,
        &LiveNoveltyConfig {
            scope: ModalityScope::Track1AKnownTargetPathway,
            top_k: 10,
        },
    )
    .err()
    .ok_or("degraded primary novelty snapshot must fail closed")?;
    assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
    Ok(())
}

#[test]
fn live_sweep_and_novelty_deterministic_replay_and_classification() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let (proto_bytes, man_path) = build_live_fixture(tmp.path())?;
    let store = SnapshotStore::open_readonly(&tmp.path().join("snaps"), &man_path)?;
    let cfg = LiveSweepConfig {
        scope: ModalityScope::Track1AKnownTargetPathway,
        max_candidates: 50,
        t_cut_override: None,
    };
    let rep1 = run_live_sweep_from_store(&proto_bytes, &store, &cfg)?;
    let rep2 = run_live_sweep_from_store(&proto_bytes, &store, &cfg)?;
    assert_eq!(rep1.results_sha256, rep2.results_sha256);
    assert_eq!(serde_json::to_vec(&rep1)?, serde_json::to_vec(&rep2)?);
    assert_eq!(rep1.eligible_candidate_count, 5);
    assert_eq!(rep1.eligible_decoy_count, 4);
    assert!(rep1.surviving_hit_count >= 4);

    let nov = run_live_novelty_audit(
        "p3_live_test",
        &proto_bytes,
        &rep1,
        &store,
        &LiveNoveltyConfig {
            scope: ModalityScope::Track1AKnownTargetPathway,
            top_k: 10,
        },
    )?;
    assert_eq!(nov.audited_count, 5);
    assert_eq!(nov.novel_candidate_count, 1);
    assert_eq!(nov.known_control_count, 3);

    let by_id: std::collections::BTreeMap<_, _> = nov
        .entries
        .iter()
        .map(|e| (e.pair_id.as_ref(), e))
        .collect();
    assert_eq!(
        by_id["drug_app__rare_dis_1"].classification,
        LiveNoveltyDisposition::ApprovedIndication
    );
    assert_eq!(
        by_id["drug_app__rare_dis_1"].novelty_verdict,
        Some(NoveltyVerdict::KnownPublished)
    );
    assert_eq!(
        by_id["drug_ct__rare_dis_1"].classification,
        LiveNoveltyDisposition::InClinicalTrial
    );
    assert_eq!(
        by_id["drug_ct__rare_dis_1"].novelty_verdict,
        Some(NoveltyVerdict::ActiveClinicalTrial)
    );
    assert_eq!(
        by_id["drug_lit__rare_dis_1"].classification,
        LiveNoveltyDisposition::KnownInLiterature
    );
    assert_eq!(
        by_id["drug_weak__rare_dis_1"].classification,
        LiveNoveltyDisposition::InsufficientStatisticalEvidence
    );
    assert_eq!(by_id["drug_weak__rare_dis_1"].novelty_verdict, None);

    let novel_ent = by_id["drug_novel__rare_dis_1"];
    assert_eq!(
        novel_ent.classification,
        LiveNoveltyDisposition::CandidateNovelInSilico
    );
    assert_eq!(
        novel_ent.novelty_verdict,
        Some(NoveltyVerdict::CandidateNovelInSilico)
    );
    assert!(novel_ent.safety.black_box_warning);
    assert!(novel_ent.epistemic_disclaimer.contains("NOT wet-lab"));
    assert!(
        novel_ent
            .suggested_wetlab_assay
            .as_deref()
            .is_some_and(|s| s.contains("BLACK BOX WARNING"))
    );

    let out_dir = tmp.path().join("dossier_out");
    let exported = export_live_novelty_dossier(&out_dir, &nov)?;
    let disk_json = fs::read_to_string(exported.json_path.as_ref())?;
    let disk_md = fs::read_to_string(exported.md_path.as_ref())?;
    assert_eq!(
        exported.sha256.as_ref(),
        sha256_hex(disk_json.as_bytes()).as_ref()
    );
    assert!(scan_firewall_markers(&disk_json).is_none());
    assert!(scan_firewall_markers(&disk_md).is_none());
    for expected in [
        "ApprovedIndication",
        "InClinicalTrial",
        "KnownInLiterature",
        "CandidateNovelInSilico",
        "InsufficientStatisticalEvidence",
    ] {
        assert!(disk_md.contains(expected));
    }
    Ok(())
}
