use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use cs_eureka_core::gate1_snapshot::{SnapshotStore, write_atomic_snapshot_blob};
use cs_eureka_core::gate3_stats::disease_profile::{
    DiseaseProfile, TemporalLeakageAudit, compute_string_hi_deg, load_string_edges,
    load_string_edges_with_bounds,
};
use cs_eureka_core::gate3_stats::profile::{
    DrugProfile, DrugSpec, RouteFeasibility, clamp01, extract_drug_profile, load_target_info_map,
};
use cs_eureka_core::gate3_stats::scorer::{ScoringContext, ScoringParams, score_pair};
use cs_eureka_core::gate3_stats::{
    DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL, DEFAULT_STRING_2HOP_MIN_SCORE,
    DEFAULT_STRING_2HOP_MOA_WEIGHT, DEFAULT_STRING_2HOP_OFFTARGET_WEIGHT, LiveSweepConfig,
    MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT, MAX_STRING_2HOP_MOA_WEIGHT,
    MAX_STRING_2HOP_OFFTARGET_WEIGHT, MAX_STRING_EDGES, MAX_STRING_NODES, ProteinFamilyPolicy,
    STRING_2HOP_MIN_HUB_DAMP, run_backtest_from_store, run_live_sweep_from_store,
};
use cs_eureka_core::schema::{EurekaExitCode, ModalityScope, count_to_f64};
use serde_json::{Value, json};
use tempfile::TempDir;

fn add_json_snap(
    snap_root: &Path,
    entries: &mut serde_json::Map<String, Value>,
    key: &str,
    payload: &Value,
) -> Result<(), Box<dyn Error>> {
    add_bytes_snap(snap_root, entries, key, &serde_json::to_vec(payload)?)
}

fn add_bytes_snap(
    snap_root: &Path,
    entries: &mut serde_json::Map<String, Value>,
    key: &str,
    bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    let (sha, blob) = write_atomic_snapshot_blob(snap_root, bytes)?;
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

fn build_manifest(
    root: &Path,
    entries: &serde_json::Map<String, Value>,
) -> Result<PathBuf, Box<dyn Error>> {
    let man_path = root.join("manifest.json");
    fs::write(
        &man_path,
        serde_json::to_vec(&json!({
            "schema": "cs-eureka/snapshot-manifest/v2",
            "protocol_sha256": "p3c_test",
            "science_skills_commit": "370f8f33e5bb27dffe8289ea9bdec436686613ce",
            "entries": entries
        }))?,
    )?;
    Ok(man_path)
}

fn target_entry(tid: &str, organism: &str, target_type: &str, symbols: &[&str]) -> Value {
    let comps: Vec<Value> = symbols
        .iter()
        .map(|s| json!({"target_component_synonyms": [{"component_synonym": *s, "syn_type": "GENE_SYMBOL"}]}))
        .collect();
    json!({
        "target_chembl_id": tid,
        "organism": organism,
        "target_type": target_type,
        "target_components": comps
    })
}

fn seed_drug_snaps(
    snap_root: &Path,
    entries: &mut serde_json::Map<String, Value>,
    drug_id: &str,
    chembl_id: &str,
    mech_tid: &str,
    act_tid: Option<(&str, f64)>,
) -> Result<(), Box<dyn Error>> {
    let acts = match act_tid {
        Some((tid, pval)) => {
            json!({"activities": [{"document_year": 2021, "pchembl_value": pval, "target_chembl_id": tid}]})
        }
        None => json!({"activities": []}),
    };
    for (key, val) in [
        (
            format!("chembl::molecule::{chembl_id}"),
            json!({"first_approval": 2019, "max_phase": 4.0}),
        ),
        (
            format!("chembl::mechanism::{chembl_id}"),
            json!({"mechanisms": [{"mec_id": 1, "target_chembl_id": mech_tid}]}),
        ),
        (format!("chembl::activity_p5::{chembl_id}"), acts),
        (
            format!("chembl::warning::{chembl_id}"),
            json!({"drug_warnings": []}),
        ),
        (
            format!("openfda::label::{drug_id}"),
            json!({"results": [{"openfda": {"substance_name": [drug_id], "route": ["ORAL"]}}]}),
        ),
        (
            format!("opentargets::drug::{chembl_id}"),
            json!({"drug": {"drugWarnings": [], "indications": {"rows": []}}}),
        ),
    ] {
        add_json_snap(snap_root, entries, &key, &val)?;
    }
    Ok(())
}

fn mk_drug_spec(did: &str, cid: &str) -> DrugSpec {
    DrugSpec {
        drug_id: did.into(),
        chembl_id: cid.into(),
        first_approval_year: Some(2019),
        inchikey: None,
        original_indication: None,
        panel: None,
        pubchem_cid: None,
        search_terms: Vec::new(),
    }
}

fn seed_family_fixture(snap_root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mut entries = serde_json::Map::new();
    add_json_snap(
        snap_root,
        &mut entries,
        "chembl::targets_batch_v2::0",
        &json!({
            "targets": [
                target_entry("T_FGFR3", "Homo sapiens", "SINGLE PROTEIN", &["FGFR3"]),
                target_entry("T_PDE4B", "Homo sapiens", "SINGLE PROTEIN", &["PDE4B"]),
                target_entry("T_G1", "Homo sapiens", "SINGLE PROTEIN", &["G1"]),
                target_entry("T_FAM3", "Homo sapiens", "PROTEIN FAMILY", &["PDE4A", "PDE4B", "PDE4D"]),
                target_entry("T_FAM4_DUP", "Homo sapiens", "PROTEIN FAMILY", &["FGFR1", "FGFR1", "FGFR2", "FGFR3", "FGFR4"]),
                target_entry("T_FAM6", "Homo sapiens", "PROTEIN FAMILY", &["G1", "G2", "G3", "G4", "G5", "G6", "G6"]),
                target_entry("T_FAM7_OVER", "Homo sapiens", "PROTEIN FAMILY", &["G1", "G2", "G3", "G4", "G5", "G6", "G7"]),
                target_entry("T_FAM_MOUSE", "Mus musculus", "PROTEIN FAMILY", &["Fgfr1", "Fgfr2", "Fgfr3", "Fgfr4"])
            ]
        }),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fam3",
        "C_FAM3",
        "T_FAM3",
        Some(("T_PDE4B", 8.2)),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fgfr",
        "C_FGFR",
        "T_FAM4_DUP",
        Some(("T_FGFR3", 8.8)),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fam6",
        "C_FAM6",
        "T_FAM6",
        Some(("T_G1", 7.8)),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fam_weak",
        "C_FAM_WEAK",
        "T_FAM4_DUP",
        Some(("T_FGFR3", 6.6)),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fam_zero",
        "C_FAM_ZERO",
        "T_FAM3",
        None,
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fam_dir",
        "C_FAM_DIR",
        "T_FAM3",
        Some(("T_FAM3", 7.5)),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_fam7",
        "C_FAM7",
        "T_FAM7_OVER",
        Some(("T_G1", 9.0)),
    )?;
    seed_drug_snaps(
        snap_root,
        &mut entries,
        "d_mouse",
        "C_MOUSE",
        "T_FAM_MOUSE",
        None,
    )?;
    build_manifest(snap_root.parent().ok_or("missing parent")?, &entries)
}

#[test]
fn protein_family_subunits_dedup_dilution_and_pc_inheritance() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("snaps");
    fs::create_dir_all(&snap_root)?;
    let man_path = seed_family_fixture(&snap_root)?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let targets = load_target_info_map(&store)?;
    let def = ProteinFamilyPolicy::default();

    let p3 = extract_drug_profile(
        &mk_drug_spec("d_fam3", "C_FAM3"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(p3.has_curated_human_protein_target && (p3.moa_family_w["PDE4A"] - 1.0).abs() < 1e-12);

    let p4 = extract_drug_profile(
        &mk_drug_spec("d_fgfr", "C_FGFR"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(p4.has_curated_human_protein_target && p4.moa_syms.len() == 4);
    assert!((p4.moa_family_w["FGFR3"] - 0.5).abs() < 1e-12);
    assert!((p4.pc_eff["FGFR1"] - 8.8).abs() < 1e-12 && (p4.pc_eff["FGFR4"] - 8.8).abs() < 1e-12);

    let p6 = extract_drug_profile(
        &mk_drug_spec("d_fam6", "C_FAM6"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(p6.has_curated_human_protein_target && p6.moa_syms.len() == 6);
    assert!((p6.moa_family_w["G1"] - 0.45).abs() < 1e-12);

    let pdir = extract_drug_profile(
        &mk_drug_spec("d_fam_dir", "C_FAM_DIR"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(pdir.has_curated_human_protein_target && pdir.moa_syms.contains("PDE4D"));
    Ok(())
}

#[test]
fn protein_family_oversized_nonhuman_and_disabled_fail_closed() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("snaps");
    fs::create_dir_all(&snap_root)?;
    let man_path = seed_family_fixture(&snap_root)?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let targets = load_target_info_map(&store)?;
    let def = ProteinFamilyPolicy::default();

    let p7 = extract_drug_profile(
        &mk_drug_spec("d_fam7", "C_FAM7"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(!p7.has_curated_human_protein_target && p7.moa_syms.is_empty());

    let p_weak = extract_drug_profile(
        &mk_drug_spec("d_fam_weak", "C_FAM_WEAK"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(!p_weak.has_curated_human_protein_target && p_weak.moa_syms.is_empty());

    let p_zero = extract_drug_profile(
        &mk_drug_spec("d_fam_zero", "C_FAM_ZERO"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(!p_zero.has_curated_human_protein_target);

    let p_weak_open = extract_drug_profile(
        &mk_drug_spec("d_fam_weak", "C_FAM_WEAK"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        ProteinFamilyPolicy {
            max_subunits: 6,
            min_pchembl: 0.0,
        },
    )?;
    assert!(p_weak_open.has_curated_human_protein_target);

    let p_mouse = extract_drug_profile(
        &mk_drug_spec("d_mouse", "C_MOUSE"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        def,
    )?;
    assert!(!p_mouse.has_curated_human_protein_target);

    let p4_disabled = extract_drug_profile(
        &mk_drug_spec("d_fgfr", "C_FGFR"),
        &store,
        &targets,
        2026,
        "2026-12-14",
        ProteinFamilyPolicy {
            max_subunits: 0,
            min_pchembl: DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL,
        },
    )?;
    assert!(!p4_disabled.has_curated_human_protein_target);

    for bad_pol in [
        ProteinFamilyPolicy {
            max_subunits: MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT + 1,
            min_pchembl: 7.0,
        },
        ProteinFamilyPolicy {
            max_subunits: 6,
            min_pchembl: 5.5,
        },
        ProteinFamilyPolicy {
            max_subunits: 6,
            min_pchembl: 10.1,
        },
        ProteinFamilyPolicy {
            max_subunits: 6,
            min_pchembl: f64::NAN,
        },
    ] {
        let err = extract_drug_profile(
            &mk_drug_spec("d_fgfr", "C_FGFR"),
            &store,
            &targets,
            2026,
            "2026-12-14",
            bad_pol,
        )
        .err()
        .ok_or("out-of-bounds family policy must fail closed")?;
        assert_eq!(err.exit_code(), EurekaExitCode::MalformedPayload);
    }
    Ok(())
}

fn mk_test_drug_prof(sym: &str, is_moa: bool) -> DrugProfile {
    let mut moa_syms = BTreeSet::new();
    let mut moa_family_w = BTreeMap::new();
    if is_moa {
        moa_syms.insert(sym.into());
        moa_family_w.insert(sym.into(), 1.0);
    }
    DrugProfile {
        drug_id: "dr".into(),
        chembl_id: "C1".into(),
        parent_chembl_id: "C1".into(),
        pre_tcut_fda: true,
        route_feasibility: RouteFeasibility::Systemic,
        black_box_warning: false,
        has_curated_human_protein_target: is_moa,
        moa_syms,
        moa_family_w,
        pc_eff: BTreeMap::from([(sym.into(), 8.5)]),
        inv_prom_norm: 1.0,
        t_sel: vec![sym.into()],
        typical_a2_linked: 0.9,
        base_feas: 0.85,
    }
}

fn mk_test_dis_prof(gene: &str) -> DiseaseProfile {
    DiseaseProfile {
        disease_id: "dis".into(),
        mondo_id: "MONDO_1".into(),
        panel: "live".into(),
        has_curated_mendelian_gene: true,
        mend_scores: BTreeMap::from([(gene.into(), 0.95)]),
        undated_assoc_scores: BTreeMap::new(),
        undated_known_drugs: BTreeMap::new(),
        audit: TemporalLeakageAudit::default(),
    }
}

fn default_scoring_params() -> ScoringParams {
    ScoringParams {
        weights: (0.30, 0.25, 0.25, 0.20),
        active_threshold: 0.15,
        min_active_axes: 3,
        under3_penalty: 0.50,
        reactome_max_entities: 250,
        reactome_total_pathways: 2700.0,
        string_min_score: 0.70,
        string_2hop_min_score: DEFAULT_STRING_2HOP_MIN_SCORE,
        string_2hop_moa_weight: DEFAULT_STRING_2HOP_MOA_WEIGHT,
        string_2hop_offtarget_weight: DEFAULT_STRING_2HOP_OFFTARGET_WEIGHT,
    }
}

fn seed_2hop_string_store(root: &Path) -> Result<SnapshotStore, Box<dyn Error>> {
    let snap_root = root.join("snaps");
    fs::create_dir_all(&snap_root)?;
    let mut entries = serde_json::Map::new();
    let hdr = "stringId_A\tstringId_B\tpreferredName_A\tpreferredName_B\tncbiTaxonId\tscore";
    let tsv_all = format!(
        "{hdr}\n\
         9606.A\t9606.B\tMAP2K1\tMED_LOW\t9606\t0.850\n\
         9606.B\t9606.C\tMED_LOW\tFGFR3\t9606\t0.950\n\
         9606.D\t9606.E\tMAP2K1\tMED_WEAK\t9606\t0.919\n\
         9606.E\t9606.K\tMED_WEAK\tSUB95_GOAL\t9606\t0.990\n\
         9606.F\t9606.G\tOFF_T\tMED_LOW\t9606\t0.950\n"
    );
    let mut tsv_partners = format!(
        "{hdr}\n\
         9606.A\t9606.B\tMAP2K1\tMED_LOW\t9606\t0.950\n\
         9606.H\t9606.I\tMAP2K1\tHUB20\t9606\t0.950\n\
         9606.I\t9606.J\tHUB20\tHUB_GOAL\t9606\t0.950\n"
    );
    for idx in 0..18 {
        let _ = writeln!(
            tsv_partners,
            "9606.I\t9606.X{idx}\tHUB20\tX{idx}\t9606\t0.950"
        );
    }
    add_bytes_snap(
        &snap_root,
        &mut entries,
        "string::network_v2::all",
        tsv_all.as_bytes(),
    )?;
    add_bytes_snap(
        &snap_root,
        &mut entries,
        "string::network_v2::partners_map2k1",
        tsv_partners.as_bytes(),
    )?;
    let man_path = build_manifest(root, &entries)?;
    Ok(SnapshotStore::open_readonly(&snap_root, &man_path)?)
}

#[test]
fn anti_hub_2hop_string_bridge_and_multi_blob_merge() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let store = seed_2hop_string_store(tmp.path())?;
    let edges = load_string_edges(&store)?;
    assert!((edges["MAP2K1"]["MED_LOW"] - 0.950).abs() < 1e-12);
    let hi_deg = compute_string_hi_deg(&edges, DEFAULT_STRING_2HOP_MIN_SCORE)?;
    assert_eq!(hi_deg["MED_LOW"], 3);
    assert_eq!(hi_deg["HUB20"], 20);

    let params = default_scoring_params();
    let empty_pw = BTreeMap::new();
    let ctx = ScoringContext {
        store: &store,
        target_pathways_up: &empty_pw,
        disease_pathways_up: &empty_pw,
        string_edges: &edges,
        string_hi_deg: &hi_deg,
        params: &params,
    };

    let low = score_pair(
        "low",
        "live",
        true,
        &mk_test_drug_prof("MAP2K1", true),
        &mk_test_dis_prof("FGFR3"),
        &ctx,
    )?;
    let exp_low = DEFAULT_STRING_2HOP_MOA_WEIGHT
        * (0.95 * 0.95)
        * clamp01(
            1.0 / (1.0 + count_to_f64(3)).log2(),
            STRING_2HOP_MIN_HUB_DAMP,
            1.0,
        );
    assert!(low.axis3 > 0.0 && low.axis3 < 1.0);
    assert!((low.axis3 - exp_low).abs() < 1e-5);

    let hub = score_pair(
        "hub",
        "live",
        true,
        &mk_test_drug_prof("MAP2K1", true),
        &mk_test_dis_prof("HUB_GOAL"),
        &ctx,
    )?;
    assert!(low.axis3 > hub.axis3 && hub.axis3 < 0.15);

    let off = score_pair(
        "off",
        "live",
        false,
        &mk_test_drug_prof("OFF_T", false),
        &mk_test_dis_prof("FGFR3"),
        &ctx,
    )?;
    assert!((off.axis3 - 0.0).abs() < 1e-12);

    let weak_params = ScoringParams {
        string_2hop_min_score: 0.96,
        ..params
    };
    let weak_ctx = ScoringContext {
        params: &weak_params,
        ..ctx
    };
    let weak = score_pair(
        "weak",
        "live",
        true,
        &mk_test_drug_prof("MAP2K1", true),
        &mk_test_dis_prof("FGFR3"),
        &weak_ctx,
    )?;
    assert!((weak.axis3 - 0.0).abs() < 1e-12);

    let sub95 = score_pair(
        "sub95",
        "live",
        false,
        &mk_test_drug_prof("MAP2K1", true),
        &mk_test_dis_prof("SUB95_GOAL"),
        &ctx,
    )?;
    assert!((sub95.axis3 - 0.0).abs() < 1e-12);
    Ok(())
}

fn build_live_p3c_fixture(root: &Path) -> Result<(SnapshotStore, Value), Box<dyn Error>> {
    let snap_root = root.join("snaps");
    fs::create_dir_all(&snap_root)?;
    let mut entries = serde_json::Map::new();
    add_json_snap(
        &snap_root,
        &mut entries,
        "chembl::targets_batch_v2::0",
        &json!({
            "targets": [
                target_entry("T_FAM4", "Homo sapiens", "PROTEIN FAMILY", &["FGFR1", "FGFR2", "FGFR3", "FGFR4"]),
                target_entry("T_FGFR3", "Homo sapiens", "SINGLE PROTEIN", &["FGFR3"]),
                target_entry("T_MEK", "Homo sapiens", "SINGLE PROTEIN", &["MAP2K1"]),
                target_entry("T_DEC", "Homo sapiens", "SINGLE PROTEIN", &["DEC_G"])
            ]
        }),
    )?;
    add_json_snap(
        &snap_root,
        &mut entries,
        "opentargets::evidences_v2::MONDO_ACH::0",
        &json!({"disease": {"evidences": {"rows": [
            {"datasourceId": "orphanet", "publicationYear": 2022, "publicationDate": "2022-01-01", "score": 0.95, "target": {"approvedSymbol": "FGFR3"}}
        ]}}}),
    )?;
    let hdr = "stringId_A\tstringId_B\tpreferredName_A\tpreferredName_B\tncbiTaxonId\tscore";
    add_bytes_snap(
        &snap_root,
        &mut entries,
        "string::network_v2::partners_mek",
        format!("{hdr}\n9606.1\t9606.2\tMAP2K1\tGRB2\t9606\t0.960\n9606.2\t9606.3\tGRB2\tFGFR3\t9606\t0.960\n").as_bytes(),
    )?;
    for (did, cid, tid, act) in [
        ("erdafitinib", "CHEMBL3545376", "T_FAM4", ("T_FGFR3", 8.9)),
        ("trametinib", "CHEMBL2103875", "T_MEK", ("T_MEK", 9.0)),
        ("decoy1", "C_DEC1", "T_DEC", ("T_DEC", 8.5)),
        ("decoy2", "C_DEC2", "T_DEC", ("T_DEC", 8.5)),
    ] {
        seed_drug_snaps(&snap_root, &mut entries, did, cid, tid, Some(act))?;
    }
    let man_path = build_manifest(root, &entries)?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let base_consts = json!({
        "mendelian_sources": ["orphanet"],
        "retroactive_audit_sources": [],
        "min_mendelian_score": 0.6,
        "orthogonality_active_threshold": 0.15,
        "orthogonality_min_active_axes": 3,
        "orthogonality_under3_penalty": 0.5,
        "reactome_max_entities": 250,
        "reactome_total_pathways": 2700.0,
        "string_min_score": 0.7
    });
    Ok((store, base_consts))
}

fn live_proto_bytes(consts: &Value) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(serde_json::to_vec(&json!({
        "schema": "cs-eureka/p3-live-protocol/v1",
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2026-12-14T23:59:59Z",
        "t_cut_year": 2026,
        "drugs": [
            {"drug_id": "erdafitinib", "chembl_id": "CHEMBL3545376"},
            {"drug_id": "trametinib", "chembl_id": "CHEMBL2103875"},
            {"drug_id": "decoy1", "chembl_id": "C_DEC1"},
            {"drug_id": "decoy2", "chembl_id": "C_DEC2"}
        ],
        "diseases": [{
            "disease_id": "achondroplasia",
            "mondo_id": "MONDO_ACH",
            "name": "Achondroplasia",
            "pubmed_query_terms": "\"Achondroplasia\""
        }],
        "pairs": [
            {"pair_id": "erdafitinib__achondroplasia", "drug_id": "erdafitinib", "disease_id": "achondroplasia", "role": "candidate"},
            {"pair_id": "trametinib__achondroplasia", "drug_id": "trametinib", "disease_id": "achondroplasia", "role": "candidate"},
            {"pair_id": "decoy1__achondroplasia", "drug_id": "decoy1", "disease_id": "achondroplasia", "role": "decoy"},
            {"pair_id": "decoy2__achondroplasia", "drug_id": "decoy2", "disease_id": "achondroplasia", "role": "decoy"}
        ],
        "scoring_specification": {
            "axes": [
                {"id": "axis1_mendelian_genetics_and_disamb_lit", "weight": 0.3},
                {"id": "axis2_selectivity_potency_moa", "weight": 0.25},
                {"id": "axis3_causal_uniprot_reactome_idf_and_string700", "weight": 0.25},
                {"id": "axis4_fda_safety_feasibility", "weight": 0.2}
            ],
            "constants": consts,
            "statistical_tests": {"fdr_alpha": 0.05, "permutation_iterations": 200, "permutation_seed": 42}
        }
    }))?)
}

fn live_cfg() -> LiveSweepConfig {
    LiveSweepConfig {
        scope: ModalityScope::Track1AKnownTargetPathway,
        max_candidates: 50,
        t_cut_override: None,
    }
}

#[test]
fn live_sweep_recovers_protein_family_and_2hop_with_zero_decoy_fpr() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let (store, base_consts) = build_live_p3c_fixture(tmp.path())?;
    let cfg = live_cfg();
    let proto = live_proto_bytes(&base_consts)?;
    let rep1 = run_live_sweep_from_store(&proto, &store, &cfg)?;
    let rep2 = run_live_sweep_from_store(&proto, &store, &cfg)?;
    assert_eq!(rep1.results_sha256, rep2.results_sha256);
    assert_eq!(rep1.eligible_candidate_count, 2);
    assert!(rep1.fdr_summary.empirical_decoy_fpr_at_q05 <= 0.05);

    let by_id: BTreeMap<_, _> = rep1
        .ranked_all
        .iter()
        .map(|r| (r.pair_id.as_ref(), r))
        .collect();
    assert!(by_id["erdafitinib__achondroplasia"].track1a_eligible);
    assert!((by_id["erdafitinib__achondroplasia"].axis3 - 1.0).abs() < 1e-12);
    assert!(by_id["trametinib__achondroplasia"].axis3 > 0.15);

    let mut disabled = base_consts;
    disabled["max_protein_family_subunits"] = json!(0);
    let rep_dis = run_live_sweep_from_store(&live_proto_bytes(&disabled)?, &store, &cfg)?;
    assert_eq!(rep_dis.eligible_candidate_count, 1);
    assert!(
        rep_dis
            .excluded_out_of_scope
            .iter()
            .any(|r| r.pair_id.as_ref() == "erdafitinib__achondroplasia")
    );
    Ok(())
}

#[test]
fn protocol_constants_out_of_bounds_fail_closed() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let (store, base_consts) = build_live_p3c_fixture(tmp.path())?;
    let cfg = live_cfg();
    for bad_patch in [
        ("max_protein_family_subunits", json!(13)),
        ("min_protein_family_pchembl", json!(5.5)),
        ("min_protein_family_pchembl", json!(10.1)),
        ("string_2hop_min_score", json!(0.69)),
        ("string_2hop_min_score", json!(1.01)),
        ("string_2hop_moa_weight", json!(0.81)),
        ("string_2hop_offtarget_weight", json!(0.51)),
    ] {
        let mut c = base_consts.clone();
        c[bad_patch.0] = bad_patch.1;
        let err = run_live_sweep_from_store(&live_proto_bytes(&c)?, &store, &cfg)
            .err()
            .ok_or("out-of-bounds constant must fail closed")?;
        assert_eq!(err.exit_code(), EurekaExitCode::MalformedPayload);
    }

    let mut rel_consts = base_consts;
    rel_consts["string_min_score"] = json!(0.85);
    rel_consts["string_2hop_min_score"] = json!(0.80);
    let bt_proto = serde_json::to_vec(&json!({
        "schema": "cs-eureka/p1-protocol/v2",
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2024-12-31T23:59:59Z",
        "t_cut_year": 2024,
        "drugs": [], "diseases": [],
        "panel_a": {"positives": [], "decoys": []},
        "panel_b": {"positives": [], "decoys": []},
        "scoring_specification": {
            "axes": [
                {"id": "axis1_mendelian_genetics_and_disamb_lit", "weight": 0.3},
                {"id": "axis2_selectivity_potency_moa", "weight": 0.25},
                {"id": "axis3_causal_uniprot_reactome_idf_and_string700", "weight": 0.25},
                {"id": "axis4_fda_safety_feasibility", "weight": 0.2}
            ],
            "constants": rel_consts,
            "statistical_tests": {"fdr_alpha": 0.05, "permutation_iterations": 100, "permutation_seed": 42},
            "calibration_pass_gates": {
                "combined_min_auroc": 0.75, "panel_b_min_auroc": 0.75, "combined_min_recall_at_10": 0.5,
                "panel_b_min_recall_at_5_or_10": {"recall_at_5": 0.4, "recall_at_10": 0.5},
                "max_empirical_decoy_fpr_at_q05_panel_a": 0.05, "max_empirical_decoy_fpr_at_q05_panel_b": 0.05,
                "min_gate4_current_2026_catch_rate": 1.0
            }
        }
    }))?;
    let bt_err = run_backtest_from_store(&bt_proto, &store)
        .err()
        .ok_or("string_2hop_min_score < string_min_score must fail closed")?;
    assert_eq!(bt_err.exit_code(), EurekaExitCode::MalformedPayload);
    Ok(())
}

#[test]
fn string_graph_bounds_and_2hop_branch_exclusivity() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let store = seed_2hop_string_store(tmp.path())?;
    let edges = load_string_edges_with_bounds(&store, 26, 50)?;
    assert_eq!(edges.len(), 26);
    assert_eq!(edges.values().map(BTreeMap::len).sum::<usize>(), 50);
    for (n_cap, e_cap) in [
        (25, 50),
        (26, 49),
        (0, 50),
        (MAX_STRING_NODES + 1, 50),
        (26, MAX_STRING_EDGES + 1),
    ] {
        let err = load_string_edges_with_bounds(&store, n_cap, e_cap)
            .err()
            .ok_or("STRING capacity violation must fail closed")?;
        assert_eq!(err.exit_code(), EurekaExitCode::MalformedPayload);
    }

    let hi_deg = compute_string_hi_deg(&edges, DEFAULT_STRING_2HOP_MIN_SCORE)?;
    let max_params = ScoringParams {
        string_2hop_moa_weight: MAX_STRING_2HOP_MOA_WEIGHT,
        string_2hop_offtarget_weight: MAX_STRING_2HOP_OFFTARGET_WEIGHT,
        ..default_scoring_params()
    };
    let empty_pw = BTreeMap::new();
    let ctx = ScoringContext {
        store: &store,
        target_pathways_up: &empty_pw,
        disease_pathways_up: &empty_pw,
        string_edges: &edges,
        string_hi_deg: &hi_deg,
        params: &max_params,
    };
    let damp = clamp01(
        1.0 / (1.0 + count_to_f64(3)).log2(),
        STRING_2HOP_MIN_HUB_DAMP,
        1.0,
    );
    let moa = score_pair(
        "mx_moa",
        "live",
        true,
        &mk_test_drug_prof("MAP2K1", true),
        &mk_test_dis_prof("FGFR3"),
        &ctx,
    )?;
    let off = score_pair(
        "mx_off",
        "live",
        false,
        &mk_test_drug_prof("OFF_T", false),
        &mk_test_dis_prof("FGFR3"),
        &ctx,
    )?;
    assert!((moa.axis3 - MAX_STRING_2HOP_MOA_WEIGHT * (0.95 * 0.95) * damp).abs() < 1e-5);
    assert!((off.axis3 - MAX_STRING_2HOP_OFFTARGET_WEIGHT * (0.95 * 0.95) * damp).abs() < 1e-5);
    assert!(moa.axis3 <= 1.0 && off.axis3 <= 1.0);
    Ok(())
}
