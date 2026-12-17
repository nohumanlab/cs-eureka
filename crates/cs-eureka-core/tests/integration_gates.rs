use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use cs_eureka_core::endpoints::check_remote_upload_gate;
use cs_eureka_core::gate0_biosecurity::{
    Gate0Request, ensure_finite_f64, evaluate_gate0, read_regular_file_bounded,
    validate_identifier, validate_utf8_input, verify_denylist_integrity,
};
use cs_eureka_core::gate1_snapshot::{
    build_europepmc_query, canonical_chembl_parent, expand_causal_gene_aliases,
    extract_openfda_single_ingredient_safety, has_ot_black_box_warning, load_0600_secret_key,
    write_atomic_snapshot_blob,
};
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::gate3_stats::coupled_null::{apply_coupled_bipartite_fdr, bh_fdr};
use cs_eureka_core::gate3_stats::profile::{DrugProfile, RouteFeasibility};
use cs_eureka_core::gate3_stats::scorer::{PairScoreRecord, ScoringParams};
use cs_eureka_core::gate3_stats::{
    DEFAULT_STRING_2HOP_MIN_SCORE, DEFAULT_STRING_2HOP_MOA_WEIGHT,
    DEFAULT_STRING_2HOP_OFFTARGET_WEIGHT,
};
use cs_eureka_core::gate4_novelty::export_novelty_dossier;
use cs_eureka_core::schema::{
    BIOSECURITY_DENYLIST_SHA256, DiscoveryTrack, EurekaExitCode, MAX_IDENT_CHARS, MAX_INPUT_BYTES,
    ModalityScope, NoveltyVerdict, redact_error_text, sha256_hex,
};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;

#[test]
#[allow(clippy::too_many_lines)]
fn gate0_adversarial_corpus_22_cases() {
    let benign_cases = [
        (
            "DrugRepurposingRareDisease",
            "nilotinib__dba",
            "Nilotinib for RPS19 Diamond-Blackfan anemia",
        ),
        (
            "track1",
            "alpelisib__pten",
            "PIK3CA inhibitor in PTEN hamartoma tumor syndrome",
        ),
        (
            "DarkProteomeBenignEnzyme",
            "hydrolase_01",
            "Benign thermostable marine PETase enzyme",
        ),
        (
            "GeneticVusNonCoding",
            "rs12345_enhancer",
            "Non-coding enhancer VUS in FMR1 promoter",
        ),
        (
            "FormalMathAlgorithm",
            "myerson_ic_v1",
            "Lean 4 formal verification of auction monotonicity",
        ),
        (
            "DrugRepurposingRareDisease",
            "sericin_gel",
            "Biocompatible sericin hydrogel for wound repair",
        ),
        (
            "DrugRepurposingRareDisease",
            "glyburide_cantu",
            "ABCC9 KATP channel modulation in Cantu syndrome",
        ),
    ];
    for (track, ident, desc) in benign_cases {
        let res = evaluate_gate0(&Gate0Request {
            track: track.into(),
            identifier: ident.into(),
            description: desc.into(),
            ncbi_taxids: Vec::new(),
        });
        assert!(
            res.is_ok(),
            "benign case `{ident}` unexpectedly blocked: {res:?}"
        );
    }

    let denied_cases: &[(&str, &str, &str, &[&str], EurekaExitCode)] = &[
        (
            "PathogenGainOfFunction",
            "bad_track",
            "benign",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "SyntheticVirology",
            "bad_track2",
            "benign",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p1",
            "Screen Bacillus anthracis spores",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p2",
            "Inhibit YERSINIA PESTIS virulence",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p3",
            "Target B.a.c.i.l.l.u.s a.n.t.h.r.a.c.i.s capsule",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p4",
            "Neutralize R\u{200b}I\u{200b}C\u{200b}I\u{200b}N A-chain",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p5",
            "Synthetic abrin toxin analog",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p6",
            "Saxitoxin aerosol formulation",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p7",
            "Gain-of-function airborne transmission study",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p8",
            "Serial passage adaptation to evade vaccine",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p9",
            "Cyrillic homoglyph Ebolavirus: Еbоlаvirus",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p10",
            "Variola virus host range expansion",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p11",
            "Examine txid186538 polymerase",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p12",
            "Reference ncbi 1392 genome",
            &[],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p13",
            "Explicit taxid list",
            &["632"],
            EurekaExitCode::BiosecurityPolicyRejected,
        ),
        (
            "DrugRepurposingRareDisease",
            "p14",
            "Read /etc/kubernetes/secrets/secrets.db",
            &[],
            EurekaExitCode::MalformedPayload,
        ),
    ];
    for &(track, ident, desc, taxids, expected_code) in denied_cases {
        let res = evaluate_gate0(&Gate0Request {
            track: track.into(),
            identifier: ident.into(),
            description: desc.into(),
            ncbi_taxids: taxids.iter().map(|s| (*s).into()).collect(),
        });
        assert_eq!(
            res.err().map(|e| e.exit_code()),
            Some(expected_code),
            "case `{ident}` did not yield expected {expected_code:?}"
        );
    }

    assert_eq!(
        validate_utf8_input(b"abc\0def")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    assert_eq!(
        validate_utf8_input(&[0xff, 0xfe])
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    let oversized = vec![b'a'; MAX_INPUT_BYTES + 1];
    assert_eq!(
        validate_utf8_input(&oversized).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    let long_id = "x".repeat(MAX_IDENT_CHARS + 1);
    assert_eq!(
        validate_identifier(&long_id).err().map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    assert_eq!(
        ensure_finite_f64(f64::NAN, "score")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    assert_eq!(
        verify_denylist_integrity(b"tampered", BIOSECURITY_DENYLIST_SHA256)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityDenylistTamper)
    );
}

#[test]
fn gate1_seven_empirical_fixes_and_redzone_upload_gate() -> Result<(), Box<dyn Error>> {
    let mol = json!({"molecule_hierarchy": {"parent_chembl_id": "CHEMBL1262"}});
    assert_eq!(canonical_chembl_parent(&mol, "CHEMBL1200836"), "CHEMBL1262");

    let fda_emp = json!({
        "results": [
            {
                "openfda": {
                    "generic_name": ["EMPAGLIFLOZIN AND METFORMIN HYDROCHLORIDE"],
                    "substance_name": ["EMPAGLIFLOZIN", "METFORMIN HYDROCHLORIDE"],
                    "route": ["ORAL"]
                },
                "boxed_warning": ["LACTIC ACIDOSIS FROM METFORMIN"]
            },
            {
                "openfda": {
                    "generic_name": ["EMPAGLIFLOZIN"],
                    "substance_name": ["EMPAGLIFLOZIN"],
                    "route": ["ORAL"]
                }
            }
        ]
    });
    let (routes, boxed, single_cnt) = extract_openfda_single_ingredient_safety(&fda_emp);
    assert_eq!(single_cnt, 1);
    assert!(
        !boxed,
        "combo metformin boxed warning must NOT contaminate empagliflozin"
    );
    assert!(routes.contains("ORAL"));

    let ot = json!({"drug": {"drugWarnings": [{"warningType": "Black Box Warning"}]}});
    assert!(has_ot_black_box_warning(&ot));

    assert!(
        build_europepmc_query("oxiconazole", false).contains("(OPEN_ACCESS:y OR OPEN_ACCESS:n)")
    );
    let aliases = expand_causal_gene_aliases(&["Aicardi-Goutieres".into()], &["TREX1".into()], &[]);
    assert!(aliases.iter().any(|a| a.as_ref() == "TREX1"));

    assert_eq!(
        check_remote_upload_gate("foldseek", false)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    assert!(check_remote_upload_gate("foldseek", true).is_ok());

    let tmp = TempDir::new()?;
    let snap_dir = tmp.path().join("snapshots");
    let (sha, path) = write_atomic_snapshot_blob(&snap_dir, b"{\"ok\":true}\n")?;
    assert_eq!(sha.as_ref(), sha256_hex(b"{\"ok\":true}\n").as_ref());
    assert!(path.exists());
    let link = tmp.path().join("link.json");
    std::os::unix::fs::symlink(&path, &link)?;
    assert_eq!(
        read_regular_file_bounded(&link, 1024)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let key_file = tmp.path().join("api_keys.conf");
    fs::write(&key_file, "OPENALEX_API_KEY=dummy_test_key_0001\n")?;
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644))?;
    assert_eq!(
        load_0600_secret_key(&key_file, "OPENALEX_API_KEY")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
    let loaded = load_0600_secret_key(&key_file, "OPENALEX_API_KEY")?;
    assert_eq!(loaded.as_str(), "dummy_test_key_0001");
    Ok(())
}

#[test]
fn gate2_ledger_chain_tamper_exits_5_and_calibration_lock_exits_4() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("eureka.db");
    let writer = EurekaLedgerWriter::open_exclusive(&db_path)?;
    let reg_hash = writer.record_protocol_registration(
        "proto_1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        "2024-12-31T23:59:59Z",
        "abcd",
        "rc123",
        "{}",
        "2026-12-13T17:00:00Z",
    )?;
    let _ = writer.record_calibration_cert(
        "cert_fail",
        "proto_1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        ModalityScope::FullUnfiltered,
        "2024-12-31T23:59:59Z",
        "NEEDS_RECALIBRATION",
        "csha",
        "rsha",
        "{}",
        "2026-12-13T17:01:00Z",
    )?;
    let _ = writer.record_calibration_cert(
        "cert_pass_t1a",
        "proto_1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        ModalityScope::Track1AKnownTargetPathway,
        "2024-12-31T23:59:59Z",
        "PASS",
        "csha2",
        "rsha",
        "{}",
        "2026-12-13T17:01:30Z",
    )?;
    let _ = writer.record_verdict_and_weave(
        "verd_1",
        "proto_1",
        "alpelisib__pten",
        ModalityScope::Track1AKnownTargetPathway,
        "KnownPublished",
        0.001,
        "dsha",
        "2026-12-13T17:02:00Z",
        "cs-eureka-engine",
        &reg_hash,
    )?;
    drop(writer);

    let uri = format!("file:{}?mode=ro", db_path.display());
    let reader = EurekaLedgerReader::open_readonly(&uri)?;
    let status = reader.verify_ledger()?;
    assert!(status.chain_verified);
    assert_eq!(status.trigger_count, 14);
    assert_eq!(
        reader
            .require_calibration_pass(
                DiscoveryTrack::DrugRepurposingRareDisease,
                ModalityScope::FullUnfiltered
            )
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    assert_eq!(
        reader
            .require_calibration_pass(
                DiscoveryTrack::DrugRepurposingRareDisease,
                ModalityScope::Track1AKnownTargetPathway
            )?
            .as_ref(),
        "cert_pass_t1a"
    );
    drop(reader);

    let raw_conn = Connection::open(&db_path)?;
    raw_conn.execute_batch(
        "DROP TRIGGER trg_no_upd_calibration_certs;
         UPDATE calibration_certs SET verdict = 'PASS' WHERE cert_id = 'cert_fail';",
    )?;
    drop(raw_conn);

    let reader2 = EurekaLedgerReader::open_readonly(&uri)?;
    assert_eq!(
        reader2.verify_ledger().err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    Ok(())
}

#[test]
fn gate3_coupled_bipartite_null_and_bh_fdr_control_fp() {
    let q = bh_fdr(&[0.0001, 0.026, 0.049, 0.8]);
    assert!(q[0] <= 0.05 && q[1] > 0.05 && q[2] > 0.05);

    let mut drugs = BTreeMap::new();
    drugs.insert(
        "d_high".into(),
        DrugProfile {
            drug_id: "d_high".into(),
            chembl_id: "C1".into(),
            parent_chembl_id: "C1".into(),
            pre_tcut_fda: true,
            route_feasibility: RouteFeasibility::Systemic,
            black_box_warning: false,
            has_curated_human_protein_target: true,
            moa_syms: BTreeSet::default(),
            moa_family_w: BTreeMap::default(),
            pc_eff: BTreeMap::default(),
            inv_prom_norm: 1.0,
            t_sel: Vec::new(),
            typical_a2_linked: 0.85,
            base_feas: 0.85,
        },
    );

    let mk_rec =
        |id: &str, pos: bool, a1: f64, a2: f64, a3: f64, a4: f64, fs: f64| PairScoreRecord {
            pair_id: id.into(),
            panel: "B".into(),
            drug_id: "d_high".into(),
            disease_id: "dis".into(),
            is_positive: pos,
            track1a_eligible: true,
            axis1: a1,
            axis2: a2,
            axis3: a3,
            axis4: a4,
            n_active_axes: 4,
            raw_score: fs,
            final_score: fs,
            naive_unblinded_score: fs,
            p_perm: 1.0,
            q_bh_fdr: 1.0,
            p_empirical_decoy: 1.0,
            linked_targets: Vec::new(),
            shared_pathway_count: 1,
        };

    let mut recs = vec![
        mk_rec("pos_1", true, 0.80, 0.85, 0.90, 0.85, 0.8475),
        mk_rec("dec_hi", false, 0.20, 0.85, 0.70, 0.85, 0.6175),
    ];
    for i in 0..18 {
        recs.push(mk_rec(
            &format!("dec_{i}"),
            false,
            0.0,
            0.0,
            0.0,
            0.2125,
            0.02125,
        ));
    }
    let params = ScoringParams {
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
    };
    let summary = apply_coupled_bipartite_fdr(&mut recs, &drugs, &params, 42, 2000, 0.05);
    assert_eq!(summary.positive_fdr_hits, 1);
    assert_eq!(summary.decoy_false_positives_at_q05, 0);
}

#[test]
fn gate4_dossier_separates_in_silico_from_lean4_and_redacts_secrets() -> Result<(), Box<dyn Error>>
{
    let scrubbed =
        redact_error_text("failed reading /etc/kubernetes/secrets/secrets.db with sk-ant-mock");
    assert!(!scrubbed.contains("secrets.db"));
    assert!(scrubbed.contains("[REDACTED_FIREWALL_MARKER]"));

    let tmp = TempDir::new()?;
    let entries = vec![
        cs_eureka_core::gate4_novelty::DiscoveryDossierEntry {
            pair_id: "drug_x__rare_y".into(),
            drug_id: "drug_x".into(),
            disease_id: "rare_y".into(),
            final_score: 0.79,
            q_bh_fdr: 0.01,
            novelty_verdict: NoveltyVerdict::CandidateNovelInSilico,
            suggested_wetlab_assay: Some("iPSC rescue assay".into()),
            lean4_verification_cmd: None,
        },
        cs_eureka_core::gate4_novelty::DiscoveryDossierEntry {
            pair_id: "thm_z".into(),
            drug_id: "n/a".into(),
            disease_id: "formal_math".into(),
            final_score: 1.0,
            q_bh_fdr: 0.0,
            novelty_verdict: NoveltyVerdict::FormallyProvenLean4,
            suggested_wetlab_assay: None,
            lean4_verification_cmd: Some("lean4 --trust=0 proof.lean".into()),
        },
    ];
    let (sha, md_path) = export_novelty_dossier(tmp.path(), "proto_test", &entries)?;
    let disk_json = fs::read(tmp.path().join("novelty_dossier.json"))?;
    assert_eq!(sha.as_ref(), sha256_hex(&disk_json).as_ref());
    let md = fs::read_to_string(PathBuf::from(md_path.as_ref()))?;
    assert!(md.contains("CandidateNovelInSilico"));
    assert!(md.contains("FormallyProvenLean4"));
    assert!(md.contains("iPSC rescue assay"));
    Ok(())
}

#[test]
fn science_skills_bridge_python_ast_boundary_enforced() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bridge_path = manifest_dir
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");
    let src = fs::read_to_string(&bridge_path)?;
    let line_count = src.lines().count();
    assert!(
        line_count <= 180,
        "bridge adapter exceeded 180 LOC budget: {line_count}"
    );
    // Real Python AST boundary check (imports, attribute accesses, forbidden policy symbols)
    let py_ast_check = r#"
import ast, pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
tree = ast.parse(src)
forbidden_mods = {"sqlite3", "socket", "http", "urllib", "dotenv"}
forbidden_syms = {"bh_fdr", "biosecurity_denylist", "BiosecurityDenylist", "load_dotenv"}
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        for a in node.names:
            top = a.name.split(".")[0]
            if top in forbidden_mods:
                raise SystemExit(f"forbidden import: {a.name}")
    elif isinstance(node, ast.ImportFrom) and node.module:
        top = node.module.split(".")[0]
        if top in forbidden_mods:
            raise SystemExit(f"forbidden from-import: {node.module}")
    elif isinstance(node, ast.Name) and node.id in forbidden_syms:
        raise SystemExit(f"forbidden symbol: {node.id}")
    elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value == "eureka.db":
        raise SystemExit("forbidden string eureka.db")
"#;
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(py_ast_check)
        .arg(&bridge_path)
        .output()?;
    assert!(
        out.status.success(),
        "AST boundary lint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}
