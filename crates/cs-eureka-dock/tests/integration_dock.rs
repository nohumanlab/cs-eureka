#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use cs_eureka_core::gate0_biosecurity::ensure_safe_dir_no_symlink;
use cs_eureka_core::gate2_ledger::EurekaLedgerReader;
use cs_eureka_core::schema::{EurekaExitCode, sha256_hex};
use cs_eureka_dock::dlg_parser::parse_dlg_str;
use cs_eureka_dock::gates::{
    CoCrystalControlSpec, CovalentCofactorSpec, DecoyPanelSpec, DockingOutcomeRecord,
    PreRegisteredCompoundSpec, SelectivityPanelSpec, Track2EvaluationInput, Track2ProtocolV1,
    evaluate_track2_gates,
};
use cs_eureka_dock::ledger::{
    record_p4c_evaluation, register_track2_protocol, require_track2_calibration_pass,
    seal_track2_calibration,
};
use cs_eureka_dock::policy::{check_disk_budget, check_pdb_allowed, check_remote_upload_target};
use cs_eureka_dock::scheduler::{DockBatchManifest, DockJobSpec, run_dock_batch};
use tempfile::tempdir;

fn sample_co_crystal_controls() -> Vec<CoCrystalControlSpec> {
    vec![
        CoCrystalControlSpec {
            control_id: "map2k1_7m0u".into(),
            target_family: "MAP2K1".into(),
            pdb_id: "7M0U".into(),
            ligand_id: "binimetinib".into(),
            ligand_ccd: "QO7".into(),
            formal_charge: 0,
            require_cofactor_retention: true,
            required_cofactors: vec!["ANP".into(), "MG".into()],
            is_covalent: false,
        },
        CoCrystalControlSpec {
            control_id: "fgfr2_8w3b".into(),
            target_family: "FGFR2_FGFR1".into(),
            pdb_id: "8W3B".into(),
            ligand_id: "futibatinib".into(),
            ligand_ccd: "TZ0".into(),
            formal_charge: 0,
            require_cofactor_retention: false,
            required_cofactors: Vec::new(),
            is_covalent: true,
        },
        CoCrystalControlSpec {
            control_id: "tyk2_6nzp".into(),
            target_family: "TYK2_JH2".into(),
            pdb_id: "6NZP".into(),
            ligand_id: "deucravacitinib".into(),
            ligand_ccd: "LB7".into(),
            formal_charge: 0,
            require_cofactor_retention: false,
            required_cofactors: Vec::new(),
            is_covalent: false,
        },
    ]
}

fn sample_protocol() -> Track2ProtocolV1 {
    let mut compounds = Vec::new();
    for (fam, act) in [
        ("MAP2K1", "binimetinib"),
        ("FGFR2_FGFR1", "pemigatinib"),
        ("TYK2_JH2", "deucravacitinib"),
    ] {
        let chg = i32::from(fam == "FGFR2_FGFR1");
        compounds.push(PreRegisteredCompoundSpec {
            compound_id: act.into(),
            target_family: fam.into(),
            role: "active".into(),
            formal_charge: chg,
            max_tanimoto_to_actives: 1.0,
            no_activity_le_10um: false,
            smiles: "CC".into(),
        });
        for idx in 0..20 {
            compounds.push(PreRegisteredCompoundSpec {
                compound_id: format!("dec_{fam}_{idx}").into(),
                target_family: fam.into(),
                role: "decoy".into(),
                formal_charge: chg,
                max_tanimoto_to_actives: 0.18,
                no_activity_le_10um: true,
                smiles: "CCC".into(),
            });
        }
    }
    Track2ProtocolV1 {
        schema: "cs-eureka-dock/track2-protocol/v1".into(),
        track: "DrugRepurposingRareDisease".into(),
        t_cut: "2026-12-15T23:59:59Z".into(),
        t_cut_year: 2026,
        autodock_gpu_commit: "be06a135181178c8631653e1e32d9ece86b5b4d8".into(),
        co_crystal_controls: sample_co_crystal_controls(),
        decoy_panels: vec![
            DecoyPanelSpec {
                target_family: "MAP2K1".into(),
                receptor_pdb_id: "7M0U".into(),
                expected_formal_charge: 0,
                min_decoys: 20,
            },
            DecoyPanelSpec {
                target_family: "FGFR2_FGFR1".into(),
                receptor_pdb_id: "7WCL".into(),
                expected_formal_charge: 1,
                min_decoys: 20,
            },
            DecoyPanelSpec {
                target_family: "TYK2_JH2".into(),
                receptor_pdb_id: "6NZP".into(),
                expected_formal_charge: 0,
                min_decoys: 20,
            },
        ],
        compounds,
        covalent_cofactor_checks: vec![
            CovalentCofactorSpec {
                check_id: "futibatinib_8w3b".into(),
                kind: "covalent_sg_adduct".into(),
                pdb_id: "8W3B".into(),
                ligand_id: "futibatinib".into(),
            },
            CovalentCofactorSpec {
                check_id: "binimetinib_mg".into(),
                kind: "mg_anp_coordination".into(),
                pdb_id: "7M0U".into(),
                ligand_id: "binimetinib".into(),
            },
        ],
        selectivity_panel: SelectivityPanelSpec {
            ligand_id: "deucravacitinib".into(),
            on_target_pdb: "6NZP".into(),
            counter_pdbs: vec!["5UT3".into(), "6VN8".into()],
        },
    }
}

fn make_outcome(
    record_id: &str,
    pdb_id: &str,
    target_family: &str,
    compound_id: &str,
    best_binding_energy_kcal: f64,
    heavy_atom_rmsd_angstrom: Option<f64>,
) -> DockingOutcomeRecord {
    DockingOutcomeRecord {
        record_id: record_id.into(),
        pdb_id: pdb_id.into(),
        target_family: target_family.into(),
        compound_id: compound_id.into(),
        best_binding_energy_kcal,
        heavy_atom_rmsd_angstrom,
        cofactors_retained: true,
        mg_coord_dist_angstrom: None,
        anp_coord_dist_angstrom: None,
        covalent_sg_dist_angstrom: None,
        dlg_sha256: None,
    }
}

fn sample_passing_outcomes() -> Track2EvaluationInput {
    let mut c1 = make_outcome("c1", "7M0U", "MAP2K1", "binimetinib", -10.8, Some(1.12));
    c1.mg_coord_dist_angstrom = Some(2.15);
    let mut c2 = make_outcome(
        "c2",
        "8W3B",
        "FGFR2_FGFR1",
        "futibatinib",
        -11.4,
        Some(0.95),
    );
    c2.covalent_sg_dist_angstrom = Some(1.83);
    let mut outcomes = vec![
        c1,
        c2,
        make_outcome(
            "c3",
            "7WCL",
            "FGFR2_FGFR1",
            "pemigatinib",
            -11.2,
            Some(1.05),
        ),
        make_outcome(
            "c4",
            "6NZP",
            "TYK2_JH2",
            "deucravacitinib",
            -10.9,
            Some(0.88),
        ),
        make_outcome("s1", "5UT3", "JAK2_JH2", "deucravacitinib", -7.9, None),
        make_outcome("s2", "6VN8", "JAK2_JH1", "deucravacitinib", -7.1, None),
    ];
    for (fam, pdb) in [
        ("MAP2K1", "7M0U"),
        ("FGFR2_FGFR1", "7WCL"),
        ("TYK2_JH2", "6NZP"),
    ] {
        for idx in 0..20 {
            outcomes.push(make_outcome(
                &format!("d_{fam}_{idx}"),
                pdb,
                fam,
                &format!("dec_{fam}_{idx}"),
                -6.5 + f64::from(idx) * 0.05,
                None,
            ));
        }
    }
    Track2EvaluationInput {
        schema: "cs-eureka-dock/outcomes/v1".into(),
        outcomes,
    }
}

fn create_dummy_autodock_bin(dir: &Path) -> Box<str> {
    let bin_path = dir.join("autodock_gpu_128wi");
    assert!(fs::write(&bin_path, b"#!/bin/sh\nexit 0\n").is_ok());
    bin_path.to_string_lossy().into_owned().into_boxed_str()
}

#[test]
fn p4b_preregistration_gates_and_fail_closed_p4c_lock() {
    let dir = tempdir().ok();
    assert!(dir.is_some());
    let Some(tmp) = dir else {
        return;
    };
    let db_path = tmp.path().join("eureka.db");
    let proto_path = tmp.path().join("protocol_p4_track2.json");

    let proto = sample_protocol();
    let proto_bytes = serde_json::to_vec_pretty(&proto).unwrap_or_default();
    assert!(fs::write(&proto_path, &proto_bytes).is_ok());

    let reg = register_track2_protocol(&db_path, "p4_track2_cal_v1", &proto_path);
    assert!(reg.is_ok());

    // Fail-closed: p4c exploratory scoring must fail with ExitCode 4 before calibration PASS is sealed.
    let pre_lock = require_track2_calibration_pass(&db_path);
    assert!(pre_lock.is_err());
    if let Err(err) = pre_lock {
        assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
    }

    let p4c_bin = create_dummy_autodock_bin(tmp.path());
    let p4c_manifest = DockBatchManifest {
        schema: "cs-eureka-dock/batch/v1".into(),
        protocol_id: "p4c_explore".into(),
        autodock_gpu_bin: p4c_bin,
        track2_root: tmp.path().to_string_lossy().into_owned().into_boxed_str(),
        work_root: tmp.path().to_string_lossy().into_owned().into_boxed_str(),
        is_exploratory_p4c: true,
        jobs: vec![DockJobSpec {
            job_id: "j1".into(),
            pdb_id: "8W3B".into(),
            ligand_id: "futibatinib".into(),
            receptor_fld_path: "/tmp/rec.maps.fld".into(),
            ligand_pdbqt_path: None,
            flexres_pdbqt_path: Some("/tmp/lig_cov.pdbqt".into()),
            xraylfile_path: None,
            derivtype: None,
            modpair: None,
            nrun: 10,
            seed: None,
            remote_upload_target: None,
        }],
    };
    let blocked = run_dock_batch(&p4c_manifest, false, Some(&db_path), Some(0));
    assert!(blocked.is_err());
    if let Err(err) = blocked {
        assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
    }

    // Evaluate passing calibration gates and seal into eureka.db.
    let outcomes = sample_passing_outcomes();
    let cert = evaluate_track2_gates(&proto, &proto_bytes, &outcomes);
    assert!(cert.is_ok());
    if let Ok(c) = cert {
        assert!(c.all_passed);
        assert_eq!(c.verdict.as_ref(), "PASS");
        let sealed = seal_track2_calibration(
            &db_path,
            "p4_track2_cal_v1",
            &proto_path,
            &c.results_sha256,
            outcomes.outcomes.len(),
            &c,
        );
        assert!(sealed.is_ok());
    }

    // Verify ledger chain integrity and p4c unlock after PASS cert is sealed.
    let reader = EurekaLedgerReader::open_readonly(&db_path.to_string_lossy());
    assert!(reader.is_ok());
    if let Ok(r) = reader {
        let status = r.verify_ledger();
        assert!(status.is_ok());
        if let Ok(s) = status {
            assert!(s.chain_verified);
            assert_eq!(s.trigger_count, 14);
        }
    }
    assert!(require_track2_calibration_pass(&db_path).is_ok());

    // Dry-run scheduler works cleanly for p4c once calibration PASS exists.
    let allowed = run_dock_batch(&p4c_manifest, false, Some(&db_path), Some(0));
    assert!(allowed.is_ok());
    if let Ok(rep) = allowed {
        assert!(rep.dry_run);
        assert_eq!(rep.job_count, 1);
    }
}

#[test]
fn gate_rejects_bad_rmsd_and_c491a_and_remote_upload() {
    let proto = sample_protocol();
    let proto_bytes = serde_json::to_vec(&proto).unwrap_or_default();
    let mut bad_out = sample_passing_outcomes();
    bad_out.outcomes[0].heavy_atom_rmsd_angstrom = Some(2.65);

    let cert = evaluate_track2_gates(&proto, &proto_bytes, &bad_out);
    assert!(cert.is_ok());
    if let Ok(c) = cert {
        assert!(!c.gate_passed("T2-1"));
        assert!(!c.all_passed);
        assert_eq!(c.verdict.as_ref(), "NEEDS_RECALIBRATION");
    }

    assert!(check_pdb_allowed("2PVF").is_err());
    assert!(check_pdb_allowed("3CLY").is_err());
    assert!(check_remote_upload_target("search.foldseek.com", false).is_err());

    let parsed = parse_dlg_str(
        "DOCKED: USER    Run = 1\nDOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.000 C\nDOCKED: ENDMDL\n    RMSD TABLE\n   1      1      1     -9.50      0.00      1.10           RANKING\n",
    );
    assert!(parsed.is_ok());

    // Fail-closed: missing ligand_pdbqt_path AND flexres_pdbqt_path rejected.
    let Some(tmp_missing) = tempdir().ok() else {
        return;
    };
    let missing_bin = create_dummy_autodock_bin(tmp_missing.path());
    let missing_lig = DockBatchManifest {
        schema: "cs-eureka-dock/batch/v1".into(),
        protocol_id: "p4b_test".into(),
        autodock_gpu_bin: missing_bin,
        track2_root: tmp_missing
            .path()
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
        work_root: tmp_missing
            .path()
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
        is_exploratory_p4c: false,
        jobs: vec![DockJobSpec {
            job_id: "bad_job".into(),
            pdb_id: "7M0U".into(),
            ligand_id: "binimetinib".into(),
            receptor_fld_path: "/tmp/rec.maps.fld".into(),
            ligand_pdbqt_path: None,
            flexres_pdbqt_path: None,
            xraylfile_path: None,
            derivtype: None,
            modpair: None,
            nrun: 5,
            seed: None,
            remote_upload_target: None,
        }],
    };
    let err = run_dock_batch(&missing_lig, false, None, Some(0));
    assert!(err.is_err());
    if let Err(e) = err {
        assert_eq!(e.exit_code(), EurekaExitCode::MalformedPayload);
    }

    // Fail-closed: dropping a registered decoy or active fails Gate T2-2.
    let mut dropped = sample_passing_outcomes();
    dropped.outcomes.pop();
    let drop_cert = evaluate_track2_gates(&proto, &proto_bytes, &dropped);
    assert!(drop_cert.is_ok());
    if let Ok(c) = drop_cert {
        assert!(!c.gate_passed("T2-2"));
        assert!(!c.all_passed);
    }
    let _ = Path::new("/tmp");
}

#[test]
fn t2_3_7m0u_min_anp_mg_crystal_geometry_and_fail_closed_rejections() {
    let proto = sample_protocol();
    let proto_bytes = serde_json::to_vec(&proto).unwrap_or_default();

    // Empirical X-ray 7M0U: QO7.O27..ANP(B:502).O1A = 3.233 A while QO7..MG = 4.458 A -> min <= 3.5 A PASS.
    let mut crystal_ok = sample_passing_outcomes();
    crystal_ok.outcomes[0].mg_coord_dist_angstrom = Some(4.458);
    crystal_ok.outcomes[0].anp_coord_dist_angstrom = Some(3.233);
    crystal_ok.outcomes[0].heavy_atom_rmsd_angstrom = Some(1.3577);
    let cert_ok = evaluate_track2_gates(&proto, &proto_bytes, &crystal_ok);
    assert!(cert_ok.is_ok());
    if let Ok(c) = cert_ok {
        assert!(c.gate_passed("T2-3"));
        assert!(c.all_passed);
        let mg_anp_chk = c
            .t2_3_checks
            .iter()
            .find(|chk| chk.check_id.as_ref() == "binimetinib_mg");
        assert!(mg_anp_chk.is_some());
        if let Some(chk) = mg_anp_chk {
            assert!(chk.passed);
            assert!((chk.measured_dist_angstrom - 3.233).abs() < 1e-4);
        }
    }

    // Fail-closed: both ANP and MG > 3.5 A must fail Gate T2-3.
    let mut too_far = sample_passing_outcomes();
    too_far.outcomes[0].mg_coord_dist_angstrom = Some(4.458);
    too_far.outcomes[0].anp_coord_dist_angstrom = Some(3.501);
    let cert_far = evaluate_track2_gates(&proto, &proto_bytes, &too_far);
    assert!(cert_far.is_ok());
    if let Ok(c) = cert_far {
        assert!(!c.gate_passed("T2-3"));
        assert!(!c.all_passed);
    }

    // Fail-closed: cofactor loss fails Gate T2-3 even if distance <= 3.5 A.
    let mut no_cof = sample_passing_outcomes();
    no_cof.outcomes[0].anp_coord_dist_angstrom = Some(3.10);
    no_cof.outcomes[0].cofactors_retained = false;
    let cert_nocof = evaluate_track2_gates(&proto, &proto_bytes, &no_cof);
    assert!(cert_nocof.is_ok());
    if let Ok(c) = cert_nocof {
        assert!(!c.gate_passed("T2-3"));
        assert!(!c.all_passed);
    }

    // Fail-closed: RMSD > 2.0 A fails Gate T2-3 even if ANP distance <= 3.5 A.
    let mut bad_rmsd = sample_passing_outcomes();
    bad_rmsd.outcomes[0].anp_coord_dist_angstrom = Some(2.90);
    bad_rmsd.outcomes[0].heavy_atom_rmsd_angstrom = Some(2.45);
    let cert_bad_rmsd = evaluate_track2_gates(&proto, &proto_bytes, &bad_rmsd);
    assert!(cert_bad_rmsd.is_ok());
    if let Ok(c) = cert_bad_rmsd {
        assert!(!c.gate_passed("T2-3"));
        assert!(!c.all_passed);
    }

    // Fail-closed: both distances None fails Gate T2-3 (99.0 A).
    let mut none_both = sample_passing_outcomes();
    none_both.outcomes[0].mg_coord_dist_angstrom = None;
    none_both.outcomes[0].anp_coord_dist_angstrom = None;
    let cert_none = evaluate_track2_gates(&proto, &proto_bytes, &none_both);
    assert!(cert_none.is_ok());
    if let Ok(c) = cert_none {
        assert!(!c.gate_passed("T2-3"));
    }

    // Fail-closed: negative distance rejected as MalformedPayload.
    let mut neg_dist = sample_passing_outcomes();
    neg_dist.outcomes[0].anp_coord_dist_angstrom = Some(-0.25);
    let err_neg = evaluate_track2_gates(&proto, &proto_bytes, &neg_dist);
    assert!(err_neg.is_err());
    if let Err(err) = err_neg {
        assert_eq!(err.exit_code(), EurekaExitCode::MalformedPayload);
    }
}

fn make_dock_job(job_id: &str, pdb_id: &str, ligand_id: &str, cov_only: bool) -> DockJobSpec {
    DockJobSpec {
        job_id: job_id.into(),
        pdb_id: pdb_id.into(),
        ligand_id: ligand_id.into(),
        receptor_fld_path: "/tmp/rec.fld".into(),
        ligand_pdbqt_path: (!cov_only).then(|| "/tmp/lig.pdbqt".into()),
        flexres_pdbqt_path: cov_only.then(|| "/tmp/cov.pdbqt".into()),
        xraylfile_path: None,
        derivtype: None,
        modpair: None,
        nrun: 20,
        seed: None,
        remote_upload_target: None,
    }
}

fn run_seal_cli(
    db: &Path,
    proto: &Path,
    outcomes: &Path,
    manifest: &Path,
) -> Option<std::process::Output> {
    Command::new(env!("CARGO_BIN_EXE_cs-eureka-dock"))
        .args([
            "seal",
            "--db",
            &db.to_string_lossy(),
            "--protocol-id",
            "p4_track2_cal_v1",
            "--protocol-file",
            &proto.to_string_lossy(),
            "--outcomes",
            &outcomes.to_string_lossy(),
            "--manifest",
            &manifest.to_string_lossy(),
            "--json",
        ])
        .output()
        .ok()
}

#[test]
fn seal_cli_records_batch_jobs_entry_count_and_rejects_bad_manifest() {
    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let db_path = tmp.path().join("eureka.db");
    let proto_path = tmp.path().join("protocol.json");
    let outcomes_path = tmp.path().join("outcomes.json");
    let manifest_path = tmp.path().join("batch_manifest.json");
    let bad_manifest_path = tmp.path().join("bad_manifest.json");

    let proto_bytes = serde_json::to_vec_pretty(&sample_protocol()).unwrap_or_default();
    assert!(fs::write(&proto_path, &proto_bytes).is_ok());
    assert!(register_track2_protocol(&db_path, "p4_track2_cal_v1", &proto_path).is_ok());

    let out_bytes = serde_json::to_vec_pretty(&sample_passing_outcomes()).unwrap_or_default();
    assert!(fs::write(&outcomes_path, &out_bytes).is_ok());

    let seal_bin = create_dummy_autodock_bin(tmp.path());
    let manifest = DockBatchManifest {
        schema: "cs-eureka-dock/batch/v1".into(),
        protocol_id: "p4_track2_cal_v1".into(),
        autodock_gpu_bin: seal_bin,
        track2_root: tmp.path().to_string_lossy().into_owned().into_boxed_str(),
        work_root: tmp.path().to_string_lossy().into_owned().into_boxed_str(),
        is_exploratory_p4c: false,
        jobs: vec![
            make_dock_job("j1", "7M0U", "binimetinib", false),
            make_dock_job("j2", "8W3B", "futibatinib", true),
        ],
    };
    let man_bytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
    let man_sha = sha256_hex(&man_bytes);
    assert!(fs::write(&manifest_path, &man_bytes).is_ok());

    let ok_out = run_seal_cli(&db_path, &proto_path, &outcomes_path, &manifest_path);
    assert!(ok_out.as_ref().is_some_and(|o| o.status.success()));

    let reader = EurekaLedgerReader::open_readonly(&db_path.to_string_lossy());
    assert!(reader.is_ok());
    if let Ok(r) = reader {
        assert_eq!(
            r.snapshot_manifest_entry_count(&man_sha).ok().flatten(),
            Some(2)
        );
    }

    assert!(fs::write(&bad_manifest_path, b"{\"jobs\":[]}").is_ok());
    let bad_out = run_seal_cli(&db_path, &proto_path, &outcomes_path, &bad_manifest_path);
    assert_eq!(
        bad_out.and_then(|o| o.status.code()),
        Some(i32::from(EurekaExitCode::MalformedPayload.code()))
    );
}

#[test]
fn fail_closed_duplicate_outcomes_unknown_roles_panel_min_decoys_and_scheduler_guards() {
    let mut proto = sample_protocol();
    let proto_bytes = serde_json::to_vec(&proto).unwrap_or_default();

    // 1. Duplicate (pdb_id, compound_id) outcome rejected.
    let mut dup_out = sample_passing_outcomes();
    dup_out.outcomes.push(dup_out.outcomes[0].clone());
    let dup_err = evaluate_track2_gates(&proto, &proto_bytes, &dup_out);
    assert!(dup_err.is_err());

    // 2. Unknown compound role rejected.
    let mut bad_role = proto.clone();
    bad_role.compounds[0].role = "mystery".into();
    let bad_role_bytes = serde_json::to_vec(&bad_role).unwrap_or_default();
    assert!(evaluate_track2_gates(&bad_role, &bad_role_bytes, &sample_passing_outcomes()).is_err());

    // 3. Panel min_decoys > 20 enforced fail-closed (20 decoys < panel.min_decoys=25 -> T2-2 FAIL).
    proto.decoy_panels[0].min_decoys = 25;
    let strict_bytes = serde_json::to_vec(&proto).unwrap_or_default();
    let strict_cert = evaluate_track2_gates(&proto, &strict_bytes, &sample_passing_outcomes());
    assert!(strict_cert.is_ok());
    if let Ok(c) = strict_cert {
        assert!(!c.gate_passed("T2-2"));
    }

    // 4. Conservative EF tie-breaker: exact score ties between active and decoy do not boost EF.
    let mut tie_proto = sample_protocol();
    for panel in &mut tie_proto.decoy_panels {
        panel.min_decoys = 20;
    }
    let tie_bytes = serde_json::to_vec(&tie_proto).unwrap_or_default();
    let mut tie_out = sample_passing_outcomes();
    for rec in &mut tie_out.outcomes {
        if rec.compound_id.as_ref() == "binimetinib"
            || rec.compound_id.as_ref().starts_with("dec_MAP2K1_")
        {
            rec.best_binding_energy_kcal = -8.0;
        }
    }
    let tie_cert = evaluate_track2_gates(&tie_proto, &tie_bytes, &tie_out);
    assert!(tie_cert.is_ok());
    if let Ok(c) = tie_cert {
        assert!((c.t2_2_panels[0].ef5_pct - 0.0).abs() < 1e-9);
    }

    // 5. Scheduler rejects duplicate job_id, DLP in seed, leaf symlinks, and symlinked ancestor dirs.
    let dir = tempdir().ok();
    assert!(dir.is_some());
    let Some(tmp) = dir else {
        return;
    };
    let real_dir = tmp.path().join("real");
    let link_dir = tmp.path().join("link_dir");
    assert!(fs::create_dir_all(&real_dir).is_ok());
    assert!(symlink(&real_dir, &link_dir).is_ok());

    let seed_bin = create_dummy_autodock_bin(tmp.path());
    let mut bad_seed = DockBatchManifest {
        schema: "cs-eureka-dock/batch/v1".into(),
        protocol_id: "p4b_test".into(),
        autodock_gpu_bin: seed_bin,
        track2_root: tmp.path().to_string_lossy().into_owned().into_boxed_str(),
        work_root: tmp.path().to_string_lossy().into_owned().into_boxed_str(),
        is_exploratory_p4c: false,
        jobs: vec![DockJobSpec {
            job_id: "j1".into(),
            pdb_id: "7M0U".into(),
            ligand_id: "binimetinib".into(),
            receptor_fld_path: "/tmp/rec.fld".into(),
            ligand_pdbqt_path: Some("/tmp/lig.pdbqt".into()),
            flexres_pdbqt_path: None,
            xraylfile_path: None,
            derivtype: None,
            modpair: None,
            nrun: 5,
            seed: Some("secrets.db".into()),
            remote_upload_target: None,
        }],
    };
    assert!(run_dock_batch(&bad_seed, false, None, Some(0)).is_err());

    bad_seed.jobs[0].seed = Some("42".into());
    bad_seed.jobs.push(bad_seed.jobs[0].clone());
    assert!(run_dock_batch(&bad_seed, false, None, Some(0)).is_err());

    bad_seed.jobs.pop();
    let link_leaf = tmp.path().join("lig_symlink.pdbqt");
    let real_lig = real_dir.join("lig.pdbqt");
    assert!(fs::write(&real_lig, b"ATOM\n").is_ok());
    assert!(symlink(&real_lig, &link_leaf).is_ok());
    bad_seed.jobs[0].ligand_pdbqt_path =
        Some(link_leaf.to_string_lossy().into_owned().into_boxed_str());
    assert!(run_dock_batch(&bad_seed, false, None, Some(0)).is_err());

    // Symlinked intermediate ancestor under track2_root rejected for ligand input and work_root.
    bad_seed.jobs[0].ligand_pdbqt_path = Some(
        link_dir
            .join("lig.pdbqt")
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    assert!(run_dock_batch(&bad_seed, false, None, Some(0)).is_err());

    bad_seed.jobs[0].ligand_pdbqt_path = Some("/tmp/lig.pdbqt".into());
    bad_seed.work_root = link_dir.to_string_lossy().into_owned().into_boxed_str();
    assert!(run_dock_batch(&bad_seed, false, None, Some(0)).is_err());

    bad_seed.work_root = link_dir
        .join("nested_work")
        .to_string_lossy()
        .into_owned()
        .into_boxed_str();
    assert!(run_dock_batch(&bad_seed, false, None, Some(0)).is_err());
}

#[test]
fn trailing_slash_dot_symlinks_gpu_slot_and_out_of_root_ancestors_rejected_fail_closed() {
    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let track2_real = tmp.path().join("track2_real");
    let work_real = track2_real.join("work");
    let outside_real = tmp.path().join("outside_real");
    let link_dir = tmp.path().join("link_dir");
    let outside_link = tmp.path().join("outside_link");
    assert!(fs::create_dir_all(&work_real).is_ok());
    assert!(fs::create_dir_all(&outside_real).is_ok());
    assert!(symlink(&track2_real, &link_dir).is_ok());
    assert!(symlink(&outside_real, &outside_link).is_ok());

    let link_slash: Box<str> = format!("{}/", link_dir.display()).into_boxed_str();
    let link_dot: Box<str> = format!("{}/.", link_dir.display()).into_boxed_str();
    let real_slash = PathBuf::from(format!("{}/", track2_real.display()));
    let real_dot = PathBuf::from(format!("{}/.", track2_real.display()));

    // Preflight disk budget rejects trailing `/` and `/.` on symlink, allows real dir.
    assert!(check_disk_budget(Path::new(link_slash.as_ref()), 0, 1024 * 1024).is_err());
    assert!(check_disk_budget(Path::new(link_dot.as_ref()), 0, 1024 * 1024).is_err());
    assert!(check_disk_budget(&real_slash, 0, 1024 * 1024).is_ok());
    assert!(check_disk_budget(&real_dot, 0, 1024 * 1024).is_ok());

    // `ensure_safe_dir_no_symlink` rejects symlinked root with trailing `/` or `/.` and nested child.
    assert!(ensure_safe_dir_no_symlink(Path::new(link_slash.as_ref())).is_err());
    assert!(ensure_safe_dir_no_symlink(Path::new(link_dot.as_ref())).is_err());
    assert!(ensure_safe_dir_no_symlink(&link_dir.join("nested")).is_err());

    let real_outside_bin = create_dummy_autodock_bin(&outside_real);
    let base_manifest = DockBatchManifest {
        schema: "cs-eureka-dock/batch/v1".into(),
        protocol_id: "p4b_test".into(),
        autodock_gpu_bin: real_outside_bin,
        track2_root: track2_real.to_string_lossy().into_owned().into_boxed_str(),
        work_root: work_real.to_string_lossy().into_owned().into_boxed_str(),
        is_exploratory_p4c: false,
        jobs: vec![make_dock_job("j1", "7M0U", "binimetinib", false)],
    };
    let base_rep = run_dock_batch(&base_manifest, false, None, Some(0));
    assert!(base_rep.is_ok());

    // Dry-run report normalizes trailing `/.` on `work_root` identically to live execution.
    let mut dot_work_manifest = base_manifest.clone();
    dot_work_manifest.work_root = format!("{}/.", work_real.display()).into_boxed_str();
    let dot_rep = run_dock_batch(&dot_work_manifest, false, None, Some(0));
    assert!(dot_rep.is_ok());
    if let (Ok(r1), Ok(r2)) = (base_rep, dot_rep) {
        assert_eq!(r1.report_sha256, r2.report_sha256);
        assert_eq!(r1.jobs[0].job_dir, r2.jobs[0].job_dir);
        assert!(!r2.jobs[0].job_dir.contains("/./"));
    }

    // `autodock_gpu_bin` under a symlinked subdir inside `track2_root` is rejected fail-closed.
    let bin_real_dir = outside_real.join("bin");
    let bin_link_dir = track2_real.join("bin_link");
    assert!(fs::create_dir_all(&bin_real_dir).is_ok());
    assert!(fs::write(bin_real_dir.join("autodock_gpu_128wi"), b"#!/bin/sh\n").is_ok());
    assert!(symlink(&bin_real_dir, &bin_link_dir).is_ok());
    let mut sym_bin_manifest = base_manifest.clone();
    sym_bin_manifest.autodock_gpu_bin = bin_link_dir
        .join("autodock_gpu_128wi")
        .to_string_lossy()
        .into_owned()
        .into_boxed_str();
    assert!(run_dock_batch(&sym_bin_manifest, false, None, Some(0)).is_err());

    // 1. Trailing `/` and `/.` on symlinked track2_root or work_root fail closed.
    for bad_root in [link_slash.clone(), link_dot.clone()] {
        let mut m = base_manifest.clone();
        m.track2_root = bad_root.clone();
        assert!(run_dock_batch(&m, false, None, Some(0)).is_err());

        m.work_root = link_dir
            .join("nested_work")
            .to_string_lossy()
            .into_owned()
            .into_boxed_str();
        assert!(run_dock_batch(&m, false, None, Some(0)).is_err());

        let mut m2 = base_manifest.clone();
        m2.work_root = bad_root;
        assert!(run_dock_batch(&m2, false, None, Some(0)).is_err());
    }

    // 2. Out-of-root `work_root` and out-of-root job input with symlinked ancestor rejected.
    let mut out_work = base_manifest.clone();
    out_work.work_root = outside_link
        .join("nested_work")
        .to_string_lossy()
        .into_owned()
        .into_boxed_str();
    assert!(run_dock_batch(&out_work, false, None, Some(0)).is_err());

    let mut out_input = base_manifest.clone();
    out_input.jobs[0].ligand_pdbqt_path = Some(
        outside_link
            .join("lig.pdbqt")
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    assert!(run_dock_batch(&out_input, false, None, Some(0)).is_err());

    // 3. Symlinked `work_root/gpu_7` rejected even for a 1-job batch.
    assert!(symlink(&outside_real, work_real.join("gpu_7")).is_ok());
    assert!(run_dock_batch(&base_manifest, false, None, Some(0)).is_err());
}

#[test]
fn scheduler_rejects_outside_root_symlink_ancestor_and_non_regular_autodock_bin() {
    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let track2_real = tmp.path().join("track2_real");
    let work_real = track2_real.join("work");
    let outside_real = tmp.path().join("outside_real");
    let outside_link = tmp.path().join("outside_link");
    let leaf_link = tmp.path().join("leaf_bin_link");
    assert!(fs::create_dir_all(&work_real).is_ok());
    assert!(fs::create_dir_all(&outside_real).is_ok());
    let real_bin = create_dummy_autodock_bin(&outside_real);
    assert!(symlink(&outside_real, &outside_link).is_ok());
    assert!(symlink(real_bin.as_ref(), &leaf_link).is_ok());

    let mut manifest = DockBatchManifest {
        schema: "cs-eureka-dock/batch/v1".into(),
        protocol_id: "p4b_test".into(),
        autodock_gpu_bin: real_bin,
        track2_root: track2_real.to_string_lossy().into_owned().into_boxed_str(),
        work_root: work_real.to_string_lossy().into_owned().into_boxed_str(),
        is_exploratory_p4c: false,
        jobs: vec![make_dock_job("j1", "7M0U", "binimetinib", false)],
    };
    assert!(run_dock_batch(&manifest, false, None, Some(0)).is_ok());

    // Outside-root symlink ancestor rejected in dry-run for both existing and missing binary leaf.
    manifest.autodock_gpu_bin = outside_link
        .join("autodock_gpu_128wi")
        .to_string_lossy()
        .into_owned()
        .into_boxed_str();
    assert!(run_dock_batch(&manifest, false, None, Some(0)).is_err());

    manifest.autodock_gpu_bin = outside_link
        .join("missing_bin")
        .to_string_lossy()
        .into_owned()
        .into_boxed_str();
    assert!(run_dock_batch(&manifest, false, None, Some(0)).is_err());

    // Leaf symlink, directory, and bare/relative paths rejected as autodock_gpu_bin.
    manifest.autodock_gpu_bin = leaf_link.to_string_lossy().into_owned().into_boxed_str();
    assert!(run_dock_batch(&manifest, false, None, Some(0)).is_err());

    manifest.autodock_gpu_bin = outside_real.to_string_lossy().into_owned().into_boxed_str();
    assert!(run_dock_batch(&manifest, false, None, Some(0)).is_err());

    for bad_rel in ["autodock_gpu_128wi", "./autodock_gpu_128wi"] {
        manifest.autodock_gpu_bin = bad_rel.into();
        let err = run_dock_batch(&manifest, false, None, Some(0));
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.exit_code(), EurekaExitCode::ConfigOrReplica);
        }
    }
}

fn setup_p4c_test_fixtures(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let db_path = dir.join("eureka.db");
    let cal_proto = sample_protocol();
    let cal_proto_path = dir.join("p4b_proto.json");
    assert!(
        fs::write(
            &cal_proto_path,
            serde_json::to_vec_pretty(&cal_proto).unwrap_or_default()
        )
        .is_ok()
    );
    assert!(register_track2_protocol(&db_path, "p4_track2_cal_v2", &cal_proto_path).is_ok());

    let p4c_proto = serde_json::json!({
        "schema": "cs-eureka/p4c-track2-refinement/v1",
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2026-12-16T23:59:59Z",
        "t_cut_year": 2026,
        "autodock_gpu_commit": "be06a135181178c8631653e1e32d9ece86b5b4d8",
        "panels": ["FGFR2_WT_VS_N549H", "MAP2K1_CFC_COSTELLO", "TYK2_VS_JAK2"]
    });
    let p4c_proto_path = dir.join("p4c_proto.json");
    assert!(
        fs::write(
            &p4c_proto_path,
            serde_json::to_vec_pretty(&p4c_proto).unwrap_or_default()
        )
        .is_ok()
    );
    let results_obj = serde_json::json!([
        {"pair_id": "binimetinib__cfc_syndrome", "pdb_id": "7M0U", "kcal": -12.7992}
    ]);
    let results_sha = sha256_hex(&serde_json::to_vec(&results_obj).unwrap_or_default());
    let summary_obj = serde_json::json!({
        "protocol_id": "p4c_track2_refinement_v1",
        "results_sha256": results_sha,
        "results": results_obj
    });
    let summary_path = dir.join("p4c_summary.json");
    assert!(
        fs::write(
            &summary_path,
            serde_json::to_vec_pretty(&summary_obj).unwrap_or_default()
        )
        .is_ok()
    );
    (db_path, cal_proto_path, p4c_proto_path, summary_path)
}

#[test]
fn record_p4c_enforces_p4b_lock_pre_registration_and_canonical_digest() {
    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let (db_path, cal_proto_path, p4c_proto_path, summary_path) =
        setup_p4c_test_fixtures(tmp.path());

    // 1. Fails closed before p4b PASS calibration cert exists.
    let pre_p4b = record_p4c_evaluation(
        &db_path,
        "p4c_track2_refinement_v1",
        &p4c_proto_path,
        "abcd1234",
        10,
        &summary_path,
    );
    assert!(pre_p4b.is_err());
    if let Err(err) = pre_p4b {
        assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
    }

    // Seal p4b PASS cert.
    let cal_proto = sample_protocol();
    let cal_bytes = fs::read(&cal_proto_path).unwrap_or_default();
    let outcomes = sample_passing_outcomes();
    if let Ok(c) = evaluate_track2_gates(&cal_proto, &cal_bytes, &outcomes) {
        assert!(
            seal_track2_calibration(
                &db_path,
                "p4_track2_cal_v2",
                &cal_proto_path,
                &c.results_sha256,
                outcomes.outcomes.len(),
                &c
            )
            .is_ok()
        );
    }

    // 2. Fails closed if p4c protocol is not pre-registered yet.
    let unreg = record_p4c_evaluation(
        &db_path,
        "p4c_track2_refinement_v1",
        &p4c_proto_path,
        "abcd1234",
        10,
        &summary_path,
    );
    assert!(unreg.is_err());
    if let Err(err) = unreg {
        assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
    }

    // Register p4c_track2_refinement_v1 via EurekaLedgerWriter (simulating `cs-eureka register`).
    if let Ok(w) = cs_eureka_core::gate2_ledger::EurekaLedgerWriter::open_exclusive(&db_path) {
        let p4c_bytes = fs::read(&p4c_proto_path).unwrap_or_default();
        let p4c_sha = sha256_hex(&p4c_bytes);
        let p4c_str = std::str::from_utf8(&p4c_bytes).unwrap_or_default();
        assert!(
            w.record_protocol_registration(
                "p4c_track2_refinement_v1",
                cs_eureka_core::schema::DiscoveryTrack::DrugRepurposingRareDisease,
                "2026-12-16T23:59:59Z",
                &p4c_sha,
                "rc_sha",
                p4c_str,
                "1797400000"
            )
            .is_ok()
        );
    }

    // 3. Valid p4c evaluation records cleanly and preserves verify_ledger + require_p4b_pass.
    assert!(
        record_p4c_evaluation(
            &db_path,
            "p4c_track2_refinement_v1",
            &p4c_proto_path,
            "abcd1234",
            10,
            &summary_path,
        )
        .is_ok()
    );
    assert!(require_track2_calibration_pass(&db_path).is_ok());
    if let Ok(r) = EurekaLedgerReader::open_readonly(&db_path.to_string_lossy())
        && let Ok(s) = r.verify_ledger()
    {
        assert!(s.chain_verified);
        assert_eq!(s.trigger_count, 14);
        assert_eq!(s.table_counts.get("evaluations").copied(), Some(2));
        assert_eq!(s.table_counts.get("calibration_certs").copied(), Some(1));
    }
}

#[test]
fn record_p4c_rejects_tampered_results_digest() {
    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let (db_path, cal_proto_path, p4c_proto_path, _summary_path) =
        setup_p4c_test_fixtures(tmp.path());
    let cal_proto = sample_protocol();
    let cal_bytes = fs::read(&cal_proto_path).unwrap_or_default();
    if let Ok(c) = evaluate_track2_gates(&cal_proto, &cal_bytes, &sample_passing_outcomes()) {
        assert!(
            seal_track2_calibration(
                &db_path,
                "p4_track2_cal_v2",
                &cal_proto_path,
                &c.results_sha256,
                10,
                &c
            )
            .is_ok()
        );
    }
    if let Ok(w) = cs_eureka_core::gate2_ledger::EurekaLedgerWriter::open_exclusive(&db_path) {
        let p4c_bytes = fs::read(&p4c_proto_path).unwrap_or_default();
        let p4c_sha = sha256_hex(&p4c_bytes);
        let p4c_str = std::str::from_utf8(&p4c_bytes).unwrap_or_default();
        assert!(
            w.record_protocol_registration(
                "p4c_track2_refinement_v1",
                cs_eureka_core::schema::DiscoveryTrack::DrugRepurposingRareDisease,
                "2026-12-16T23:59:59Z",
                &p4c_sha,
                "rc_sha",
                p4c_str,
                "1797400000"
            )
            .is_ok()
        );
    }
    let bad_summary_path = tmp.path().join("bad_summary.json");
    let bad_summary = serde_json::json!({
        "protocol_id": "p4c_track2_refinement_v1",
        "results_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "results": [{"pair_id": "x"}]
    });
    assert!(
        fs::write(
            &bad_summary_path,
            serde_json::to_vec_pretty(&bad_summary).unwrap_or_default()
        )
        .is_ok()
    );
    let tampered = record_p4c_evaluation(
        &db_path,
        "p4c_track2_refinement_v1",
        &p4c_proto_path,
        "abcd1234",
        10,
        &bad_summary_path,
    );
    assert!(tampered.is_err());
    if let Err(err) = tampered {
        assert_eq!(err.exit_code(), EurekaExitCode::ChainTamper);
    }
}

fn register_protocol_file(
    db_path: &Path,
    protocol_id: &str,
    track: cs_eureka_core::schema::DiscoveryTrack,
    t_cut: &str,
    proto_path: &Path,
) {
    if let Ok(writer) = cs_eureka_core::gate2_ledger::EurekaLedgerWriter::open_exclusive(db_path) {
        let bytes = fs::read(proto_path).unwrap_or_default();
        let sha = sha256_hex(&bytes);
        let spec = std::str::from_utf8(&bytes).unwrap_or_default();
        assert!(
            writer
                .record_protocol_registration(
                    protocol_id,
                    track,
                    t_cut,
                    &sha,
                    "rc_sha",
                    spec,
                    "1797400000"
                )
                .is_ok()
        );
    }
}

fn seal_valid_cal_cert(db_path: &Path, cal_proto_path: &Path) {
    let cal_proto = sample_protocol();
    let cal_bytes = fs::read(cal_proto_path).unwrap_or_default();
    let outcomes = sample_passing_outcomes();
    if let Ok(cert) = evaluate_track2_gates(&cal_proto, &cal_bytes, &outcomes) {
        assert!(
            seal_track2_calibration(
                db_path,
                "p4_track2_cal_v2",
                cal_proto_path,
                &cert.results_sha256,
                outcomes.outcomes.len(),
                &cert,
            )
            .is_ok()
        );
    }
}

#[test]
fn writer_tx_verification_enforces_calibration_and_protocol_hash() {
    use cs_eureka_core::gate2_ledger::{EurekaLedgerWriter, ProtocolRegistrationCheck};
    use cs_eureka_core::schema::DiscoveryTrack;
    use cs_eureka_dock::ledger::TRACK2_MODALITY_SCOPE;

    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let (db_path, cal_proto_path, p4c_proto_path, _summary_path) =
        setup_p4c_test_fixtures(tmp.path());
    let p4c_sha = sha256_hex(&fs::read(&p4c_proto_path).unwrap_or_default());

    // 1. Combined writer-tx check fails closed before calibration PASS exists.
    if let Ok(writer) = EurekaLedgerWriter::open_exclusive(&db_path) {
        let missing_cal = writer.with_immediate_tx(|tx| {
            assert!(tx.verify_ledger().is_ok());
            tx.verify_calibration_and_protocol(
                DiscoveryTrack::DrugRepurposingRareDisease,
                TRACK2_MODALITY_SCOPE,
                ProtocolRegistrationCheck {
                    protocol_id: "p4c_track2_refinement_v1",
                    track: DiscoveryTrack::DrugRepurposingRareDisease,
                    t_cut: "2026-12-16T23:59:59Z",
                    protocol_sha256: &p4c_sha,
                },
            )
        });
        assert!(missing_cal.is_err());
        if let Err(err) = missing_cal {
            assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
        }
    }

    seal_valid_cal_cert(&db_path, &cal_proto_path);
    register_protocol_file(
        &db_path,
        "p4c_track2_refinement_v1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        "2026-12-16T23:59:59Z",
        &p4c_proto_path,
    );

    if let Ok(writer) = EurekaLedgerWriter::open_exclusive(&db_path) {
        let check_res = writer.with_immediate_tx(|tx| {
            let mismatch = tx.verify_calibration_and_protocol(
                DiscoveryTrack::DrugRepurposingRareDisease,
                TRACK2_MODALITY_SCOPE,
                ProtocolRegistrationCheck {
                    protocol_id: "p4c_track2_refinement_v1",
                    track: DiscoveryTrack::DrugRepurposingRareDisease,
                    t_cut: "2026-12-16T23:59:59Z",
                    protocol_sha256: "deadbeef",
                },
            );
            assert!(mismatch.is_err());
            if let Err(err) = mismatch {
                assert_eq!(err.exit_code(), EurekaExitCode::ChainTamper);
            }
            tx.verify_calibration_and_protocol(
                DiscoveryTrack::DrugRepurposingRareDisease,
                TRACK2_MODALITY_SCOPE,
                ProtocolRegistrationCheck {
                    protocol_id: "p4c_track2_refinement_v1",
                    track: DiscoveryTrack::DrugRepurposingRareDisease,
                    t_cut: "2026-12-16T23:59:59Z",
                    protocol_sha256: &p4c_sha,
                },
            )
        });
        assert!(check_res.is_ok());
    }
}

#[test]
fn seal_track2_calibration_rolls_back_atomically_on_protocol_tamper() {
    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let (db_path, cal_proto_path, _p4c_proto_path, _summary_path) =
        setup_p4c_test_fixtures(tmp.path());
    let cal_proto = sample_protocol();
    let cal_bytes = fs::read(&cal_proto_path).unwrap_or_default();
    let outcomes = sample_passing_outcomes();
    let Ok(cert) = evaluate_track2_gates(&cal_proto, &cal_bytes, &outcomes) else {
        return;
    };

    let mut tampered_cal_proto = cal_proto;
    tampered_cal_proto.t_cut = "2026-12-14T23:59:59Z".into();
    let tampered_cal_path = tmp.path().join("tampered_cal_proto.json");
    assert!(
        fs::write(
            &tampered_cal_path,
            serde_json::to_vec_pretty(&tampered_cal_proto).unwrap_or_default()
        )
        .is_ok()
    );

    let failed_seal = seal_track2_calibration(
        &db_path,
        "p4_track2_cal_v2",
        &tampered_cal_path,
        &cert.results_sha256,
        outcomes.outcomes.len(),
        &cert,
    );
    assert!(failed_seal.is_err());
    if let Err(err) = failed_seal {
        assert_eq!(err.exit_code(), EurekaExitCode::ChainTamper);
    }
    if let Ok(r) = EurekaLedgerReader::open_readonly(&db_path.to_string_lossy())
        && let Ok(s) = r.verify_ledger()
    {
        assert!(s.chain_verified);
        assert_eq!(s.table_counts.get("calibration_certs").copied(), Some(0));
        assert_eq!(s.table_counts.get("snapshot_manifests").copied(), Some(0));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn record_p4c_uses_protocol_track_and_aborts_atomically_on_tx_tamper() {
    use cs_eureka_core::schema::DiscoveryTrack;

    let Some(tmp) = tempdir().ok() else {
        return;
    };
    let (db_path, cal_proto_path, p4c_proto_path, summary_path) =
        setup_p4c_test_fixtures(tmp.path());
    seal_valid_cal_cert(&db_path, &cal_proto_path);

    let alt_proto = serde_json::json!({
        "schema": "cs-eureka/p4c-track2-refinement/v1",
        "track": "DarkProteomeBenignEnzyme",
        "t_cut": "2026-12-16T23:59:59Z",
        "t_cut_year": 2026,
        "autodock_gpu_commit": "be06a135181178c8631653e1e32d9ece86b5b4d8",
        "panels": ["DARK_ENZYME_TEST"]
    });
    let alt_proto_path = tmp.path().join("alt_proto.json");
    assert!(
        fs::write(
            &alt_proto_path,
            serde_json::to_vec_pretty(&alt_proto).unwrap_or_default()
        )
        .is_ok()
    );
    let alt_results = serde_json::json!([{"pair_id": "alt__pair"}]);
    let alt_summary = serde_json::json!({
        "protocol_id": "p4c_alt_track",
        "results_sha256": sha256_hex(&serde_json::to_vec(&alt_results).unwrap_or_default()),
        "results": alt_results
    });
    let alt_summary_path = tmp.path().join("alt_summary.json");
    assert!(
        fs::write(
            &alt_summary_path,
            serde_json::to_vec_pretty(&alt_summary).unwrap_or_default()
        )
        .is_ok()
    );

    register_protocol_file(
        &db_path,
        "p4c_track2_refinement_v1",
        DiscoveryTrack::DrugRepurposingRareDisease,
        "2026-12-16T23:59:59Z",
        &p4c_proto_path,
    );
    register_protocol_file(
        &db_path,
        "p4c_alt_track",
        DiscoveryTrack::DarkProteomeBenignEnzyme,
        "2026-12-16T23:59:59Z",
        &alt_proto_path,
    );

    // 1. Different track protocol must not match DrugRepurposingRareDisease calibration.
    let alt_blocked = record_p4c_evaluation(
        &db_path,
        "p4c_alt_track",
        &alt_proto_path,
        "abcd1234",
        1,
        &alt_summary_path,
    );
    assert!(alt_blocked.is_err());
    if let Err(err) = alt_blocked {
        assert_eq!(err.exit_code(), EurekaExitCode::GateBlocked);
    }

    // 2. Post-registration tamper on p4c_proto.json aborts inside writer tx with zero partial writes.
    let p4c_bytes = fs::read(&p4c_proto_path).unwrap_or_default();
    let mut tampered_p4c =
        serde_json::from_slice::<serde_json::Value>(&p4c_bytes).unwrap_or_default();
    if let Some(obj) = tampered_p4c.as_object_mut() {
        obj.insert("panels".into(), serde_json::json!(["TAMPERED_PANEL"]));
    }
    let tampered_p4c_path = tmp.path().join("tampered_p4c_proto.json");
    assert!(
        fs::write(
            &tampered_p4c_path,
            serde_json::to_vec_pretty(&tampered_p4c).unwrap_or_default()
        )
        .is_ok()
    );
    let tx_tamper = record_p4c_evaluation(
        &db_path,
        "p4c_track2_refinement_v1",
        &tampered_p4c_path,
        "abcd1234",
        10,
        &summary_path,
    );
    assert!(tx_tamper.is_err());
    if let Err(err) = tx_tamper {
        assert_eq!(err.exit_code(), EurekaExitCode::ChainTamper);
    }
    if let Ok(r) = EurekaLedgerReader::open_readonly(&db_path.to_string_lossy())
        && let Ok(s) = r.verify_ledger()
    {
        assert!(s.chain_verified);
        assert_eq!(s.table_counts.get("evaluations").copied(), Some(1));
        assert_eq!(s.table_counts.get("snapshot_manifests").copied(), Some(1));
    }

    assert!(
        record_p4c_evaluation(
            &db_path,
            "p4c_track2_refinement_v1",
            &p4c_proto_path,
            "abcd1234",
            10,
            &summary_path,
        )
        .is_ok()
    );
}
