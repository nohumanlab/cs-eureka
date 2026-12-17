use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;

use cs_eureka_core::endpoints::validate_bridge_skill_args;
use cs_eureka_core::gate1_snapshot::SnapshotStore;
use cs_eureka_core::gate1_snapshot::bridge::run_bridge_child_with_timeout;
use cs_eureka_core::gate1_snapshot::invoke_sandboxed_uv_bridge;
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::gate3_stats::run_backtest_from_store;
use cs_eureka_core::schema::{
    EurekaExitCode, UV_SUBPROCESS_TIMEOUT_SECS, seal_run_contract_json, sha256_hex,
};
use serde_json::json;
use tempfile::TempDir;

fn wait_pid_file(path: &std::path::Path, label: &str) -> Result<u32, Box<dyn Error>> {
    for _ in 0..25 {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(p) = raw.trim().parse::<u32>()
        {
            return Ok(p);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(format!("{label} PID file never populated").into())
}

fn assert_pid_terminated(pid: u32, label: &str) -> Result<(), Box<dyn Error>> {
    for _ in 0..25 {
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if !alive.success() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(format!("{label} (pid={pid}) survived group kill").into())
}

#[test]
fn bridge_passes_inner_timeout_below_rust_ceiling_and_kills_pgid() -> Result<(), Box<dyn Error>> {
    let bridge_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");
    let tmp = TempDir::new()?;
    let skills_root = tmp.path().join("skills");
    let pubmed = skills_root.join("pubmed_database/scripts/pubmed_api.py");
    fs::create_dir_all(pubmed.parent().ok_or("missing pubmed parent")?)?;
    fs::write(
        &pubmed,
        "import json, pathlib, sys\npathlib.Path(sys.argv[1]).write_text('{\"ok\":true}')\n",
    )?;
    let expected_sha = sha256_hex(&fs::read(&pubmed)?);

    let arg_log = tmp.path().join("uv_args.txt");
    let mock_uv = tmp.path().join("mock_uv.sh");
    let uv_body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"{}\"\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    *.py) exec python3 \"$@\" ;;\n    *) shift ;;\n  esac\ndone\nexit 2\n",
        arg_log.display()
    );
    let mk_status = std::process::Command::new("sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
        ])
        .arg(&uv_body)
        .arg(&mock_uv)
        .status()?;
    assert!(mk_status.success());
    let env_live = invoke_sandboxed_uv_bridge(
        &mock_uv,
        &bridge_path,
        &skills_root,
        "pubmed",
        true,
        &["query"],
        false,
        None,
        Some(expected_sha.as_ref()),
    )?;
    assert!(env_live.payload.contains("\"ok\":true"));
    let uv_argv = fs::read_to_string(&arg_log)?;
    let timeout_val: u64 = uv_argv
        .lines()
        .skip_while(|&l| l != "--timeout-secs")
        .nth(1)
        .ok_or("missing --timeout-secs")?
        .parse()?;
    assert!(timeout_val < UV_SUBPROCESS_TIMEOUT_SECS);

    let gpid_file = tmp.path().join("grandchild.pid");
    let script = format!("sleep 30 & echo $! > \"{}\"; wait", gpid_file.display());
    let mut child = std::process::Command::new("sh")
        .args(["-c", &script])
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let pid_num = wait_pid_file(&gpid_file, "grandchild")?;
    let t0 = std::time::Instant::now();
    let res = run_bridge_child_with_timeout(&mut child, std::time::Duration::from_millis(120));
    assert_eq!(
        res.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    assert!(t0.elapsed() < std::time::Duration::from_millis(900));
    assert_pid_terminated(pid_num, "grandchild sleep process")?;

    let err_pid_file = tmp.path().join("fail_grandchild.pid");
    let fail_script = format!(
        "sleep 30 >&2 & echo $! > \"{}\"; exit 1",
        err_pid_file.display()
    );
    let mut fail_child = std::process::Command::new("sh")
        .args(["-c", &fail_script])
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let err_child_pid = wait_pid_file(&err_pid_file, "fail grandchild")?;
    let fail_res =
        run_bridge_child_with_timeout(&mut fail_child, std::time::Duration::from_secs(3));
    assert_eq!(
        fail_res.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    assert_pid_terminated(err_child_pid, "non-zero exit child stderr grandchild")?;
    Ok(())
}

#[test]
fn bridge_nonzero_exit_kills_stdout_grandchild_and_redacts_stderr() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let out_pid_file = tmp.path().join("fail_stdout_grandchild.pid");
    let fail_stdout_script = format!(
        "sleep 30 2>/dev/null & echo $! > \"{}\"; echo \"FDA_API_KEY /etc/kubernetes/secrets/secrets.db\" >&2; exit 1",
        out_pid_file.display()
    );
    let mut fail_stdout_child = std::process::Command::new("sh")
        .args(["-c", &fail_stdout_script])
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let out_child_pid = wait_pid_file(&out_pid_file, "fail stdout grandchild")?;
    let fail_stdout_err =
        run_bridge_child_with_timeout(&mut fail_stdout_child, std::time::Duration::from_secs(3))
            .err()
            .ok_or("non-zero bridge exit must return Err")?;
    assert_eq!(fail_stdout_err.exit_code(), EurekaExitCode::GateBlocked);
    let err_msg = fail_stdout_err.to_string();
    assert!(
        !err_msg.contains("FDA_API_KEY")
            && !err_msg.contains("secrets.db")
            && err_msg.contains("[REDACTED_FIREWALL_MARKER]"),
        "non-zero bridge error leaked unredacted stderr: {err_msg}"
    );
    assert_pid_terminated(out_child_pid, "non-zero exit child stdout grandchild")?;
    Ok(())
}

#[test]
fn bridge_rejects_reactome_uploads_europepmc_pdf_and_dlp_args() -> Result<(), Box<dyn Error>> {
    let bridge_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");
    let tmp = TempDir::new()?;
    let skills_root = tmp.path().join("skills");
    let reactome = skills_root.join("reactome_database/scripts/reactome_analysis.py");
    fs::create_dir_all(reactome.parent().ok_or("missing reactome parent")?)?;
    fs::write(&reactome, "print('ok')\n")?;
    let scrub = tmp.path().join("scrub");
    fs::create_dir_all(&scrub)?;
    fs::set_permissions(&scrub, fs::Permissions::from_mode(0o700))?;

    for bad in [
        vec!["analyze-form", "--file", "/etc/passwd"],
        vec!["analyze-form-projection", "--file=/etc/passwd"],
        vec!["analyze-url", "--url", "http://127.0.0.1"],
        vec!["analyze", "--fi=/etc/passwd"],
        vec!["import-json", "--f=/etc/passwd"],
        vec!["mapping-form", "--file", "/etc/passwd"],
    ] {
        assert_eq!(
            validate_bridge_skill_args("reactome", &bad)
                .err()
                .map(|e| e.exit_code()),
            Some(EurekaExitCode::GateBlocked)
        );
        let out = std::process::Command::new("python3")
            .env_clear()
            .env("HOME", &scrub)
            .arg(&bridge_path)
            .args([
                "--source",
                "reactome",
                "--skills-root",
                skills_root.to_str().ok_or("non-utf8")?,
                "--dry-run",
                "--",
            ])
            .args(&bad)
            .output()?;
        assert!(!out.status.success(), "python bridge must reject `{bad:?}`");
    }
    assert!(
        validate_bridge_skill_args(
            "reactome",
            &["identifier", "--id", "R-HSA-123", "--fdr", "0.05"]
        )
        .is_ok()
    );
    assert_eq!(
        validate_bridge_skill_args("opentargets", &["/etc/kubernetes/secrets/secrets.db"])
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    assert_eq!(
        validate_bridge_skill_args("europepmc", &["download_pdf", "PMC123"])
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    Ok(())
}

#[test]
fn vacuum_backup_and_run_contract_validation_fail_closed() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let fw_dir = tmp.path().join("secrets.db");
    fs::create_dir_all(&fw_dir)?;
    let link_parent = tmp.path().join("safe_alias");
    std::os::unix::fs::symlink(&fw_dir, &link_parent)?;

    let writer = EurekaLedgerWriter::open_exclusive(&tmp.path().join("src.db"))?;
    assert_eq!(
        writer
            .vacuum_into_backup(&link_parent.join("sub").join("bak.db"))
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert_eq!(
        writer
            .vacuum_into_backup(&tmp.path().join("restricted_external.db"))
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    let good_bak = tmp.path().join("backups").join("clean_bak.db");
    let bak_sha = writer.vacuum_into_backup(&good_bak)?;
    assert_eq!(bak_sha.len(), 64);
    assert!(
        tmp.path()
            .join("backups")
            .join("clean_bak.db.sha256")
            .is_file()
    );
    drop(writer);
    let reader =
        EurekaLedgerReader::open_readonly(&format!("file:{}?mode=ro", good_bak.display()))?;
    assert!(reader.verify_ledger()?.chain_verified);

    let invalid_rc = json!({
        "schema": "nohumanlab-run-contract/v1",
        "created_unix_s": 200,
        "deadline_unix_s": 100,
        "budget": {},
        "stall": {"window": 5, "min_delta": 0.0, "direction": "higher_is_better"},
        "finish": {"command": "cargo test", "verifier_sha256_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "on_deadline": "harvest"
    })
    .to_string();
    assert_eq!(
        seal_run_contract_json(&invalid_rc)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    let esc_dlp_rc = json!({
        "schema": "nohumanlab-run-contract/v1",
        "created_unix_s": 100,
        "deadline_unix_s": 500,
        "budget": {},
        "stall": {"window": 5, "min_delta": 0.0, "direction": "higher_is_better"},
        "finish": {"command": "\u{0073}ecrets.db", "verifier_sha256_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "on_deadline": "harvest"
    })
    .to_string()
    .replace("secrets.db", r"\u0073ecrets.db");
    assert_eq!(
        seal_run_contract_json(&esc_dlp_rc)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    let esc_nul_rc = esc_dlp_rc.replace(r"\u0073ecrets.db", r"echo\u0000sh");
    assert_eq!(
        seal_run_contract_json(&esc_nul_rc)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    let valid_rc = json!({
        "schema": "nohumanlab-run-contract/v1",
        "created_unix_s": 100,
        "deadline_unix_s": 500,
        "budget": {},
        "stall": {"window": 5, "min_delta": 0.0, "direction": "higher_is_better"},
        "finish": {"command": "cargo test", "verifier_sha256_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "on_deadline": "harvest"
    })
    .to_string();
    assert_eq!(seal_run_contract_json(&valid_rc)?.len(), 64);
    Ok(())
}

#[test]
fn backtest_propagates_manifest_commit_and_rejects_mismatch() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("snaps");
    fs::create_dir_all(&snap_root)?;
    let man_path = tmp.path().join("man.json");
    fs::write(
        &man_path,
        r#"{"schema":"cs-eureka/snapshot-manifest/v2","protocol_sha256":"dead","science_skills_commit":"abc123commit","entries":{}}"#,
    )?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    let proto_base = |commit_opt: Option<&str>| {
        let mut v = json!({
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
                "constants": {
                    "mendelian_sources": ["orphanet"], "retroactive_audit_sources": [],
                    "min_mendelian_score": 0.6, "orthogonality_active_threshold": 0.15,
                    "orthogonality_min_active_axes": 3, "orthogonality_under3_penalty": 0.5,
                    "reactome_max_entities": 250, "reactome_total_pathways": 2700.0,
                    "string_min_score": 0.7
                },
                "statistical_tests": {"fdr_alpha": 0.05, "permutation_iterations": 100, "permutation_seed": 42},
                "calibration_pass_gates": {
                    "combined_min_auroc": 0.0, "panel_b_min_auroc": 0.0,
                    "combined_min_recall_at_10": 0.0, "panel_b_min_recall_at_5_or_10": {"recall_at_5": 0.0, "recall_at_10": 0.0},
                    "max_empirical_decoy_fpr_at_q05_panel_a": 1.0, "max_empirical_decoy_fpr_at_q05_panel_b": 1.0,
                    "min_gate4_current_2026_catch_rate": 0.0
                }
            }
        });
        if let Some(c) = commit_opt {
            v["science_skills_commit"] = json!(c);
        }
        v
    };
    let ok_rep = run_backtest_from_store(&serde_json::to_vec(&proto_base(None))?, &store)?;
    assert_eq!(ok_rep.science_skills_commit.as_ref(), "abc123commit");
    let bad_err =
        run_backtest_from_store(&serde_json::to_vec(&proto_base(Some("other999")))?, &store);
    assert_eq!(
        bad_err.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    Ok(())
}
