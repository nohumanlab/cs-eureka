use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use cs_eureka_core::endpoints::{ENDPOINT_POLICIES, validate_bridge_env_key};
use cs_eureka_core::gate0_biosecurity::{
    Gate0Request, evaluate_gate0, evaluate_gate0_protocol_json, load_verified_denylist,
    verify_denylist_integrity,
};
use cs_eureka_core::gate1_snapshot::bridge::run_bridge_child_with_timeout;
use cs_eureka_core::gate1_snapshot::{
    SnapshotStore, invoke_sandboxed_uv_bridge, write_atomic_snapshot_blob,
};
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::gate4_novelty::contains_word_bounded;
use cs_eureka_core::gate4_novelty::dossier::write_atomic_regular_file;
use cs_eureka_core::schema::{
    BIOSECURITY_DENYLIST_SHA256, EurekaError, EurekaExitCode, ModalityScope, redact_error_text,
    sha256_hex,
};
use serde_json::json;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn write_exec_script(path: &Path, body: &str) -> Result<(), Box<dyn Error>> {
    // Write in a child process so concurrent test forks cannot inherit a writable FD (ETXTBSY).
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
        ])
        .arg(body)
        .arg(path)
        .status()?;
    assert!(
        status.success(),
        "write_exec_script failed for {}",
        path.display()
    );
    Ok(())
}

#[test]
fn f1_utf8_word_boundary_no_panic() {
    assert!(contains_word_bounded(
        "1β-blocker and β-blocker",
        "β-blocker"
    ));
    assert!(!contains_word_bounded("1α-syn", "α-syn"));
    assert!(contains_word_bounded(
        "potent γ-secretase modulator",
        "γ-secretase"
    ));
}

#[test]
fn f2_endpoints_and_bridge_key_parity() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bridge_path = manifest_dir
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");
    let py_keys_out = std::process::Command::new("python3")
        .arg("-c")
        .arg("import importlib.util, json, sys; spec = importlib.util.spec_from_file_location('b', sys.argv[1]); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); print(json.dumps(sorted(mod.ALLOWED_SKILLS.keys())))")
        .arg(&bridge_path)
        .output()?;
    assert!(py_keys_out.status.success());
    let py_keys: Vec<String> = serde_json::from_slice(&py_keys_out.stdout)?;
    let mut rust_keys: Vec<String> = ENDPOINT_POLICIES
        .iter()
        .map(|p| p.source_id.to_owned())
        .collect();
    rust_keys.sort();
    assert_eq!(
        py_keys, rust_keys,
        "ENDPOINT_POLICIES and ALLOWED_SKILLS drifted"
    );
    Ok(())
}

#[test]
fn f2_sandboxed_uv_bridge_roundtrip() -> Result<(), Box<dyn Error>> {
    let bridge_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");

    let tmp = TempDir::new()?;
    let skills_root = tmp.path().join("skills");
    let pubmed_script = skills_root.join("pubmed_database/scripts/pubmed_api.py");
    fs::create_dir_all(
        pubmed_script
            .parent()
            .ok_or("missing pubmed script parent")?,
    )?;
    fs::write(
        &pubmed_script,
        "import json, pathlib, sys\npathlib.Path(sys.argv[1]).write_text(json.dumps({'ok': True, 'args': sys.argv[2:]}))\n",
    )?;
    let expected_script_sha = sha256_hex(&fs::read(&pubmed_script)?);

    let scrub = tmp.path().join("scrub_home");
    fs::create_dir_all(&scrub)?;
    fs::set_permissions(&scrub, fs::Permissions::from_mode(0o700))?;
    let dry_out = std::process::Command::new("python3")
        .env_clear()
        .env("HOME", &scrub)
        .arg(&bridge_path)
        .args([
            "--source",
            "pubmed",
            "--skills-root",
            skills_root.to_str().ok_or("non-utf8 path")?,
            "--live",
            "--dry-run",
            "--",
            "--query",
            "RPS19",
        ])
        .output()?;
    assert!(dry_out.status.success());
    let dry_val: serde_json::Value = serde_json::from_slice(&dry_out.stdout)?;
    assert_eq!(
        dry_val.get("dry_run").and_then(serde_json::Value::as_bool),
        Some(true)
    );

    let bad_timeout = std::process::Command::new("python3")
        .env_clear()
        .env("HOME", &scrub)
        .arg(&bridge_path)
        .args([
            "--source",
            "pubmed",
            "--skills-root",
            skills_root.to_str().ok_or("non-utf8 path")?,
            "--timeout-secs",
            "999",
        ])
        .output()?;
    assert!(!bad_timeout.status.success());

    let mock_uv = tmp.path().join("mock_uv.sh");
    write_exec_script(
        &mock_uv,
        "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    *.py) exec python3 \"$@\" ;;\n    *) shift ;;\n  esac\ndone\nexit 2\n",
    )?;

    let env_live = invoke_sandboxed_uv_bridge(
        &mock_uv,
        &bridge_path,
        &skills_root,
        "pubmed",
        true,
        &["--dry-run", "query_term"],
        false,
        None,
        Some(expected_script_sha.as_ref()),
    )?;
    assert_eq!(env_live.source.as_ref(), "pubmed");
    assert_eq!(
        env_live.script_sha256.as_ref(),
        expected_script_sha.as_ref()
    );
    assert!(env_live.payload.contains("\"ok\": true"));

    let tamper_err = invoke_sandboxed_uv_bridge(
        &mock_uv,
        &bridge_path,
        &skills_root,
        "pubmed",
        false,
        &[],
        false,
        None,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
    );
    assert_eq!(
        tamper_err.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    Ok(())
}

#[test]
fn f2_real_uv_pep723_and_env_allowlist() -> Result<(), Box<dyn Error>> {
    let bridge_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");
    let tmp = TempDir::new()?;
    let skills_root = tmp.path().join("skills");
    fs::create_dir_all(&skills_root)?;
    let bad_home = std::process::Command::new("python3")
        .env_clear()
        .arg(&bridge_path)
        .args([
            "--source",
            "pubmed",
            "--skills-root",
            skills_root.to_str().ok_or("non-utf8 path")?,
            "--dry-run",
        ])
        .output()?;
    assert!(!bad_home.status.success(), "unset HOME must fail closed");
    let mock_uv = tmp.path().join("mock_uv.sh");
    write_exec_script(&mock_uv, "#!/bin/sh\nexit 0\n")?;

    let bad_env = Zeroizing::new("bad_val".to_owned());
    let env_err = invoke_sandboxed_uv_bridge(
        &mock_uv,
        &bridge_path,
        &skills_root,
        "pubmed",
        false,
        &[],
        false,
        Some(("LD_PRELOAD", &bad_env)),
        None,
    );
    assert_eq!(
        env_err.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );

    if let (Some(real_uv), Some(real_skills)) = (
        std::env::var_os("CS_EUREKA_UV_BIN").map(PathBuf::from),
        std::env::var_os("CS_EUREKA_SKILLS_ROOT").map(PathBuf::from),
    ) && real_uv.is_file()
        && real_skills.is_dir()
    {
        let real_env = invoke_sandboxed_uv_bridge(
            &real_uv,
            &bridge_path,
            &real_skills,
            "chembl",
            true,
            &["--help"],
            false,
            None,
            None,
        )?;
        assert_eq!(real_env.source.as_ref(), "chembl");
        assert_eq!(real_env.returncode, 0);
    }
    Ok(())
}

#[test]
fn f3_protocol_json_gate0_screening() {
    let bad_proto_pathogen = json!({
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2024-12-31T23:59:59Z",
        "diseases": [{"name": "Bacillus anthracis screening"}]
    })
    .to_string();
    assert_eq!(
        evaluate_gate0_protocol_json(
            Some("DrugRepurposingRareDisease"),
            "proto_test",
            bad_proto_pathogen.as_bytes()
        )
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );

    let bad_proto_dlp = json!({
        "track": "DrugRepurposingRareDisease",
        "t_cut": "2024-12-31T23:59:59Z",
        "notes": "leak /etc/kubernetes/secrets/secrets.db"
    })
    .to_string();
    assert_eq!(
        evaluate_gate0_protocol_json(
            Some("DrugRepurposingRareDisease"),
            "proto_test",
            bad_proto_dlp.as_bytes()
        )
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let mismatch_proto = json!({
        "track": "DarkProteomeBenignEnzyme",
        "t_cut": "2024-12-31T23:59:59Z"
    })
    .to_string();
    assert_eq!(
        evaluate_gate0_protocol_json(
            Some("DrugRepurposingRareDisease"),
            "proto_test",
            mismatch_proto.as_bytes()
        )
        .err()
        .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );

    let taxid_res = evaluate_gate0(&Gate0Request {
        track: "DrugRepurposingRareDisease".into(),
        identifier: "tx_case".into(),
        description: "benign".into(),
        ncbi_taxids: vec!["TXID:1392".into()],
    });
    assert_eq!(
        taxid_res.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::BiosecurityPolicyRejected)
    );
}

#[test]
fn gate0_denylist_rodata_and_unicode_escape_bypass_blocked() {
    assert!(load_verified_denylist().is_ok());
    let tampered = b"schema = \"cs-eureka-biosec-deny/v1\"\nversion = 999\n";
    let err = verify_denylist_integrity(tampered, BIOSECURITY_DENYLIST_SHA256);
    assert!(matches!(
        err,
        Err(EurekaError::BiosecurityDenylistTamper(_))
    ));
    if let Err(e) = err {
        assert_eq!(e.exit_code(), EurekaExitCode::BiosecurityDenylistTamper);
    }

    let ok = evaluate_gate0(&Gate0Request {
        track: "DrugRepurposingRareDisease".into(),
        identifier: "nilotinib__diamond_blackfan_anemia".into(),
        description: "Nilotinib repurposing for RPS19 Diamond-Blackfan anemia and sericin".into(),
        ncbi_taxids: Vec::new(),
    });
    assert!(ok.is_ok());

    for raw_json in [
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"\u0072icin test"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"gain\u002dof\u002dfunction"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi_taxon_id":"1392"}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"\u0074xid":1392}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":["\u0074xid",1392]}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"taxid":{"id":1392}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi_taxon_ids":[1392]}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi_taxon_id":"1\u200b392"}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"tax_id":"\uFF11\uFF13\uFF19\uFF12"}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"taxid":{"id":"1\u200b392"}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"taxid":{"id":1392.0}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":["\u0074ax_id",1392]}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":["ncbi_taxon_id",1392]}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tax_id: 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ri\u0007cin"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ri\u2060cin"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"taxid: 1 3 9 2"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"t.a.x.i.d 1.3.9.2"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi_tax":1392}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"taxon":"01392"}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tax id: 01392"}"#.as_slice(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{0422}etrodotoxin\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{0423}ersinia pestis\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ri\u{0081}cin\"}".as_bytes(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitaxon: 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitaxonid1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"taxonid: 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbi_taxids: 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"n.c.b.i.t.a.x.o.n 1.3.9.2"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"taxid":"tax:1392"}}"#.as_slice(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{0455}mallpox\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{0455}axitoxin\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{0458}unin virus\"}".as_bytes(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"b.o.t.u.l.i.n.u.m t.o.x.i.n a.b"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"tx_id":1392}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"tx_ids":["taxids:1392","tx:01392"]}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tx id: 1392 and ncbi_tx_id: 632"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"Neutralize R.I.C.I.N A-chain and S.M.A.L.L.P.O.X I"}"#.as_slice(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{03A4}etrodotoxin and \u{03A5}ersinia pestis\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"r\u{0399}cin ri\u{061C}cin ri\u{E0020}cin \u{0442}etrodotoxin\"}".as_bytes(),
    ] {
        assert_eq!(
            evaluate_gate0_protocol_json(Some("DrugRepurposingRareDisease"), "proto_esc", raw_json)
                .err()
                .map(|e| e.exit_code()),
            Some(EurekaExitCode::BiosecurityPolicyRejected)
        );
    }
    for tax_arg in ["taxids:1392", "tx:1392", "taxonids:001392", "tx1392"] {
        assert_eq!(
            evaluate_gate0(&Gate0Request {
                track: "DrugRepurposingRareDisease".into(),
                identifier: "proto_tax_arg".into(),
                description: "benign rare disease screen".into(),
                ncbi_taxids: vec![tax_arg.into()],
            })
            .err()
            .map(|e| e.exit_code()),
            Some(EurekaExitCode::BiosecurityPolicyRejected)
        );
    }

    for dlp_or_nul in [
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"\u0073ecrets.db"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"bad\u0000byte"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"restricted_external.db"}"#.as_slice(),
    ] {
        assert_eq!(
            evaluate_gate0_protocol_json(Some("DrugRepurposingRareDisease"), "proto_esc", dlp_or_nul)
                .err()
                .map(|e| e.exit_code()),
            Some(EurekaExitCode::MalformedPayload)
        );
    }
}

#[test]
fn gate0_unicode_whitespace_greek_lowercase_and_ncbi_txid_blocked() {
    for raw_json in [
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ricin\u{2028}assay\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ricin\u{2029}assay\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ricin\u{202F}assay\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ricin\\u000Bassay\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ricin\\u000Cassay\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"tax_id\u{2028}1392\"}".as_bytes(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi_tx_id":{"val":1392}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi_tx_id":["id:1392"]}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbi-tx-id":1392}}"#.as_slice(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"meta\":{\"t\u{200B}ax_id\":{\"val\":1392}}}".as_bytes(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tax_id1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tx_id1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbi_tax_id1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitax_id1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitx_id1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitaxon_id1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitaxon_id: 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbi1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbitaxon":{"val":1392}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbitax":{"val":1392}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbitx":{"val":1392}}}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","meta":{"ncbitaxonids":{"val":1392}}}"#.as_slice(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"meta\":{\"\u{FF4E}\u{FF43}\u{FF42}\u{FF49}\u{200B}_\u{FF54}\u{FF41}\u{FF58}\u{FF4F}\u{FF4E}_\u{FF49}\u{FF44}\u{FF53}\":{\"val\":1392}}}".as_bytes(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitax1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitx1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbitaxon1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"taxon1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tax1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"tx1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbi ncbitaxon 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbi ncbitax 1392"}"#.as_slice(),
        br#"{"track":"DrugRepurposingRareDisease","t_cut":"2024-12-31T23:59:59Z","notes":"ncbi ncbitx 1392"}"#.as_slice(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"small\u{03C1}ox\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"anthra\u{03C7}\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"r\u{03B9}cin\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"\u{03BD}ariola virus\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ri\u{03F2}in\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"bot\u{03C5}linum toxin\"}".as_bytes(),
        "{\"track\":\"DrugRepurposingRareDisease\",\"t_cut\":\"2024-12-31T23:59:59Z\",\"notes\":\"ri\u{1AB0}cin ri\u{1DC0}cin ri\u{20D0}cin ri\u{FE20}cin ri\u{E0100}cin\"}".as_bytes(),
    ] {
        assert_eq!(
            evaluate_gate0_protocol_json(Some("DrugRepurposingRareDisease"), "proto_unicode", raw_json)
                .err()
                .map(|e| e.exit_code()),
            Some(EurekaExitCode::BiosecurityPolicyRejected)
        );
    }
    for tax_arg in ["tax_id\u{2028}1392", "ncbi_tx_id:1392"] {
        assert_eq!(
            evaluate_gate0(&Gate0Request {
                track: "DrugRepurposingRareDisease".into(),
                identifier: "proto_tax_unicode".into(),
                description: "benign rare disease screen".into(),
                ncbi_taxids: vec![tax_arg.into()],
            })
            .err()
            .map(|e| e.exit_code()),
            Some(EurekaExitCode::BiosecurityPolicyRejected)
        );
    }
}

#[test]
fn fda_api_key_redaction_and_bridge_override_rejection() -> Result<(), Box<dyn Error>> {
    assert!(validate_bridge_env_key("FDA_API_KEY").is_ok());
    let scrubbed =
        redact_error_text("FDA_API_KEY=secret openfda_api_key=x semantic_scholar_api_key=y");
    assert!(!scrubbed.contains("fda_api_key") && !scrubbed.contains("FDA_API_KEY"));
    assert!(!scrubbed.contains("semantic_scholar_api_key"));

    let bridge_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("adapters")
        .join("science_skills_bridge.py");
    let tmp = TempDir::new()?;
    let skills_root = tmp.path().join("skills");
    let ot_script = skills_root.join("opentargets_database/scripts/query_opentargets.py");
    fs::create_dir_all(ot_script.parent().ok_or("missing ot parent")?)?;
    fs::write(&ot_script, "print('ok')\n")?;
    let scrub = tmp.path().join("scrub");
    fs::create_dir_all(&scrub)?;
    fs::set_permissions(&scrub, fs::Permissions::from_mode(0o700))?;

    for bad_arg in [
        "--output",
        "--output=/tmp/evil",
        "--out",
        "--out=/tmp/evil",
        "--output-d=/tmp/evil",
        "--o=/tmp/evil",
        "-o",
        "-o/tmp/evil",
        "--output-dir",
        "--",
    ] {
        let out = std::process::Command::new("python3")
            .env_clear()
            .env("HOME", &scrub)
            .arg(&bridge_path)
            .args([
                "--source",
                "opentargets",
                "--skills-root",
                skills_root.to_str().ok_or("non-utf8")?,
                "--dry-run",
                "--",
                bad_arg,
            ])
            .output()?;
        assert!(!out.status.success(), "bridge must reject `{bad_arg}`");
    }
    let ok_order = std::process::Command::new("python3")
        .env_clear()
        .env("HOME", &scrub)
        .arg(&bridge_path)
        .args([
            "--source",
            "opentargets",
            "--skills-root",
            skills_root.to_str().ok_or("non-utf8")?,
            "--dry-run",
            "--",
            "--order",
            "score",
            "--offset",
            "10",
        ])
        .output()?;
    assert!(
        ok_order.status.success(),
        "bridge must preserve --order/--offset"
    );

    let openalex_script = skills_root.join("literature_search_openalex/scripts/openalex_cli.py");
    fs::create_dir_all(openalex_script.parent().ok_or("missing openalex parent")?)?;
    fs::write(&openalex_script, "print('ok')\n")?;
    let bad_pdf = std::process::Command::new("python3")
        .env_clear()
        .env("HOME", &scrub)
        .arg(&bridge_path)
        .args([
            "--source",
            "openalex",
            "--skills-root",
            skills_root.to_str().ok_or("non-utf8")?,
            "--dry-run",
            "--",
            "download-pdf",
            "W123",
            "/tmp/x.pdf",
        ])
        .output()?;
    assert!(
        !bad_pdf.status.success(),
        "openalex must reject download-pdf"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bridge_timeout_does_not_hang_on_orphan_pipe_and_ledger_hardening() -> Result<(), Box<dyn Error>>
{
    let mut child = std::process::Command::new("sh")
        .args(["-c", "sleep 1 & wait"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let t0 = std::time::Instant::now();
    let res = run_bridge_child_with_timeout(&mut child, std::time::Duration::from_millis(120));
    assert_eq!(
        res.err().map(|e| e.exit_code()),
        Some(EurekaExitCode::GateBlocked)
    );
    assert!(t0.elapsed() < std::time::Duration::from_millis(800));

    assert_eq!(
        EurekaLedgerWriter::open_exclusive(&PathBuf::from(":memory:"))
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );

    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("hard.db");
    let writer = EurekaLedgerWriter::open_exclusive(&db_path)?;
    assert_eq!(
        writer
            .record_verdict_and_weave(
                "v_bad",
                "p1",
                "pair1",
                ModalityScope::Track1AKnownTargetPathway,
                "CandidateNovelInSilico",
                1.25,
                "sha",
                "2026-12-13T18:00:00Z",
                "cs-eureka-engine",
                "e0",
            )
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::MalformedPayload)
    );
    drop(writer);

    let conn = rusqlite::Connection::open(&db_path)?;
    conn.execute_batch(
        "DROP TRIGGER trg_no_upd_verdicts;
         CREATE TRIGGER trg_no_upd_verdicts BEFORE UPDATE ON verdicts WHEN 1=0
         BEGIN SELECT RAISE(ABORT, 'tampered'); END;",
    )?;
    drop(conn);
    let reader = EurekaLedgerReader::open_readonly(db_path.to_str().ok_or("non-utf8")?)?;
    assert_eq!(
        reader.verify_ledger().err().map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );

    let fw_dir = tmp.path().join("secrets.db");
    fs::create_dir_all(&fw_dir)?;
    let link_parent = tmp.path().join("safe_alias");
    std::os::unix::fs::symlink(&fw_dir, &link_parent)?;
    let nested_escape = link_parent.join("new_subdir").join("out.json");
    assert_eq!(
        write_atomic_regular_file(&nested_escape, b"{}")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert!(
        !fw_dir.join("new_subdir").exists(),
        "create_dir_all touched firewall target"
    );
    let dotdot_escape = tmp
        .path()
        .join("nonexistent")
        .join("..")
        .join("safe_alias")
        .join("sub")
        .join("out.json");
    assert_eq!(
        write_atomic_regular_file(&dotdot_escape, b"{}")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );
    assert!(
        !fw_dir.join("sub").exists(),
        "dotdot traversal touched firewall target"
    );
    assert_eq!(
        write_atomic_snapshot_blob(&link_parent.join("snaps"), b"{}")
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ConfigOrReplica)
    );

    let snap_root = tmp.path().join("snap_root");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&snap_root)?;
    let (sha, out_blob) = write_atomic_snapshot_blob(&outside, b"{}")?;
    let sub_link = snap_root.join("sub");
    std::os::unix::fs::symlink(&outside, &sub_link)?;
    let rel_escape = format!("sub/{}", out_blob.strip_prefix(&outside)?.to_string_lossy());
    let man_path = tmp.path().join("man_esc.json");
    fs::write(
        &man_path,
        serde_json::to_vec(&json!({
            "schema": "cs-eureka/snapshot-manifest/v2",
            "protocol_sha256": "deadbeef",
            "entries": {
                "k1": {"source_id": "s", "query_key": "k1", "sha256": sha.as_ref(), "rel_path": rel_escape, "bytes": 2, "ok": true}
            }
        }))?,
    )?;
    let store = SnapshotStore::open_readonly(&snap_root, &man_path)?;
    assert_eq!(
        store
            .read_verified_bytes("k1", true)
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    Ok(())
}
