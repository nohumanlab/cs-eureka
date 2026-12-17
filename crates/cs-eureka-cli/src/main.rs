#![forbid(unsafe_code)]

//! `cs-eureka` CLI.
//!
//! Subcommands: `register`, `collect`, `backtest`, `sweep`, `novelty`, `verify-ledger`, `status`.
//! Enforces `--dry-run` default on `collect`/`sweep`, redacted error diagnostics,
//! and exact exit codes `0 / 2 / 3 / 4 / 5 / 6 / 7`.

mod live_cmds;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cs_eureka_core::endpoints::{check_remote_upload_gate, validate_bridge_env_key};
use cs_eureka_core::gate0_biosecurity::{
    Gate0Request, evaluate_gate0, evaluate_gate0_protocol_json, read_regular_file_bounded,
};
use cs_eureka_core::gate1_snapshot::{SnapshotStore, load_0600_secret_key};
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter};
use cs_eureka_core::gate3_stats::run_backtest_from_store;
use cs_eureka_core::gate4_novelty::dossier::write_atomic_regular_file;
use cs_eureka_core::schema::{
    EurekaError, EurekaExitCode, MAX_INPUT_BYTES, seal_run_contract_json, sha256_hex,
    validate_t_cut_prefix, validate_t_cut_with_year,
};
use cs_eureka_policy::run_contract::RUN_CONTRACT_SCHEMA;
use live_cmds::{
    cmd_export_tenet_receipt, cmd_novelty, cmd_sweep, default_db_path, flag_value, has_flag,
    now_unix_nanos, now_utc_iso, resolve_explicit_protocol_id,
};
use serde_json::json;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let cmd_name = args.first().map_or("help", String::as_str);
    match dispatch(&args, json_mode) {
        Ok(payload) => {
            if json_mode {
                println!("{payload}");
            } else if let Some(msg) = payload.get("human_summary").and_then(|v| v.as_str()) {
                println!("{msg}");
            } else {
                println!("{payload}");
            }
            ExitCode::from(EurekaExitCode::Ok.code())
        }
        Err(err) => {
            let code = err.exit_code();
            let redacted = err.redacted_message();
            let remediation = code.remediation();
            if json_mode {
                let obj = json!({
                    "ok": false,
                    "command": cmd_name,
                    "exit_code": code.code(),
                    "error": redacted.as_ref(),
                    "remediation": remediation,
                });
                println!("{obj}");
            }
            eprintln!("cs-eureka error ({cmd_name}): {redacted} | next: {remediation}");
            ExitCode::from(code.code())
        }
    }
}

fn dispatch(args: &[String], _json_mode: bool) -> Result<serde_json::Value, EurekaError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(json!({
            "ok": true,
            "human_summary": "cs-eureka subcommands: register | collect | backtest | sweep | novelty | verify-ledger | status | export-tenet-receipt"
        }));
    };
    let rest = &args[1..];
    match sub {
        "--help" | "-h" | "help" => Ok(json!({
            "ok": true,
            "human_summary": "cs-eureka {register|collect|backtest|sweep|novelty|verify-ledger|status|export-tenet-receipt} [--json]"
        })),
        "register" => cmd_register(rest),
        "collect" => cmd_collect(rest),
        "backtest" => cmd_backtest(rest),
        "sweep" => cmd_sweep(rest),
        "novelty" => cmd_novelty(rest),
        "verify-ledger" => cmd_verify_ledger(rest),
        "status" => cmd_status(rest),
        "export-tenet-receipt" => cmd_export_tenet_receipt(rest),
        other => Err(EurekaError::MalformedPayload(
            format!("unknown subcommand `{other}`").into_boxed_str(),
        )),
    }
}

fn cmd_register(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let track_raw = flag_value(args, "--track")?
        .ok_or_else(|| EurekaError::MalformedPayload("register requires --track <slug>".into()))?;
    let proto_path = flag_value(args, "--protocol-file")?.ok_or_else(|| {
        EurekaError::MalformedPayload("register requires --protocol-file <path>".into())
    })?;
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let raw = read_regular_file_bounded(Path::new(proto_path), MAX_INPUT_BYTES)?;
    let ident = Path::new(proto_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("protocol");
    let (proto_text, proto_val, track) =
        evaluate_gate0_protocol_json(Some(track_raw), ident, &raw)?;
    let t_cut = proto_val
        .get("t_cut")
        .and_then(|v| v.as_str())
        .ok_or_else(|| EurekaError::MalformedPayload("protocol missing string `t_cut`".into()))?;
    if let Some(year_val) = proto_val.get("t_cut_year") {
        let raw_year = year_val.as_i64().ok_or_else(|| {
            EurekaError::MalformedPayload("protocol `t_cut_year` must be an integer".into())
        })?;
        let expected_year = i32::try_from(raw_year).map_err(|_| {
            EurekaError::MalformedPayload("protocol `t_cut_year` out of i32 bounds".into())
        })?;
        let _ = validate_t_cut_with_year(t_cut, expected_year)?;
    } else {
        let _ = validate_t_cut_prefix(t_cut)?;
    }

    let proto_sha = sha256_hex(&raw);
    let explicit_pid = resolve_explicit_protocol_id(args)?;
    let protocol_id =
        explicit_pid.map_or_else(|| format!("proto_{}", &proto_sha[..12]), str::to_owned);
    if let Some(pid) = explicit_pid {
        let _ = evaluate_gate0(&Gate0Request {
            track: track.as_str().into(),
            identifier: pid.into(),
            description: "Protocol ID registration".into(),
            ncbi_taxids: Vec::new(),
        })?;
    }
    let rc_sha = match flag_value(args, "--run-contract-file")? {
        Some(rc_path) => {
            let rc_bytes = read_regular_file_bounded(Path::new(rc_path), MAX_INPUT_BYTES)?;
            let rc_str = std::str::from_utf8(&rc_bytes).map_err(|err| {
                EurekaError::MalformedPayload(
                    format!("run-contract invalid UTF-8: {err}").into_boxed_str(),
                )
            })?;
            seal_run_contract_json(rc_str)?
        }
        None => sha256_hex(RUN_CONTRACT_SCHEMA.as_bytes()),
    };

    let writer = EurekaLedgerWriter::open_exclusive(&db_path)?;
    let rec_hash = writer.record_protocol_registration(
        &protocol_id,
        track,
        t_cut,
        &proto_sha,
        &rc_sha,
        proto_text,
        &now_utc_iso(),
    )?;

    Ok(json!({
        "ok": true,
        "command": "register",
        "protocol_id": protocol_id,
        "track": track.as_str(),
        "protocol_sha256": proto_sha,
        "record_hash": rec_hash,
        "db_path": db_path.display().to_string(),
        "human_summary": format!("registered {protocol_id} ({}) sha256={proto_sha}", track.as_str()),
    }))
}

fn cmd_collect(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let protocol_id = resolve_explicit_protocol_id(args)?.unwrap_or("proto_default");
    let source = flag_value(args, "--source")?.unwrap_or("opentargets");
    let live = has_flag(args, "--live") && !has_flag(args, "--dry-run");
    let redzone_approved = has_flag(args, "--redzone-approved");
    let track_raw = flag_value(args, "--track")?.unwrap_or("DrugRepurposingRareDisease");
    let _g0 = evaluate_gate0(&Gate0Request {
        track: track_raw.into(),
        identifier: protocol_id.into(),
        description: format!("Snapshot collection from source `{source}`").into_boxed_str(),
        ncbi_taxids: Vec::new(),
    })?;
    let policy = check_remote_upload_gate(source, redzone_approved)?;
    let key_name_opt = flag_value(args, "--key-name")?;
    if let Some(kn) = key_name_opt {
        let _ = validate_bridge_env_key(kn)?;
    }
    if live && policy.requires_0600_key {
        let key_path = flag_value(args, "--key-file")?.ok_or_else(|| {
            EurekaError::ConfigOrReplica(
                format!("live collection from `{source}` requires --key-file <0600_path>")
                    .into_boxed_str(),
            )
        })?;
        let key_name = validate_bridge_env_key(key_name_opt.unwrap_or("ALPHAGENOME_API_KEY"))?;
        let _ = load_0600_secret_key(Path::new(key_path), key_name)?;
    }

    Ok(json!({
        "ok": true,
        "command": "collect",
        "protocol_id": protocol_id,
        "source": policy.source_id,
        "base_url": policy.base_url,
        "dry_run": !live,
        "max_qps_keyless": policy.max_qps_keyless,
        "human_summary": format!(
            "collect {} source={} dry_run={} max_qps={}",
            protocol_id, policy.source_id, !live, policy.max_qps_keyless
        ),
    }))
}

fn persist_backtest_to_ledger(
    db_path: &Path,
    protocol_id: &str,
    report: &cs_eureka_core::gate3_stats::BacktestCalibrationReport,
) -> Result<(), EurekaError> {
    let writer = EurekaLedgerWriter::open_exclusive(db_path)?;
    let ts = now_utc_iso();
    let nonce = now_unix_nanos();
    let manifest_prefix = report
        .snapshot_manifest_sha256
        .get(..12)
        .unwrap_or(&report.snapshot_manifest_sha256);
    let manifest_id = format!("man_{manifest_prefix}_{nonce}");
    writer.with_immediate_tx(|tx| {
        let _ = tx.record_snapshot_manifest(
            &manifest_id,
            protocol_id,
            &report.snapshot_manifest_sha256,
            report.snapshots_verified,
            &report.science_skills_commit,
            &ts,
        )?;
        for cert in [
            &report.full_unfiltered,
            &report.track1a_known_target_pathway,
        ] {
            let eval_id = format!("eval_{protocol_id}_{}_{nonce}", cert.scope.as_str());
            let cert_id = format!("cert_{protocol_id}_{}_{nonce}", cert.scope.as_str());
            let cert_json = serde_json::to_string(cert).map_err(|err| {
                EurekaError::MalformedPayload(format!("cert JSON error: {err}").into_boxed_str())
            })?;
            let cert_sha = sha256_hex(cert_json.as_bytes());
            let _ = tx.record_evaluation(
                &eval_id,
                protocol_id,
                cert.scope,
                &report.results_sha256,
                &cert_json,
                &ts,
            )?;
            let _ = tx.record_calibration_cert(
                &cert_id,
                protocol_id,
                report.track,
                cert.scope,
                &report.t_cut,
                &cert.verdict,
                &cert_sha,
                &report.results_sha256,
                &cert_json,
                &ts,
            )?;
        }
        Ok(())
    })
}

fn cmd_backtest(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let proto_path = flag_value(args, "--protocol-file")?.ok_or_else(|| {
        EurekaError::MalformedPayload("backtest requires --protocol-file <path>".into())
    })?;
    let manifest_path = flag_value(args, "--manifest")?.ok_or_else(|| {
        EurekaError::MalformedPayload("backtest requires --manifest <path>".into())
    })?;
    let snapshot_root = flag_value(args, "--snapshots-root")?.map_or_else(
        || {
            Path::new(manifest_path)
                .parent()
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        },
        PathBuf::from,
    );
    let protocol_id = resolve_explicit_protocol_id(args)?.unwrap_or("p1_track1_v2");
    let track_arg = flag_value(args, "--track")?;
    let t_cut_override = flag_value(args, "--t-cut")?;
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);

    let proto_bytes = read_regular_file_bounded(Path::new(proto_path), MAX_INPUT_BYTES)?;
    let (_proto_text, proto_val, track) =
        evaluate_gate0_protocol_json(track_arg, protocol_id, &proto_bytes)?;
    let proto_t_cut = proto_val
        .get("t_cut")
        .and_then(|v| v.as_str())
        .ok_or_else(|| EurekaError::MalformedPayload("protocol missing string `t_cut`".into()))?;
    let proto_sha = sha256_hex(&proto_bytes);
    let db_str = db_path.to_string_lossy();
    let reader = EurekaLedgerReader::open_readonly(&db_str)?;
    reader.verify_registered_protocol(protocol_id, track, proto_t_cut, &proto_sha)?;
    drop(reader);

    let store = SnapshotStore::open_readonly(&snapshot_root, Path::new(manifest_path))?;
    let report = run_backtest_from_store(&proto_bytes, &store)?;
    if let Some(tcut) = t_cut_override {
        let _ = validate_t_cut_prefix(tcut)?;
        if tcut != report.t_cut.as_ref() {
            return Err(EurekaError::MalformedPayload(
                format!(
                    "--t-cut `{tcut}` does not match protocol `{}`",
                    report.t_cut
                )
                .into_boxed_str(),
            ));
        }
    }
    persist_backtest_to_ledger(&db_path, protocol_id, &report)?;

    if let Some(out_file) = flag_value(args, "--out")? {
        let pretty = serde_json::to_string_pretty(&report).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("report serialize failed: {err}").into_boxed_str(),
            )
        })?;
        let out_bytes = format!("{pretty}\n");
        write_atomic_regular_file(Path::new(out_file), out_bytes.as_bytes())?;
    }

    let mut out = serde_json::to_value(&report).map_err(|err| {
        EurekaError::MalformedPayload(format!("value convert failed: {err}").into_boxed_str())
    })?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_owned(), json!(true));
        obj.insert("command".to_owned(), json!("backtest"));
        obj.insert(
            "human_summary".to_owned(),
            json!(format!(
                "backtest {} | snapshots={} | Full={} (Comb AUROC={:.4}, B FPR={:.4}) | Track1A={} (Comb AUROC={:.4}, B AUROC={:.4}, B FPR={:.4}) | Gate4={}/{} | results_sha256={}",
                protocol_id,
                report.snapshots_verified,
                report.full_unfiltered.verdict,
                report.full_unfiltered.combined.auroc,
                report.full_unfiltered.panel_b_fdr.empirical_decoy_fpr_at_q05,
                report.track1a_known_target_pathway.verdict,
                report.track1a_known_target_pathway.combined.auroc,
                report.track1a_known_target_pathway.panel_b_holdout.auroc,
                report.track1a_known_target_pathway.panel_b_fdr.empirical_decoy_fpr_at_q05,
                report.gate4_caught_count,
                report.gate4_total_positives,
                report.results_sha256
            )),
        );
    }
    Ok(out)
}

fn cmd_verify_ledger(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let db_uri = flag_value(args, "--db")?.map_or_else(
        || default_db_path().to_string_lossy().into_owned(),
        str::to_owned,
    );
    let reader = EurekaLedgerReader::open_readonly(&db_uri)?;
    let status = reader.verify_ledger()?;
    let mut out = serde_json::to_value(&status).map_err(|err| {
        EurekaError::MalformedPayload(format!("status serialize failed: {err}").into_boxed_str())
    })?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_owned(), json!(true));
        obj.insert("command".to_owned(), json!("verify-ledger"));
        obj.insert(
            "human_summary".to_owned(),
            json!(format!(
                "verify-ledger PASS: {} triggers={} tables={}",
                status.db_path,
                status.trigger_count,
                status.table_counts.len()
            )),
        );
    }
    Ok(out)
}

fn cmd_status(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let db_uri = flag_value(args, "--db")?.map_or_else(
        || default_db_path().to_string_lossy().into_owned(),
        str::to_owned,
    );
    let reader = EurekaLedgerReader::open_readonly(&db_uri)?;
    let status = reader.verify_ledger()?;
    let mut out = serde_json::to_value(&status).map_err(|err| {
        EurekaError::MalformedPayload(format!("status serialize failed: {err}").into_boxed_str())
    })?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_owned(), json!(true));
        obj.insert("command".to_owned(), json!("status"));
        obj.insert(
            "human_summary".to_owned(),
            json!(format!(
                "status PASS: db={} latest_protocol={:?} latest_cert={:?}",
                status.db_path, status.latest_protocol_id, status.latest_calibration_verdict
            )),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod live_cmds_tests;
#[cfg(test)]
mod tests;
