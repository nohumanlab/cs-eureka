#![forbid(unsafe_code)]

//! `cs-eureka-dock` CLI.

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cs_eureka_core::cli_helpers::{default_db_path, flag_value, has_flag};
use cs_eureka_core::gate0_biosecurity::read_regular_file_bounded;
use cs_eureka_core::gate4_novelty::dossier::write_atomic_regular_file;
use cs_eureka_core::schema::{EurekaError, EurekaExitCode, MAX_SNAPSHOT_BYTES};
use cs_eureka_dock::dlg_parser::parse_dlg_file;
use cs_eureka_dock::gates::{Track2EvaluationInput, evaluate_track2_gates};
use cs_eureka_dock::ledger::{
    DEFAULT_TRACK2_PROTOCOL_ID, load_verified_track2_protocol, parse_seal_manifest_metadata,
    record_p4c_evaluation, register_track2_protocol, require_track2_calibration_pass,
    seal_track2_calibration,
};
use cs_eureka_dock::policy::{
    MAX_TRACK2_BYTES, MIN_FREE_BYTES, check_disk_budget, check_kill_switch, check_pdb_allowed,
    check_remote_upload_target, probe_sm60_gpus,
};
use cs_eureka_dock::scheduler::{load_batch_manifest, run_dock_batch};
use serde_json::json;

fn write_optional_out(args: &[String], val: &serde_json::Value) -> Result<(), EurekaError> {
    if let Some(out_file) = flag_value(args, "--out")? {
        let pretty = serde_json::to_string_pretty(val).map_err(|err| {
            EurekaError::MalformedPayload(format!("JSON serialize failed: {err}").into_boxed_str())
        })?;
        write_atomic_regular_file(Path::new(out_file), format!("{pretty}\n").as_bytes())?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_mode = has_flag(&args, "--json");
    let cmd_name = args.first().map_or("help", String::as_str);
    match dispatch(&args) {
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
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "command": cmd_name,
                        "exit_code": code.code(),
                        "error": redacted.as_ref(),
                        "remediation": remediation,
                    })
                );
            }
            eprintln!("cs-eureka-dock error ({cmd_name}): {redacted} | next: {remediation}");
            ExitCode::from(code.code())
        }
    }
}

fn dispatch(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(json!({
            "ok": true,
            "human_summary": "cs-eureka-dock {preflight|register|schedule|parse|evaluate-gates|seal|record-p4c|require-p4b-pass} [--json]"
        }));
    };
    let rest = &args[1..];
    match sub {
        "--help" | "-h" | "help" => Ok(json!({
            "ok": true,
            "human_summary": "cs-eureka-dock {preflight|register|schedule|parse|evaluate-gates|seal|record-p4c|require-p4b-pass} [--json]"
        })),
        "preflight" => cmd_preflight(rest),
        "register" => cmd_register(rest),
        "schedule" => cmd_schedule(rest),
        "parse" => cmd_parse(rest),
        "evaluate-gates" => cmd_evaluate_gates(rest),
        "seal" => cmd_seal(rest),
        "record-p4c" => cmd_record_p4c(rest),
        "require-p4b-pass" => cmd_require_p4b_pass(rest),
        other => Err(EurekaError::MalformedPayload(
            format!("unknown subcommand `{other}`").into_boxed_str(),
        )),
    }
}

fn cmd_preflight(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    check_kill_switch()?;
    if let Some(pdb) = flag_value(args, "--check-pdb")? {
        let _ = check_pdb_allowed(pdb)?;
    }
    if let Some(target) = flag_value(args, "--check-remote")? {
        check_remote_upload_target(target, false)?;
    }
    let root = flag_value(args, "--track2-root")?.unwrap_or("./eureka-track2");
    let min_free = if has_flag(args, "--allow-low-free-in-dryrun") {
        0
    } else {
        MIN_FREE_BYTES
    };
    let disk = check_disk_budget(Path::new(root), min_free, MAX_TRACK2_BYTES)?;
    let gpus = if has_flag(args, "--check-gpu") {
        Some(probe_sm60_gpus()?)
    } else {
        None
    };
    Ok(json!({
        "ok": true,
        "command": "preflight",
        "workspace_bytes": disk.workspace_bytes,
        "free_bytes": disk.free_bytes,
        "max_workspace_bytes": disk.max_workspace_bytes,
        "min_free_bytes": disk.min_free_bytes,
        "gpus": gpus,
        "human_summary": format!(
            "preflight PASS: workspace={} B free={} B (sm_60 checked={})",
            disk.workspace_bytes,
            disk.free_bytes,
            has_flag(args, "--check-gpu")
        ),
    }))
}

fn cmd_register(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    check_kill_switch()?;
    let proto_path = flag_value(args, "--protocol-file")?.ok_or_else(|| {
        EurekaError::MalformedPayload("register requires --protocol-file <path>".into())
    })?;
    let protocol_id = flag_value(args, "--protocol-id")?.unwrap_or(DEFAULT_TRACK2_PROTOCOL_ID);
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let (proto_sha, rec_hash) =
        register_track2_protocol(&db_path, protocol_id, Path::new(proto_path))?;
    Ok(json!({
        "ok": true,
        "command": "register",
        "protocol_id": protocol_id,
        "protocol_sha256": proto_sha,
        "record_hash": rec_hash,
        "db_path": db_path.display().to_string(),
        "human_summary": format!("registered Track 2 protocol `{protocol_id}` sha256={proto_sha}"),
    }))
}

fn cmd_schedule(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let manifest_path = flag_value(args, "--manifest")?.ok_or_else(|| {
        EurekaError::MalformedPayload("schedule requires --manifest <path>".into())
    })?;
    let live = has_flag(args, "--live") && !has_flag(args, "--dry-run");
    let db_path = flag_value(args, "--db")?.map(PathBuf::from);
    let manifest = load_batch_manifest(Path::new(manifest_path))?;
    let report = run_dock_batch(&manifest, live, db_path.as_deref(), None)?;
    let out = serde_json::to_value(&report).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("batch report convert failed: {err}").into_boxed_str(),
        )
    })?;
    write_optional_out(args, &out)?;
    Ok(json!({
        "ok": true,
        "command": "schedule",
        "dry_run": report.dry_run,
        "job_count": report.job_count,
        "gpu_count": report.gpu_count,
        "report_sha256": report.report_sha256,
        "report": out,
        "human_summary": format!(
            "schedule {} dry_run={} jobs={} gpus={} sha256={}",
            report.protocol_id, report.dry_run, report.job_count, report.gpu_count, report.report_sha256
        ),
    }))
}

fn cmd_parse(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let dlg_path = flag_value(args, "--dlg")?
        .ok_or_else(|| EurekaError::MalformedPayload("parse requires --dlg <path>".into()))?;
    let parsed = parse_dlg_file(Path::new(dlg_path))?;
    let out = serde_json::to_value(&parsed).map_err(|err| {
        EurekaError::MalformedPayload(format!("parse DLG serialize failed: {err}").into_boxed_str())
    })?;
    write_optional_out(args, &out)?;
    Ok(json!({
        "ok": true,
        "command": "parse",
        "best_binding_energy_kcal": parsed.best_binding_energy_kcal,
        "best_run_id": parsed.best_run_id,
        "top_cluster_size": parsed.top_cluster_size,
        "dlg_sha256": parsed.dlg_sha256,
        "parsed": out,
        "human_summary": format!(
            "parse {} best={:.2} kcal/mol run={} cluster={} sha256={}",
            dlg_path,
            parsed.best_binding_energy_kcal,
            parsed.best_run_id,
            parsed.top_cluster_size,
            parsed.dlg_sha256
        ),
    }))
}

fn eval_cert_from_flags(
    args: &[String],
) -> Result<(PathBuf, cs_eureka_dock::gates::Track2CalibrationCert), EurekaError> {
    let proto_path = flag_value(args, "--protocol-file")?
        .ok_or_else(|| EurekaError::MalformedPayload("requires --protocol-file <path>".into()))?;
    let outcomes_path = flag_value(args, "--outcomes")?
        .ok_or_else(|| EurekaError::MalformedPayload("requires --outcomes <path>".into()))?;
    let protocol_id = flag_value(args, "--protocol-id")?.unwrap_or(DEFAULT_TRACK2_PROTOCOL_ID);
    let (proto_bytes, proto, _track) =
        load_verified_track2_protocol(Path::new(proto_path), protocol_id)?;
    let out_bytes = read_regular_file_bounded(Path::new(outcomes_path), MAX_SNAPSHOT_BYTES)?;
    let input: Track2EvaluationInput = serde_json::from_slice(&out_bytes).map_err(|err| {
        EurekaError::MalformedPayload(format!("outcomes JSON invalid: {err}").into_boxed_str())
    })?;
    let cert = evaluate_track2_gates(&proto, &proto_bytes, &input)?;
    Ok((PathBuf::from(proto_path), cert))
}

fn cmd_evaluate_gates(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let (_proto_path, cert) = eval_cert_from_flags(args)?;
    let val = serde_json::to_value(&cert).map_err(|err| {
        EurekaError::MalformedPayload(format!("cert value failed: {err}").into_boxed_str())
    })?;
    write_optional_out(args, &val)?;
    Ok(json!({
        "ok": true,
        "command": "evaluate-gates",
        "verdict": cert.verdict,
        "all_passed": cert.all_passed,
        "gate_checks": cert.gate_checks,
        "cert": val,
        "human_summary": format!(
            "evaluate-gates {} | T2-1={} T2-2={} (AUROC={:.4}) T2-3={} T2-4={} | cert_sha256={}",
            cert.verdict,
            cert.gate_passed("T2-1"),
            cert.gate_passed("T2-2"),
            cert.t2_2_combined.auroc,
            cert.gate_passed("T2-3"),
            cert.gate_passed("T2-4"),
            cert.cert_sha256
        ),
    }))
}

fn cmd_seal(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    check_kill_switch()?;
    let (proto_path, cert) = eval_cert_from_flags(args)?;
    let protocol_id = flag_value(args, "--protocol-id")?.unwrap_or(DEFAULT_TRACK2_PROTOCOL_ID);
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let (manifest_sha, entry_count) = match flag_value(args, "--manifest")? {
        Some(mp) => {
            let mb = read_regular_file_bounded(Path::new(mp), MAX_SNAPSHOT_BYTES)?;
            parse_seal_manifest_metadata(&mb)?
        }
        None => (cert.results_sha256.clone(), cert.t2_1_controls.len()),
    };
    let (eval_hash, cert_hash) = seal_track2_calibration(
        &db_path,
        protocol_id,
        &proto_path,
        &manifest_sha,
        entry_count,
        &cert,
    )?;
    let val = serde_json::to_value(&cert).map_err(|err| {
        EurekaError::MalformedPayload(format!("cert value failed: {err}").into_boxed_str())
    })?;
    write_optional_out(args, &val)?;
    Ok(json!({
        "ok": true,
        "command": "seal",
        "protocol_id": protocol_id,
        "verdict": cert.verdict,
        "all_passed": cert.all_passed,
        "eval_record_hash": eval_hash,
        "cert_record_hash": cert_hash,
        "cert_sha256": cert.cert_sha256,
        "db_path": db_path.display().to_string(),
        "human_summary": format!(
            "seal {} verdict={} cert_sha256={} ledger_hash={}",
            protocol_id, cert.verdict, cert.cert_sha256, cert_hash
        ),
    }))
}

fn cmd_record_p4c(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    check_kill_switch()?;
    let proto_path = flag_value(args, "--protocol-file")?.ok_or_else(|| {
        EurekaError::MalformedPayload("record-p4c requires --protocol-file <path>".into())
    })?;
    let manifest_path = flag_value(args, "--manifest")?.ok_or_else(|| {
        EurekaError::MalformedPayload("record-p4c requires --manifest <path>".into())
    })?;
    let summary_path = flag_value(args, "--summary")?.ok_or_else(|| {
        EurekaError::MalformedPayload("record-p4c requires --summary <path>".into())
    })?;
    let protocol_id = flag_value(args, "--protocol-id")?.unwrap_or("p4c_track2_refinement_v1");
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let mb = read_regular_file_bounded(Path::new(manifest_path), MAX_SNAPSHOT_BYTES)?;
    let (manifest_sha, entry_count) = parse_seal_manifest_metadata(&mb)?;
    let receipt = record_p4c_evaluation(
        &db_path,
        protocol_id,
        Path::new(proto_path),
        &manifest_sha,
        entry_count,
        Path::new(summary_path),
    )?;
    Ok(json!({
        "ok": true,
        "command": "record-p4c",
        "protocol_id": protocol_id,
        "eval_id": receipt.eval_id,
        "calibration_cert_id": receipt.calibration_cert_id,
        "manifest_record_hash": receipt.manifest_record_hash,
        "eval_record_hash": receipt.eval_record_hash,
        "results_sha256": receipt.results_sha256,
        "entry_count": entry_count,
        "db_path": db_path.display().to_string(),
        "human_summary": format!(
            "record-p4c PASS: eval_id={} results_sha256={} entries={entry_count}",
            receipt.eval_id, receipt.results_sha256
        ),
    }))
}

fn cmd_require_p4b_pass(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    check_kill_switch()?;
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let cert_id = require_track2_calibration_pass(&db_path)?;
    Ok(json!({
        "ok": true,
        "command": "require-p4b-pass",
        "cert_id": cert_id,
        "db_path": db_path.display().to_string(),
        "human_summary": format!("require-p4b-pass PASS: cert_id={cert_id}"),
    }))
}
