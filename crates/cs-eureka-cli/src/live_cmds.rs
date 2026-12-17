//! Live `sweep` and `novelty` CLI command handlers & shared CLI helpers.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cs_eureka_core::gate0_biosecurity::{
    Gate0Request, evaluate_gate0, evaluate_gate0_protocol_json, read_regular_file_bounded,
    validate_utf8_input,
};
use cs_eureka_core::gate1_snapshot::SnapshotStore;
use cs_eureka_core::gate2_ledger::{EurekaLedgerReader, EurekaLedgerWriter, NoveltyLedgerItem};
use cs_eureka_core::gate3_stats::{
    LiveSweepConfig, LiveSweepReport, run_live_sweep_from_store, verify_live_sweep_report_digest,
};
use cs_eureka_core::gate4_novelty::{
    DiscoveryDossierEntry, LiveNoveltyConfig, LiveNoveltyReport,
    dossier::write_atomic_regular_file, export_live_novelty_dossier, export_novelty_dossier,
    run_live_novelty_audit,
};
use cs_eureka_core::schema::{
    DEFAULT_MAX_CANDIDATES, DiscoveryTrack, EurekaError, MAX_CANDIDATES_LIMIT, MAX_INPUT_BYTES,
    MAX_SNAPSHOT_BYTES, MIN_MAX_CANDIDATES, ModalityScope, NoveltyVerdict, scan_firewall_markers,
    sha256_hex, validate_t_cut_prefix,
};
use cs_eureka_core::tenet_dropbox::{
    EurekaSteppingStoneReceiptV1, TenetExportOutcome, export_eureka_receipt_dropbox,
    read_and_verify_eureka_receipt,
};
use serde_json::json;

static LEDGER_SEQ: AtomicU64 = AtomicU64::new(0);
const DEFAULT_NOVELTY_TOP_K: usize = 10;

pub(crate) use cs_eureka_core::cli_helpers::{
    default_db_path, flag_value, has_flag, now_unix_nanos, now_utc_unix as now_utc_iso,
};

pub(crate) fn next_unique_suffix() -> String {
    let seq = LEDGER_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}_{seq}", now_unix_nanos())
}

pub(crate) fn resolve_explicit_protocol_id(args: &[String]) -> Result<Option<&str>, EurekaError> {
    let by_proto = flag_value(args, "--protocol")?;
    let by_id = flag_value(args, "--protocol-id")?;
    match (by_proto, by_id) {
        (Some(a), Some(b)) if a != b => Err(EurekaError::MalformedPayload(
            format!("conflicting --protocol `{a}` and --protocol-id `{b}`").into_boxed_str(),
        )),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

pub(crate) fn parse_scope_and_track(
    args: &[String],
) -> Result<(DiscoveryTrack, ModalityScope), EurekaError> {
    let track_raw = flag_value(args, "--track")?.unwrap_or("DrugRepurposingRareDisease");
    let track = DiscoveryTrack::parse_allowlisted(track_raw).ok_or_else(|| {
        EurekaError::BiosecurityPolicyRejected(
            format!("track={track_raw} rule=DENY-001 (fail-closed, zero override)")
                .into_boxed_str(),
        )
    })?;
    let scope_raw = flag_value(args, "--scope")?.unwrap_or("FullUnfiltered");
    let scope = ModalityScope::parse(scope_raw).ok_or_else(|| {
        EurekaError::MalformedPayload(format!("invalid --scope `{scope_raw}`").into_boxed_str())
    })?;
    Ok((track, scope))
}

fn parse_scope_only(args: &[String]) -> Result<ModalityScope, EurekaError> {
    let scope_raw = flag_value(args, "--scope")?.unwrap_or("FullUnfiltered");
    ModalityScope::parse(scope_raw).ok_or_else(|| {
        EurekaError::MalformedPayload(format!("invalid --scope `{scope_raw}`").into_boxed_str())
    })
}

fn resolve_snapshot_root(args: &[String], manifest_path: &str) -> Result<PathBuf, EurekaError> {
    Ok(match flag_value(args, "--snapshots-root")? {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(manifest_path)
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
    })
}

fn persist_live_sweep_to_ledger(
    db_path: &Path,
    protocol_id: &str,
    cert_id: &str,
    report: &LiveSweepReport,
) -> Result<(Box<str>, Box<str>), EurekaError> {
    let writer = EurekaLedgerWriter::open_exclusive(db_path)?;
    let ts = now_utc_iso();
    let suffix = next_unique_suffix();
    let man_prefix = report
        .snapshot_manifest_sha256
        .get(..12)
        .unwrap_or(&report.snapshot_manifest_sha256);
    let manifest_id = format!("man_{man_prefix}_{suffix}");
    let eval_id = format!("eval_{protocol_id}_{}_{suffix}", report.scope.as_str());
    let summary_json = serde_json::json!({
        "schema": report.schema,
        "calibration_cert_id": cert_id,
        "candidate_count": report.candidate_count,
        "decoy_count": report.decoy_count,
        "eligible_candidate_count": report.eligible_candidate_count,
        "eligible_decoy_count": report.eligible_decoy_count,
        "surviving_hit_count": report.surviving_hit_count,
        "fdr_summary": report.fdr_summary,
        "leakage_audit": report.leakage_audit,
        "results_sha256": report.results_sha256,
    })
    .to_string();

    writer.with_immediate_tx(|tx| {
        let man_hash = tx.record_snapshot_manifest(
            &manifest_id,
            protocol_id,
            &report.snapshot_manifest_sha256,
            report.snapshots_verified,
            &report.science_skills_commit,
            &ts,
        )?;
        let eval_hash = tx.record_evaluation(
            &eval_id,
            protocol_id,
            report.scope,
            &report.results_sha256,
            &summary_json,
            &ts,
        )?;
        Ok((man_hash, eval_hash))
    })
}

fn run_sweep_live_scored(
    args: &[String],
    explicit_pid: Option<&str>,
    max_cand: usize,
    proto_path: &str,
    man_path: &str,
) -> Result<serde_json::Value, EurekaError> {
    let proto_bytes = read_regular_file_bounded(Path::new(proto_path), MAX_INPUT_BYTES)?;
    let proto_sha = sha256_hex(&proto_bytes);
    let protocol_id =
        explicit_pid.map_or_else(|| format!("proto_{}", &proto_sha[..12]), str::to_owned);
    let track_arg = flag_value(args, "--track")?;
    let (_pt, proto_val, track) =
        evaluate_gate0_protocol_json(track_arg, &protocol_id, &proto_bytes)?;
    let scope = parse_scope_only(args)?;
    let proto_t_cut = proto_val
        .get("t_cut")
        .and_then(|v| v.as_str())
        .ok_or_else(|| EurekaError::MalformedPayload("protocol missing string `t_cut`".into()))?;
    let _ = validate_t_cut_prefix(proto_t_cut)?;
    let t_cut_override = flag_value(args, "--t-cut")?.map(Into::into);
    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let db_str = db_path.to_string_lossy();
    let reader = EurekaLedgerReader::open_readonly(&db_str)?;
    reader.verify_registered_protocol(&protocol_id, track, proto_t_cut, &proto_sha)?;
    let cert_id = reader.require_calibration_pass(track, scope)?;
    drop(reader);

    let snap_root = resolve_snapshot_root(args, man_path)?;
    let store = SnapshotStore::open_readonly(&snap_root, Path::new(man_path))?;
    let report = run_live_sweep_from_store(
        &proto_bytes,
        &store,
        &LiveSweepConfig {
            scope,
            max_candidates: max_cand,
            t_cut_override,
        },
    )?;
    let (man_hash, eval_hash) =
        persist_live_sweep_to_ledger(&db_path, &protocol_id, &cert_id, &report)?;

    if let Some(out_file) = flag_value(args, "--out")? {
        let pretty = serde_json::to_string_pretty(&report).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("sweep report serialize failed: {err}").into_boxed_str(),
            )
        })?;
        if let Some(m) = scan_firewall_markers(&pretty) {
            return Err(EurekaError::MalformedPayload(
                format!("sweep report DLP violation: {m}").into_boxed_str(),
            ));
        }
        write_atomic_regular_file(Path::new(out_file), format!("{pretty}\n").as_bytes())?;
    }

    let mut out = serde_json::to_value(&report).map_err(|err| {
        EurekaError::MalformedPayload(format!("sweep value convert failed: {err}").into_boxed_str())
    })?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_owned(), json!(true));
        obj.insert("command".to_owned(), json!("sweep"));
        obj.insert("live".to_owned(), json!(true));
        obj.insert("protocol_id".to_owned(), json!(protocol_id));
        obj.insert("calibration_cert_id".to_owned(), json!(cert_id));
        obj.insert("manifest_record_hash".to_owned(), json!(man_hash));
        obj.insert("evaluation_record_hash".to_owned(), json!(eval_hash));
        obj.insert(
            "human_summary".to_owned(),
            json!(format!(
                "sweep --live {} ({}/{}) | candidates={} decoys={} | surviving_hits(q<=alpha,axes>=min)={} | decoy_fpr={:.4} | results_sha256={}",
                protocol_id,
                track.as_str(),
                scope.as_str(),
                report.eligible_candidate_count,
                report.eligible_decoy_count,
                report.surviving_hit_count,
                report.fdr_summary.empirical_decoy_fpr_at_q05,
                report.results_sha256
            )),
        );
    }
    Ok(out)
}

pub(crate) fn cmd_sweep(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let explicit_pid = resolve_explicit_protocol_id(args)?;
    let live = has_flag(args, "--live") && !has_flag(args, "--dry-run");
    let max_cand: usize = match flag_value(args, "--max-candidates")? {
        Some(raw) => raw.parse::<usize>().map_err(|_| {
            EurekaError::MalformedPayload("invalid --max-candidates integer".into())
        })?,
        None => DEFAULT_MAX_CANDIDATES,
    };
    if !(MIN_MAX_CANDIDATES..=MAX_CANDIDATES_LIMIT).contains(&max_cand) {
        return Err(EurekaError::MalformedPayload(
            format!("--max-candidates must be in {MIN_MAX_CANDIDATES}..={MAX_CANDIDATES_LIMIT}")
                .into_boxed_str(),
        ));
    }

    let proto_file_opt = flag_value(args, "--protocol-file")?;
    let manifest_opt = flag_value(args, "--manifest")?;
    if !live {
        let protocol_id = explicit_pid.unwrap_or("proto_default");
        let (track, scope) = parse_scope_and_track(args)?;
        let _g0 = evaluate_gate0(&Gate0Request {
            track: track.as_str().into(),
            identifier: protocol_id.into(),
            description: "Drug repurposing candidate sweep".into(),
            ncbi_taxids: Vec::new(),
        })?;
        if let Some(proto_path) = proto_file_opt {
            let bytes = read_regular_file_bounded(Path::new(proto_path), MAX_INPUT_BYTES)?;
            let _ = evaluate_gate0_protocol_json(Some(track.as_str()), protocol_id, &bytes)?;
        }
        return Ok(json!({
            "ok": true, "command": "sweep", "protocol_id": protocol_id,
            "track": track.as_str(), "scope": scope.as_str(),
            "dry_run": true, "max_candidates": max_cand,
            "human_summary": format!("sweep --dry-run ready (track={}, scope={}, max_candidates={max_cand})", track.as_str(), scope.as_str()),
        }));
    }

    match (proto_file_opt, manifest_opt) {
        (None, None) => {
            let protocol_id = explicit_pid.unwrap_or("proto_default");
            let (track, scope) = parse_scope_and_track(args)?;
            let _g0 = evaluate_gate0(&Gate0Request {
                track: track.as_str().into(),
                identifier: protocol_id.into(),
                description: "Drug repurposing candidate sweep".into(),
                ncbi_taxids: Vec::new(),
            })?;
            let db_uri = flag_value(args, "--db")?.map_or_else(
                || default_db_path().to_string_lossy().into_owned(),
                str::to_owned,
            );
            let cert_id = EurekaLedgerReader::open_readonly(&db_uri)?
                .require_calibration_pass(track, scope)?;
            Ok(json!({
                "ok": true, "command": "sweep", "protocol_id": protocol_id,
                "track": track.as_str(), "scope": scope.as_str(), "live": true,
                "calibration_cert_id": cert_id, "max_candidates": max_cand,
                "human_summary": format!("sweep --live unlocked by {cert_id} ({}/{})", track.as_str(), scope.as_str()),
            }))
        }
        (Some(_), None) | (None, Some(_)) => Err(EurekaError::MalformedPayload(
            "sweep --live scoring requires both --protocol-file and --manifest".into(),
        )),
        (Some(proto_path), Some(man_path)) => {
            run_sweep_live_scored(args, explicit_pid, max_cand, proto_path, man_path)
        }
    }
}

fn persist_novelty_report_to_ledger(
    db_path: &Path,
    protocol_id: &str,
    scope: ModalityScope,
    dossier_sha256: &str,
    parent_hash: &str,
    report: &LiveNoveltyReport,
) -> Result<cs_eureka_core::gate2_ledger::NoveltyBatchReceipt, EurekaError> {
    let ts = now_utc_iso();
    let suffix = next_unique_suffix();
    let mut audit_ids = Vec::with_capacity(report.entries.len());
    let mut verdict_ids = Vec::with_capacity(report.entries.len());
    let mut sources_blobs = Vec::with_capacity(report.entries.len());
    let mut stored_verdicts = Vec::with_capacity(report.entries.len());
    for (i, entry) in report.entries.iter().enumerate() {
        audit_ids.push(format!("aud_{protocol_id}_{i}_{suffix}"));
        verdict_ids.push(format!("verd_{protocol_id}_{i}_{suffix}"));
        let src_json = serde_json::json!({
            "classification": entry.classification.as_str(),
            "novelty_verdict": entry.novelty_verdict.map(NoveltyVerdict::as_str),
            "passes_gate3_significance": entry.passes_gate3_significance,
            "clinicaltrials_hits": entry.gate4_pair.current_view.clinicaltrials_hits,
            "pubmed_hits": entry.gate4_pair.current_view.pubmed_hits,
            "openalex_hits": entry.gate4_pair.current_view.openalex_hits,
            "europepmc_hits": entry.gate4_pair.current_view.europepmc_hits,
            "preprint_hits": entry.gate4_pair.current_view.preprint_hits,
            "indications": entry.indications,
            "safety_warnings": entry.safety.warnings,
        })
        .to_string();
        if let Some(m) = scan_firewall_markers(&src_json) {
            return Err(EurekaError::MalformedPayload(
                format!("novelty audit sources DLP violation: {m}").into_boxed_str(),
            ));
        }
        sources_blobs.push(src_json);
        stored_verdicts.push(
            entry
                .novelty_verdict
                .map_or("InsufficientStatisticalEvidence", NoveltyVerdict::as_str),
        );
    }
    let ledger_items: Vec<NoveltyLedgerItem<'_>> = report
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| NoveltyLedgerItem {
            audit_id: &audit_ids[i],
            verdict_id: &verdict_ids[i],
            protocol_id,
            pair_id: &e.pair_id,
            scope,
            audit_verdict: e.classification.as_str(),
            stored_novelty_verdict: stored_verdicts[i],
            q_bh_fdr: e.q_bh_fdr,
            sources_json: &sources_blobs[i],
            dossier_sha256,
            created_utc: &ts,
            causal_parent_owner: "cs-eureka-engine",
            causal_parent_hash: parent_hash,
        })
        .collect();
    EurekaLedgerWriter::open_exclusive(db_path)?.record_novelty_batch(&ledger_items)
}

fn run_novelty_live_scored(
    args: &[String],
    explicit_pid: Option<&str>,
    out_dir: &str,
    sweep_path: &str,
    proto_path: &str,
    man_path: &str,
) -> Result<serde_json::Value, EurekaError> {
    let top_k: usize = match flag_value(args, "--top-k")? {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| EurekaError::MalformedPayload("invalid --top-k integer".into()))?,
        None => DEFAULT_NOVELTY_TOP_K,
    };
    let proto_bytes = read_regular_file_bounded(Path::new(proto_path), MAX_INPUT_BYTES)?;
    let proto_sha = sha256_hex(&proto_bytes);
    let protocol_id =
        explicit_pid.map_or_else(|| format!("proto_{}", &proto_sha[..12]), str::to_owned);
    let track_arg = flag_value(args, "--track")?;
    let (_pt, proto_val, track) =
        evaluate_gate0_protocol_json(track_arg, &protocol_id, &proto_bytes)?;
    let scope = parse_scope_only(args)?;
    let proto_t_cut = proto_val
        .get("t_cut")
        .and_then(|v| v.as_str())
        .ok_or_else(|| EurekaError::MalformedPayload("protocol missing string `t_cut`".into()))?;
    let _ = validate_t_cut_prefix(proto_t_cut)?;

    let sweep_bytes = read_regular_file_bounded(Path::new(sweep_path), MAX_SNAPSHOT_BYTES)?;
    let sweep_text = validate_utf8_input(&sweep_bytes)?;
    if let Some(m) = scan_firewall_markers(sweep_text) {
        return Err(EurekaError::MalformedPayload(
            format!("sweep results DLP violation: {m}").into_boxed_str(),
        ));
    }
    let sweep_report: LiveSweepReport = serde_json::from_str(sweep_text).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid sweep results JSON: {err}").into_boxed_str())
    })?;
    verify_live_sweep_report_digest(&sweep_report)?;

    let db_path = flag_value(args, "--db")?.map_or_else(default_db_path, PathBuf::from);
    let db_str = db_path.to_string_lossy();
    let reader = EurekaLedgerReader::open_readonly(&db_str)?;
    reader.verify_registered_protocol(&protocol_id, track, proto_t_cut, &proto_sha)?;
    let cert_id = reader.require_calibration_pass(track, scope)?;
    let parent_hash = reader
        .latest_evaluation_record_hash(&protocol_id, scope, &sweep_report.results_sha256)?
        .or(reader.protocol_registration_record_hash(&protocol_id)?)
        .unwrap_or_else(|| proto_sha.clone());
    drop(reader);

    let snap_root = resolve_snapshot_root(args, man_path)?;
    let store = SnapshotStore::open_readonly(&snap_root, Path::new(man_path))?;
    let report = run_live_novelty_audit(
        &protocol_id,
        &proto_bytes,
        &sweep_report,
        &store,
        &LiveNoveltyConfig { scope, top_k },
    )?;
    let exported = export_live_novelty_dossier(Path::new(out_dir), &report)?;
    let receipt = persist_novelty_report_to_ledger(
        &db_path,
        &protocol_id,
        scope,
        &exported.sha256,
        &parent_hash,
        &report,
    )?;

    let mut out = serde_json::to_value(&report).map_err(|err| {
        EurekaError::MalformedPayload(format!("novelty serialize failed: {err}").into_boxed_str())
    })?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_owned(), json!(true));
        obj.insert("command".to_owned(), json!("novelty"));
        obj.insert("live".to_owned(), json!(true));
        obj.insert("calibration_cert_id".to_owned(), json!(cert_id));
        obj.insert("dossier_sha256".to_owned(), json!(exported.sha256));
        obj.insert("json_path".to_owned(), json!(exported.json_path));
        obj.insert("markdown_path".to_owned(), json!(exported.md_path));
        obj.insert("ledger_receipt".to_owned(), json!(receipt));
        obj.insert(
            "human_summary".to_owned(),
            json!(format!(
                "novelty --live {} | audited={} novel={} known_controls={} | dossier={} (sha256={})",
                protocol_id,
                report.audited_count,
                report.novel_candidate_count,
                report.known_control_count,
                exported.md_path,
                exported.sha256
            )),
        );
    }
    Ok(out)
}

fn format_tenet_export_outcome(
    outcome: &TenetExportOutcome,
    live: bool,
) -> Result<serde_json::Value, EurekaError> {
    let summary = match outcome {
        TenetExportOutcome::Written {
            path,
            packet_id,
            digest_sha256_hex,
            bytes_written,
            ..
        } => format!(
            "export-tenet-receipt WRITTEN (0444): {} packet_id={} bytes={} sha256={}",
            path.display(),
            packet_id,
            bytes_written,
            digest_sha256_hex
        ),
        TenetExportOutcome::DryRun {
            target_path,
            packet_id,
            digest_sha256_hex,
            bytes_planned,
            ..
        } => format!(
            "export-tenet-receipt --dry-run ready: {} packet_id={} bytes={} sha256={}",
            target_path.display(),
            packet_id,
            bytes_planned,
            digest_sha256_hex
        ),
        TenetExportOutcome::DisabledByEnv => {
            "export-tenet-receipt skipped: CS_EUREKA_RECEIPT_SPINE is disabled".to_owned()
        }
    };
    let mut out = serde_json::to_value(outcome).map_err(|err| {
        EurekaError::MalformedPayload(format!("outcome serialize failed: {err}").into_boxed_str())
    })?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".to_owned(), json!(true));
        obj.insert("command".to_owned(), json!("export-tenet-receipt"));
        obj.insert("live".to_owned(), json!(live));
        obj.insert("human_summary".to_owned(), json!(summary));
    }
    Ok(out)
}

pub(crate) fn cmd_export_tenet_receipt(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    if let Some(verify_path) = flag_value(args, "--verify")? {
        let require_ro = !has_flag(args, "--allow-writable");
        let pkt = read_and_verify_eureka_receipt(Path::new(verify_path), require_ro)?;
        return Ok(json!({
            "ok": true,
            "command": "export-tenet-receipt",
            "mode": "verify",
            "verified": true,
            "schema": pkt.schema,
            "packet_id": pkt.packet_id,
            "protocol_id": pkt.protocol_id,
            "verdict_id": pkt.verdict_id,
            "auto_deploy": pkt.auto_deploy,
            "digest_sha256_hex": pkt.digest_sha256_hex,
            "human_summary": format!(
                "verify-tenet-receipt PASS: {} packet_id={} sha256={}",
                verify_path, pkt.packet_id, pkt.digest_sha256_hex
            ),
        }));
    }

    let live =
        (has_flag(args, "--live") || has_flag(args, "--execute")) && !has_flag(args, "--dry-run");
    if !cs_eureka_policy::tenet_spine_enabled_from_env() {
        return format_tenet_export_outcome(&TenetExportOutcome::DisabledByEnv, live);
    }

    let db_uri = flag_value(args, "--db")?.map_or_else(
        || default_db_path().to_string_lossy().into_owned(),
        str::to_owned,
    );
    let verdict_id_opt = flag_value(args, "--verdict-id")?;
    let ws_root = flag_value(args, "--workspace-root")?.unwrap_or(".");
    let file_name_opt = flag_value(args, "--filename")?;

    let reader = EurekaLedgerReader::open_readonly(&db_uri)?;
    let src = reader.fetch_verdict_receipt_source(verdict_id_opt)?;
    let packet = EurekaSteppingStoneReceiptV1::from_verdict_source(src)?;
    let outcome = export_eureka_receipt_dropbox(Path::new(ws_root), file_name_opt, &packet, live)?;
    format_tenet_export_outcome(&outcome, live)
}

pub(crate) fn cmd_novelty(args: &[String]) -> Result<serde_json::Value, EurekaError> {
    let explicit_pid = resolve_explicit_protocol_id(args)?;
    let out_dir = flag_value(args, "--out")?
        .ok_or_else(|| EurekaError::MalformedPayload("novelty requires --out <dir>".into()))?;
    let live = has_flag(args, "--live") && !has_flag(args, "--dry-run");
    if !live {
        let protocol_id = explicit_pid.unwrap_or("proto_default");
        let (track, scope) = parse_scope_and_track(args)?;
        let _g0 = evaluate_gate0(&Gate0Request {
            track: track.as_str().into(),
            identifier: protocol_id.into(),
            description: "Gate 4 novelty dossier export".into(),
            ncbi_taxids: Vec::new(),
        })?;
        let sample_entries = vec![DiscoveryDossierEntry {
            pair_id: format!("{protocol_id}__dry_run_example").into(),
            drug_id: "example_drug".into(),
            disease_id: "example_rare_disease".into(),
            final_score: 0.0,
            q_bh_fdr: 1.0,
            novelty_verdict: NoveltyVerdict::CandidateNovelInSilico,
            suggested_wetlab_assay: Some(
                "Requires orthogonal patient-iPSC assay + IRB/human approval".into(),
            ),
            lean4_verification_cmd: None,
        }];
        let (sha, md_path) =
            export_novelty_dossier(Path::new(out_dir), protocol_id, &sample_entries)?;
        return Ok(json!({
            "ok": true, "command": "novelty", "protocol_id": protocol_id,
            "scope": scope.as_str(), "live": false,
            "dossier_sha256": sha, "markdown_path": md_path,
            "human_summary": format!("novelty dossier exported to {md_path} (sha256={sha})"),
        }));
    }

    let (Some(sweep_path), Some(proto_path), Some(man_path)) = (
        flag_value(args, "--sweep-results")?,
        flag_value(args, "--protocol-file")?,
        flag_value(args, "--manifest")?,
    ) else {
        let protocol_id = explicit_pid.unwrap_or("proto_default");
        let (track, scope) = parse_scope_and_track(args)?;
        let _g0 = evaluate_gate0(&Gate0Request {
            track: track.as_str().into(),
            identifier: protocol_id.into(),
            description: "Gate 4 novelty dossier export".into(),
            ncbi_taxids: Vec::new(),
        })?;
        let db_uri = flag_value(args, "--db")?.map_or_else(
            || default_db_path().to_string_lossy().into_owned(),
            str::to_owned,
        );
        let cert_id =
            EurekaLedgerReader::open_readonly(&db_uri)?.require_calibration_pass(track, scope)?;
        return Err(EurekaError::GateBlocked(
            format!(
                "live novelty dossier requires --sweep-results, --protocol-file, and --manifest (cert {cert_id} unlocked sweep, static fallback forbidden)"
            )
            .into_boxed_str(),
        ));
    };

    run_novelty_live_scored(
        args,
        explicit_pid,
        out_dir,
        sweep_path,
        proto_path,
        man_path,
    )
}
