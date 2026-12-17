//! Zero-hype Gate 4 discovery dossier exporter (`O_NOFOLLOW` atomic write & byte-exact SHA-256).

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::gate0_biosecurity::ensure_safe_dir_no_symlink;
use crate::gate4_novelty::live::{LiveNoveltyDisposition, LiveNoveltyReport};
use crate::schema::{EurekaError, NoveltyVerdict, scan_firewall_markers, sha256_hex};

static DOSSIER_PART_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveryDossierEntry {
    pub pair_id: Box<str>,
    pub drug_id: Box<str>,
    pub disease_id: Box<str>,
    pub final_score: f64,
    pub q_bh_fdr: f64,
    pub novelty_verdict: NoveltyVerdict,
    pub suggested_wetlab_assay: Option<Box<str>>,
    pub lean4_verification_cmd: Option<Box<str>>,
}

/// Writes `bytes` atomically without following symlinks (`O_DIRECTORY | O_NOFOLLOW`, `sync_data`, `rename`).
pub fn write_atomic_regular_file(target: &Path, bytes: &[u8]) -> Result<(), EurekaError> {
    let target_str = target.to_string_lossy();
    if scan_firewall_markers(&target_str).is_some() {
        return Err(EurekaError::ConfigOrReplica(
            "refusing to write output inside forbidden firewall path".into(),
        ));
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_dir_no_symlink(parent)?;
    if let Ok(meta) = fs::symlink_metadata(target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "output target `{}` must be a regular non-symlink file",
                target.display()
            )
            .into_boxed_str(),
        ));
    }
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("output.dat");
    let seq = DOSSIER_PART_SEQ.fetch_add(1, Ordering::Relaxed);
    let part = parent.join(format!(".part_{fname}_{}_{seq}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&part)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("create temp output {}: {err}", part.display()).into_boxed_str(),
            )
        })?;
    file.write_all(bytes).map_err(|err| {
        let _ = fs::remove_file(&part);
        EurekaError::ConfigOrReplica(format!("write output failed: {err}").into_boxed_str())
    })?;
    file.sync_data().map_err(|err| {
        let _ = fs::remove_file(&part);
        EurekaError::ConfigOrReplica(format!("sync output failed: {err}").into_boxed_str())
    })?;
    fs::rename(&part, target).map_err(|err| {
        let _ = fs::remove_file(&part);
        EurekaError::ConfigOrReplica(format!("rename output failed: {err}").into_boxed_str())
    })?;
    Ok(())
}

/// Exports reproducible zero-hype Markdown & JSON Dossiers separating in-silico from Lean 4 proofs.
pub fn export_novelty_dossier(
    out_dir: &Path,
    protocol_id: &str,
    entries: &[DiscoveryDossierEntry],
) -> Result<(Box<str>, Box<str>), EurekaError> {
    let json_payload = serde_json::json!({
        "schema": "cs-eureka/novelty-dossier/v1",
        "protocol_id": protocol_id,
        "auto_deploy": false,
        "entries": entries,
    });
    let json_str = serde_json::to_string_pretty(&json_payload).map_err(|err| {
        EurekaError::MalformedPayload(format!("dossier serialize failed: {err}").into_boxed_str())
    })?;
    if let Some(m) = scan_firewall_markers(&json_str) {
        return Err(EurekaError::MalformedPayload(
            format!("dossier DLP violation: {m}").into_boxed_str(),
        ));
    }
    let json_out = format!("{json_str}\n");

    let mut md = format!(
        "# CS-Eureka Discovery Dossier (`{protocol_id}`)\n\n\
        - **Epistemic Hygiene (`auto_deploy: false`):** Computational candidates (`CandidateNovelInSilico`) require wet-lab or clinical validation and are strictly separated from `FormallyProvenLean4` (`Lean 4.36.0 --trust=0` + `con-ron`).\n\n\
        | Pair ID | Score | `q_BH` | Novelty Verdict | Validation / Proof Plan |\n\
        | :--- | :---: | :---: | :--- | :--- |\n"
    );
    for e in entries {
        let plan = match e.novelty_verdict {
            NoveltyVerdict::CandidateNovelInSilico => e
                .suggested_wetlab_assay
                .as_deref()
                .unwrap_or("In-silico candidate only: requires patient-cell / target-engagement assay (human approval gate)"),
            NoveltyVerdict::FormallyProvenLean4 => e
                .lean4_verification_cmd
                .as_deref()
                .unwrap_or("Lean 4.36.0 --trust=0 + con-ron verified theorem"),
            _ => "Existing literature / clinical trial record",
        };
        let _ = writeln!(
            md,
            "| `{}` | `{:.4}` | `{:.4}` | `{}` | {} |",
            e.pair_id, e.final_score, e.q_bh_fdr, e.novelty_verdict, plan
        );
    }

    let json_path = out_dir.join("novelty_dossier.json");
    let md_path = out_dir.join("novelty_dossier.md");
    write_atomic_regular_file(&json_path, json_out.as_bytes())?;
    write_atomic_regular_file(&md_path, md.as_bytes())?;
    let sha = sha256_hex(json_out.as_bytes());
    Ok((sha, md_path.to_string_lossy().into_owned().into_boxed_str()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveDossierExport {
    pub sha256: Box<str>,
    pub json_path: Box<str>,
    pub md_path: Box<str>,
}

fn md_escape_cell(raw: &str) -> String {
    raw.replace(['|', '\r', '\n'], " ")
}

fn render_live_dossier_markdown(report: &LiveNoveltyReport) -> String {
    let mut md = format!(
        "# CS-Eureka Gate 4 Novelty & Safety Dossier (`{}`)\n\n\
        - **Track / Scope:** `{}` / `{}` (`T_cut = {}`, `auto_deploy: false`)\n\
        - **Protocol SHA-256:** `{}`\n\
        - **Sweep Results SHA-256:** `{}` (`snapshots_verified = {}`)\n\
        - **Counts:** `audited = {}`, `CandidateNovelInSilico = {}`, `known_controls = {}`\n\
        - **Epistemic Hygiene:** {}\n\n\
        | Rank | Pair ID | Score | `q_BH` | Axes | Classification | Evidence Counts (`CT/PM/OA/EP/PPR/ChEMBL/OT`) | Safety & Validation Plan |\n\
        | :---: | :--- | :---: | :---: | :---: | :--- | :---: | :--- |\n",
        report.protocol_id,
        report.track,
        report.scope,
        report.t_cut,
        report.protocol_sha256,
        report.sweep_results_sha256,
        report.snapshots_verified,
        report.audited_count,
        report.novel_candidate_count,
        report.known_control_count,
        report.epistemic_disclaimer,
    );

    for e in &report.entries {
        let cur = &e.gate4_pair.current_view;
        let all_ind = e
            .indications
            .approved_hits
            .iter()
            .chain(e.indications.phase2plus_hits.iter())
            .chain(e.indications.early_phase_notes.iter());
        let chembl_cnt = all_ind.clone().filter(|s| s.starts_with("ChEMBL(")).count();
        let ot_cnt = all_ind.filter(|s| s.starts_with("OpenTargets(")).count();
        let ev_str = format!(
            "{}/{}/{}/{}/{}/{}/{}",
            cur.clinicaltrials_hits.len(),
            cur.pubmed_hits.len(),
            cur.openalex_hits.len(),
            cur.europepmc_hits.len(),
            cur.preprint_hits.len(),
            chembl_cnt,
            ot_cnt,
        );
        let safety_tag = if e.safety.warnings.is_empty() {
            "No boxed warnings in single-ingredient labels".to_owned()
        } else {
            e.safety
                .warnings
                .iter()
                .map(Box::as_ref)
                .collect::<Vec<_>>()
                .join("; ")
        };
        let plan_note = match e.classification {
            LiveNoveltyDisposition::CandidateNovelInSilico => e
                .suggested_wetlab_assay
                .as_deref()
                .unwrap_or("In-silico only: requires wet-lab validation"),
            LiveNoveltyDisposition::InsufficientStatisticalEvidence => {
                "Filtered out: failed Gate 3 q <= alpha or active_axes >= min_axes"
            }
            _ => "Positive control / existing prior evidence (not novel)",
        };
        let combined_plan = md_escape_cell(&format!("Safety: {safety_tag} | {plan_note}"));
        let _ = writeln!(
            md,
            "| #{} | `{}` | `{:.4}` | `{:.4}` | `{}` | `{}` | `{}` | {} |",
            e.rank,
            md_escape_cell(&e.pair_id),
            e.final_score,
            e.q_bh_fdr,
            e.n_active_axes,
            e.classification,
            ev_str,
            combined_plan
        );
    }
    md
}

/// Exports deterministic Zero-Hype JSON & Markdown dossiers from a live `Gate 4` audit.
pub fn export_live_novelty_dossier(
    out_dir: &Path,
    report: &LiveNoveltyReport,
) -> Result<LiveDossierExport, EurekaError> {
    let json_str = serde_json::to_string_pretty(report).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("live dossier serialize failed: {err}").into_boxed_str(),
        )
    })?;
    if let Some(m) = scan_firewall_markers(&json_str) {
        return Err(EurekaError::MalformedPayload(
            format!("live dossier JSON DLP violation: {m}").into_boxed_str(),
        ));
    }
    let json_out = format!("{json_str}\n");
    let md = render_live_dossier_markdown(report);
    if let Some(m) = scan_firewall_markers(&md) {
        return Err(EurekaError::MalformedPayload(
            format!("live dossier Markdown DLP violation: {m}").into_boxed_str(),
        ));
    }

    let json_path = out_dir.join("novelty_dossier.json");
    let md_path = out_dir.join("novelty_dossier.md");
    write_atomic_regular_file(&json_path, json_out.as_bytes())?;
    write_atomic_regular_file(&md_path, md.as_bytes())?;
    Ok(LiveDossierExport {
        sha256: sha256_hex(json_out.as_bytes()),
        json_path: json_path.to_string_lossy().into_owned().into_boxed_str(),
        md_path: md_path.to_string_lossy().into_owned().into_boxed_str(),
    })
}
