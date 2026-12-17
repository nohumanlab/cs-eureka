//! Offline, deterministic 5-Source `Gate 4` Novelty Auditor (`ClinicalTrials.gov`, `PubMed`, `EuropePMC`, `ChEMBL`, `OpenTargets`).
//!
//! Performs **zero live network I/O**: operates strictly read-only against SHA-256 verified
//! `Gate 1` `SnapshotStore` blobs collected beforehand under `gate1_snapshot::bridge`
//! (`HTTP_REQUEST_TIMEOUT_SECS = 30s`, `UV_SUBPROCESS_TIMEOUT_SECS = 45s`), and fails closed
//! (`GateBlocked`) if upstream snapshot metadata records `ok = false` on required novelty sources.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate0_biosecurity::evaluate_gate0_protocol_json;
use crate::gate1_snapshot::{IdCrosswalkV1, SnapshotStore};
use crate::gate3_stats::build_scoring_params_parts;
use crate::gate3_stats::profile::{DiseaseSpec, DrugSpec};
use crate::gate3_stats::safety::{
    DrugSafetySummary, is_pre_tcut_fda_approved, resolve_drug_safety_summary,
};
use crate::gate3_stats::scorer::PairScoreRecord;
use crate::gate3_stats::sweep::{
    LiveScoringSpecification, LiveSweepReport, verify_live_sweep_report_digest,
};
use crate::gate4_novelty::indications::{IndicationAudit, check_chembl_and_ot_indications};
use crate::gate4_novelty::{Gate4PairRequest, Gate4PairResult, evaluate_gate4_pair};
use crate::schema::{
    DiscoveryTrack, EurekaError, MAX_CANDIDATES_LIMIT, MIN_MAX_CANDIDATES, ModalityScope,
    NoveltyVerdict, redact_error_text, sha256_hex, validate_t_cut_prefix,
};

pub const IN_SILICO_EPISTEMIC_DISCLAIMER: &str = "IN-SILICO CANDIDATE ONLY — NOT wet-lab validation, NOT clinical proof, NOT medical advice (auto_deploy: false).";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LiveNoveltyDisposition {
    ApprovedIndication,
    InClinicalTrial,
    KnownInLiterature,
    PreprintClaimed,
    CandidateNovelInSilico,
    InsufficientStatisticalEvidence,
}

impl LiveNoveltyDisposition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovedIndication => "ApprovedIndication",
            Self::InClinicalTrial => "InClinicalTrial",
            Self::KnownInLiterature => "KnownInLiterature",
            Self::PreprintClaimed => "PreprintClaimed",
            Self::CandidateNovelInSilico => "CandidateNovelInSilico",
            Self::InsufficientStatisticalEvidence => "InsufficientStatisticalEvidence",
        }
    }

    #[must_use]
    pub const fn to_novelty_verdict(self) -> Option<NoveltyVerdict> {
        match self {
            Self::ApprovedIndication | Self::KnownInLiterature => {
                Some(NoveltyVerdict::KnownPublished)
            }
            Self::InClinicalTrial => Some(NoveltyVerdict::ActiveClinicalTrial),
            Self::PreprintClaimed => Some(NoveltyVerdict::PreprintClaimed),
            Self::CandidateNovelInSilico => Some(NoveltyVerdict::CandidateNovelInSilico),
            Self::InsufficientStatisticalEvidence => None,
        }
    }
}

impl fmt::Display for LiveNoveltyDisposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveNoveltyConfig {
    pub scope: ModalityScope,
    pub top_k: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveNoveltyEntry {
    pub rank: usize,
    pub pair_id: Box<str>,
    pub drug_id: Box<str>,
    pub disease_id: Box<str>,
    pub disease_name: Box<str>,
    pub mondo_id: Box<str>,
    pub final_score: f64,
    pub q_bh_fdr: f64,
    pub n_active_axes: usize,
    pub passes_gate3_significance: bool,
    pub classification: LiveNoveltyDisposition,
    pub novelty_verdict: Option<NoveltyVerdict>,
    pub gate4_pair: Gate4PairResult,
    pub indications: IndicationAudit,
    pub safety: DrugSafetySummary,
    pub epistemic_disclaimer: Box<str>,
    pub suggested_wetlab_assay: Option<Box<str>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveNoveltyReport {
    pub schema: Box<str>,
    pub protocol_id: Box<str>,
    pub track: DiscoveryTrack,
    pub scope: ModalityScope,
    pub t_cut: Box<str>,
    pub protocol_sha256: Box<str>,
    pub snapshot_manifest_sha256: Box<str>,
    pub sweep_results_sha256: Box<str>,
    pub snapshots_verified: usize,
    pub auto_deploy: bool,
    pub epistemic_disclaimer: Box<str>,
    pub audited_count: usize,
    pub novel_candidate_count: usize,
    pub known_control_count: usize,
    pub entries: Vec<LiveNoveltyEntry>,
}

#[derive(Debug, Deserialize)]
struct LiveNoveltyProtocolView {
    t_cut: Box<str>,
    drugs: Vec<DrugSpec>,
    diseases: Vec<DiseaseSpec>,
    #[serde(default)]
    crosswalks: Vec<IdCrosswalkV1>,
    scoring_specification: LiveScoringSpecification,
}

fn classify_disposition(
    gate4_pair: &Gate4PairResult,
    indications: &IndicationAudit,
    passes_gate3: bool,
) -> LiveNoveltyDisposition {
    let cur = &gate4_pair.current_view;
    if !indications.approved_hits.is_empty() {
        LiveNoveltyDisposition::ApprovedIndication
    } else if !cur.clinicaltrials_hits.is_empty() || !indications.phase2plus_hits.is_empty() {
        LiveNoveltyDisposition::InClinicalTrial
    } else if !cur.pubmed_hits.is_empty()
        || !cur.openalex_hits.is_empty()
        || !cur.europepmc_hits.is_empty()
    {
        LiveNoveltyDisposition::KnownInLiterature
    } else if !cur.preprint_hits.is_empty() {
        LiveNoveltyDisposition::PreprintClaimed
    } else if passes_gate3 {
        LiveNoveltyDisposition::CandidateNovelInSilico
    } else {
        LiveNoveltyDisposition::InsufficientStatisticalEvidence
    }
}

fn build_wetlab_assay_template(
    drug: &DrugSpec,
    disease: &DiseaseSpec,
    rec: &PairScoreRecord,
    safety: &DrugSafetySummary,
) -> Box<str> {
    let targets = if rec.linked_targets.is_empty() {
        "primary MoA target".to_owned()
    } else {
        rec.linked_targets
            .iter()
            .map(Box::as_ref)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let safety_note = if safety.black_box_warning {
        " [BLACK BOX WARNING — dose-limiting toxicity gate required]"
    } else if !safety.warnings.is_empty() {
        " [Review openFDA/ChEMBL safety warnings before dosing]"
    } else {
        ""
    };
    redact_error_text(&format!(
        "Falsifiable wet-lab plan ({} -> {} [{}]): (1) Direct target-engagement assay (Kd/IC50 on {targets}); (2) Patient-derived iPSC or isogenic rare-disease functional rescue assay (n>=3 replicates, vehicle + positive control; falsified if <20% phenotype rescue or IC50 >10 uM); human/IRB approval mandatory.{safety_note}",
        drug.drug_id, disease.name, disease.mondo_id
    ))
}

fn verify_primary_novelty_snapshots_ok(
    store: &SnapshotStore,
    pair_id: &str,
) -> Result<(), EurekaError> {
    const PRIMARY_PREFIXES: &[&str] = &[
        "clinicaltrials::novelty_ct_v2::",
        "clinicaltrials::novelty_ct::",
        "pubmed::novelty_pm_abs_v2::",
        "pubmed::novelty_pm_abs::",
        "europepmc::novelty_epmc_v2_dis::",
        "europepmc::novelty_epmc_v2::",
        "europepmc::novelty_epmc::",
    ];
    for prefix in PRIMARY_PREFIXES {
        let key = format!("{prefix}{pair_id}");
        if let Some(entry) = store.manifest().entries.get(key.as_str())
            && !entry.ok
        {
            return Err(EurekaError::GateBlocked(
                format!(
                    "cannot classify `{pair_id}` as CandidateNovelInSilico while primary upstream snapshot `{key}` has ok=false"
                )
                .into_boxed_str(),
            ));
        }
    }
    Ok(())
}

struct AuditEnv<'a> {
    crosswalks: &'a [IdCrosswalkV1],
    t_cut_ymd: &'a str,
    store: &'a SnapshotStore,
}

fn audit_single_candidate(
    idx: usize,
    rec: &PairScoreRecord,
    passes_gate3: bool,
    dr: &DrugSpec,
    ds: &DiseaseSpec,
    env: &AuditEnv<'_>,
) -> Result<LiveNoveltyEntry, EurekaError> {
    let mend_genes: Vec<Box<str>> = ds
        .causal_genes
        .iter()
        .map(|c| c.symbol.as_ref().into())
        .chain(ds.causal_genes_hint.iter().map(|s| s.as_ref().into()))
        .collect();
    let gate4_pair = evaluate_gate4_pair(
        &Gate4PairRequest {
            pair_id: &rec.pair_id,
            panel: &rec.panel,
            drug: dr,
            disease: ds,
            mend_genes: &mend_genes,
            crosswalks: env.crosswalks,
            t_cut_date: env.t_cut_ymd,
        },
        env.store,
    )?;
    let indications = check_chembl_and_ot_indications(dr, ds, env.store)?;
    let mol = env
        .store
        .read_verified_json(&format!("chembl::molecule::{}", dr.chembl_id), true)?
        .unwrap_or(Value::Null);
    let pre_fda = is_pre_tcut_fda_approved(&mol, env.t_cut_ymd);
    let safety = resolve_drug_safety_summary(dr, env.store, pre_fda)?;

    let classification = classify_disposition(&gate4_pair, &indications, passes_gate3);
    if classification == LiveNoveltyDisposition::CandidateNovelInSilico {
        verify_primary_novelty_snapshots_ok(env.store, &rec.pair_id)?;
    }
    let novelty_verdict = classification.to_novelty_verdict();
    let suggested_wetlab_assay = if classification == LiveNoveltyDisposition::CandidateNovelInSilico
    {
        Some(build_wetlab_assay_template(dr, ds, rec, &safety))
    } else {
        None
    };

    Ok(LiveNoveltyEntry {
        rank: idx + 1,
        pair_id: rec.pair_id.clone(),
        drug_id: rec.drug_id.clone(),
        disease_id: rec.disease_id.clone(),
        disease_name: ds.name.clone(),
        mondo_id: ds.mondo_id.clone(),
        final_score: rec.final_score,
        q_bh_fdr: rec.q_bh_fdr,
        n_active_axes: rec.n_active_axes,
        passes_gate3_significance: passes_gate3,
        classification,
        novelty_verdict,
        gate4_pair,
        indications,
        safety,
        epistemic_disclaimer: IN_SILICO_EPISTEMIC_DISCLAIMER.into(),
        suggested_wetlab_assay,
    })
}

struct ValidatedNoveltyInputs {
    track: DiscoveryTrack,
    protocol_sha256: Box<str>,
    proto: LiveNoveltyProtocolView,
    proto_fdr_alpha: f64,
    min_active_axes: usize,
    t_cut_ymd: String,
    snapshots_verified: usize,
}

fn validate_live_novelty_inputs(
    protocol_id: &str,
    protocol_bytes: &[u8],
    sweep_report: &LiveSweepReport,
    store: &SnapshotStore,
    cfg: &LiveNoveltyConfig,
) -> Result<ValidatedNoveltyInputs, EurekaError> {
    if !(MIN_MAX_CANDIDATES..=MAX_CANDIDATES_LIMIT).contains(&cfg.top_k) {
        return Err(EurekaError::MalformedPayload(
            format!("--top-k must be in {MIN_MAX_CANDIDATES}..={MAX_CANDIDATES_LIMIT}")
                .into_boxed_str(),
        ));
    }
    let (_proto_text, _proto_val, track) =
        evaluate_gate0_protocol_json(None, protocol_id, protocol_bytes)?;
    let protocol_sha256 = sha256_hex(protocol_bytes);
    verify_live_sweep_report_digest(sweep_report)?;
    if sweep_report.protocol_sha256.as_ref() != protocol_sha256.as_ref()
        || sweep_report.track != track
        || sweep_report.scope != cfg.scope
    {
        return Err(EurekaError::ChainTamper(
            "sweep report protocol/track/scope does not match registered protocol".into(),
        ));
    }

    let proto: LiveNoveltyProtocolView = serde_json::from_slice(protocol_bytes).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid protocol JSON: {err}").into_boxed_str())
    })?;
    let proto_params = build_scoring_params_parts(
        &proto.scoring_specification.axes,
        &proto.scoring_specification.constants,
        &proto.scoring_specification.statistical_tests,
    )?;
    let proto_fdr_alpha = proto.scoring_specification.statistical_tests.fdr_alpha;
    if sweep_report.snapshot_manifest_sha256.as_ref() != store.manifest_sha256()
        || sweep_report.t_cut.as_ref() != proto.t_cut.as_ref()
        || sweep_report.fdr_alpha.to_bits() != proto_fdr_alpha.to_bits()
        || sweep_report.min_active_axes != proto_params.min_active_axes
    {
        return Err(EurekaError::ChainTamper(
            "sweep report manifest/t_cut/thresholds do not match registered protocol and snapshot store"
                .into(),
        ));
    }
    let t_cut_ymd = validate_t_cut_prefix(&proto.t_cut)?.to_owned();
    let snapshots_verified = store.verify_all_blobs()?;
    Ok(ValidatedNoveltyInputs {
        track,
        protocol_sha256,
        proto,
        proto_fdr_alpha,
        min_active_axes: proto_params.min_active_axes,
        t_cut_ymd,
        snapshots_verified,
    })
}

/// Audits surviving + top-K sweep candidates offline against SHA-256 verified `Gate 1` 5-source
/// and `ChEMBL`/`OpenTargets` indication snapshots (failing closed on `ok=false` degradation).
pub fn run_live_novelty_audit(
    protocol_id: &str,
    protocol_bytes: &[u8],
    sweep_report: &LiveSweepReport,
    store: &SnapshotStore,
    cfg: &LiveNoveltyConfig,
) -> Result<LiveNoveltyReport, EurekaError> {
    let ValidatedNoveltyInputs {
        track,
        protocol_sha256,
        proto,
        proto_fdr_alpha,
        min_active_axes,
        t_cut_ymd,
        snapshots_verified,
    } = validate_live_novelty_inputs(protocol_id, protocol_bytes, sweep_report, store, cfg)?;

    let drug_by_id: BTreeMap<&str, &DrugSpec> = proto
        .drugs
        .iter()
        .map(|d| (d.drug_id.as_ref(), d))
        .collect();
    let dis_by_id: BTreeMap<&str, &DiseaseSpec> = proto
        .diseases
        .iter()
        .map(|d| (d.disease_id.as_ref(), d))
        .collect();

    let candidates: Vec<&PairScoreRecord> = sweep_report
        .ranked_all
        .iter()
        .filter(|r| r.is_positive)
        .collect();
    if candidates.is_empty() {
        return Err(EurekaError::GateBlocked(
            "sweep report contains zero scope-eligible candidates for novelty audit".into(),
        ));
    }

    let audit_env = AuditEnv {
        crosswalks: &proto.crosswalks,
        t_cut_ymd: &t_cut_ymd,
        store,
    };
    let mut entries = Vec::new();
    for (idx, rec) in candidates.into_iter().enumerate() {
        let passes_gate3 = rec.q_bh_fdr <= proto_fdr_alpha && rec.n_active_axes >= min_active_axes;
        if !passes_gate3 && idx >= cfg.top_k {
            continue;
        }
        let dr = drug_by_id
            .get(rec.drug_id.as_ref())
            .copied()
            .ok_or_else(|| {
                EurekaError::MalformedPayload(
                    format!("sweep pair references unknown drug `{}`", rec.drug_id)
                        .into_boxed_str(),
                )
            })?;
        let ds = dis_by_id
            .get(rec.disease_id.as_ref())
            .copied()
            .ok_or_else(|| {
                EurekaError::MalformedPayload(
                    format!("sweep pair references unknown disease `{}`", rec.disease_id)
                        .into_boxed_str(),
                )
            })?;
        entries.push(audit_single_candidate(
            idx,
            rec,
            passes_gate3,
            dr,
            ds,
            &audit_env,
        )?);
    }

    let novel_candidate_count = entries
        .iter()
        .filter(|e| e.classification == LiveNoveltyDisposition::CandidateNovelInSilico)
        .count();
    let known_control_count = entries
        .iter()
        .filter(|e| {
            matches!(
                e.classification,
                LiveNoveltyDisposition::ApprovedIndication
                    | LiveNoveltyDisposition::InClinicalTrial
                    | LiveNoveltyDisposition::KnownInLiterature
                    | LiveNoveltyDisposition::PreprintClaimed
            )
        })
        .count();

    Ok(LiveNoveltyReport {
        schema: "cs-eureka/live-novelty-dossier/v1".into(),
        protocol_id: protocol_id.into(),
        track,
        scope: cfg.scope,
        t_cut: proto.t_cut,
        protocol_sha256,
        snapshot_manifest_sha256: store.manifest_sha256().into(),
        sweep_results_sha256: sweep_report.results_sha256.clone(),
        snapshots_verified,
        auto_deploy: false,
        epistemic_disclaimer: IN_SILICO_EPISTEMIC_DISCLAIMER.into(),
        audited_count: entries.len(),
        novel_candidate_count,
        known_control_count,
        entries,
    })
}
