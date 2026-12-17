//! Pure-Rust Live `Track1AKnownTargetPathway` Discovery Sweep Engine (`Gate 3`).
//!
//! Reuses 100% of `Gate 0` screening, `Gate 1` SHA-256 verified snapshots, `Gate 3` 4-axis
//! orthogonal scorer, Coupled Bipartite Label-Swap Null, exact IEEE-754 BH-FDR, and single-ingredient
//! drug safety profiling with zero duplicated scoring formulas or split constants.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::gate0_biosecurity::evaluate_gate0_protocol_json;
use crate::gate1_snapshot::SnapshotStore;
use crate::gate3_stats::coupled_null::{FdrSummary, apply_coupled_bipartite_fdr};
use crate::gate3_stats::disease_profile::TemporalLeakageAudit;
use crate::gate3_stats::profile::{DiseaseSpec, DrugSpec};
use crate::gate3_stats::safety::{DrugSafetySummary, resolve_drug_safety_summary};
use crate::gate3_stats::scorer::{PairScoreRecord, ScoringContext};
use crate::gate3_stats::types::{
    AxisWeightSpec, CalibrationPassGates, PairRole, PairSpec, PanelSection, ProtocolConstants,
    StatisticalTestSpec,
};
use crate::gate3_stats::{
    build_scoring_params_parts, load_scoring_context, resolve_science_skills_commit,
    score_all_pairs,
};
use crate::schema::{
    DiscoveryTrack, EurekaError, ModalityScope, sha256_hex, validate_t_cut_prefix,
    validate_t_cut_with_year,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveScoringSpecification {
    pub axes: Vec<AxisWeightSpec>,
    pub constants: ProtocolConstants,
    pub statistical_tests: StatisticalTestSpec,
    #[serde(default)]
    pub calibration_pass_gates: Option<CalibrationPassGates>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveProtocolSpec {
    pub schema: Box<str>,
    pub track: Box<str>,
    pub t_cut: Box<str>,
    #[serde(default)]
    pub t_cut_year: Option<i32>,
    #[serde(default)]
    pub science_skills_commit: Box<str>,
    pub drugs: Vec<DrugSpec>,
    pub diseases: Vec<DiseaseSpec>,
    #[serde(default)]
    pub pairs: Vec<PairSpec>,
    #[serde(default)]
    pub candidates: Vec<PairSpec>,
    #[serde(default)]
    pub decoys: Vec<PairSpec>,
    #[serde(default)]
    pub panel_a: Option<PanelSection>,
    #[serde(default)]
    pub panel_b: Option<PanelSection>,
    pub scoring_specification: LiveScoringSpecification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSweepConfig {
    pub scope: ModalityScope,
    pub max_candidates: usize,
    pub t_cut_override: Option<Box<str>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveSweepHit {
    #[serde(flatten)]
    pub record: PairScoreRecord,
    pub safety: DrugSafetySummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveSweepReport {
    pub schema: Box<str>,
    pub track: DiscoveryTrack,
    pub scope: ModalityScope,
    pub t_cut: Box<str>,
    pub science_skills_commit: Box<str>,
    pub protocol_sha256: Box<str>,
    pub snapshot_manifest_sha256: Box<str>,
    pub results_sha256: Box<str>,
    pub snapshots_verified: usize,
    pub fdr_alpha: f64,
    pub min_active_axes: usize,
    pub candidate_count: usize,
    pub decoy_count: usize,
    pub eligible_candidate_count: usize,
    pub eligible_decoy_count: usize,
    pub surviving_hit_count: usize,
    pub fdr_summary: FdrSummary,
    pub leakage_audit: TemporalLeakageAudit,
    pub surviving_hits: Vec<LiveSweepHit>,
    pub ranked_all: Vec<PairScoreRecord>,
    pub excluded_out_of_scope: Vec<PairScoreRecord>,
    pub safety_warnings_by_drug: BTreeMap<Box<str>, DrugSafetySummary>,
}

fn resolve_t_cut_date_and_year(
    t_cut: &str,
    t_cut_year_opt: Option<i32>,
    t_cut_override: Option<&str>,
) -> Result<(String, i32), EurekaError> {
    let (ymd, year) = if let Some(expected_year) = t_cut_year_opt {
        let ymd = validate_t_cut_with_year(t_cut, expected_year)?;
        (ymd.to_owned(), expected_year)
    } else {
        let ymd = validate_t_cut_prefix(t_cut)?;
        let parsed_year: i32 = ymd[..4].parse().map_err(|_| {
            EurekaError::MalformedPayload(format!("invalid t_cut year `{ymd}`").into_boxed_str())
        })?;
        (ymd.to_owned(), parsed_year)
    };
    if let Some(override_raw) = t_cut_override {
        let _ = validate_t_cut_prefix(override_raw)?;
        if override_raw != t_cut {
            return Err(EurekaError::MalformedPayload(
                format!("--t-cut `{override_raw}` does not match protocol `{t_cut}`")
                    .into_boxed_str(),
            ));
        }
    }
    Ok((ymd, year))
}

fn push_live_pair<'a>(
    seen_ids: &mut BTreeSet<&'a str>,
    all_pairs: &mut Vec<(&'a PairSpec, bool, &'a str)>,
    candidate_count: &mut usize,
    decoy_count: &mut usize,
    pair: &'a PairSpec,
    is_cand: bool,
    default_panel: &'a str,
) -> Result<(), EurekaError> {
    if !seen_ids.insert(pair.pair_id.as_ref()) {
        return Err(EurekaError::MalformedPayload(
            format!("duplicate pair_id `{}` in live protocol", pair.pair_id).into_boxed_str(),
        ));
    }
    if is_cand {
        *candidate_count += 1;
    } else {
        *decoy_count += 1;
    }
    all_pairs.push((pair, is_cand, default_panel));
    Ok(())
}

struct ExtractedLivePairs<'a> {
    pairs: Vec<(&'a PairSpec, bool, &'a str)>,
    candidate_count: usize,
    decoy_count: usize,
}

fn push_section_pairs<'a>(
    seen_ids: &mut BTreeSet<&'a str>,
    all_pairs: &mut Vec<(&'a PairSpec, bool, &'a str)>,
    candidate_count: &mut usize,
    decoy_count: &mut usize,
    sec: &'a PanelSection,
    dpanel: &'a str,
) -> Result<(), EurekaError> {
    for pair in &sec.positives {
        if matches!(pair.role, Some(PairRole::Decoy)) {
            return Err(EurekaError::MalformedPayload(
                format!("pair `{}` has decoy role inside `positives`", pair.pair_id)
                    .into_boxed_str(),
            ));
        }
        push_live_pair(
            seen_ids,
            all_pairs,
            candidate_count,
            decoy_count,
            pair,
            true,
            dpanel,
        )?;
    }
    for pair in &sec.decoys {
        if matches!(pair.role, Some(PairRole::Candidate)) {
            return Err(EurekaError::MalformedPayload(
                format!("pair `{}` has candidate role inside `decoys`", pair.pair_id)
                    .into_boxed_str(),
            ));
        }
        push_live_pair(
            seen_ids,
            all_pairs,
            candidate_count,
            decoy_count,
            pair,
            false,
            dpanel,
        )?;
    }
    Ok(())
}

fn extract_live_pairs(
    protocol: &LiveProtocolSpec,
    max_candidates: usize,
) -> Result<ExtractedLivePairs<'_>, EurekaError> {
    let mut seen_ids = BTreeSet::new();
    let mut all_pairs = Vec::new();
    let mut candidate_count = 0_usize;
    let mut decoy_count = 0_usize;

    for pair in &protocol.pairs {
        let is_cand = !matches!(pair.role, Some(PairRole::Decoy));
        push_live_pair(
            &mut seen_ids,
            &mut all_pairs,
            &mut candidate_count,
            &mut decoy_count,
            pair,
            is_cand,
            "live",
        )?;
    }
    for pair in &protocol.candidates {
        if matches!(pair.role, Some(PairRole::Decoy)) {
            return Err(EurekaError::MalformedPayload(
                format!("pair `{}` has decoy role inside `candidates`", pair.pair_id)
                    .into_boxed_str(),
            ));
        }
        push_live_pair(
            &mut seen_ids,
            &mut all_pairs,
            &mut candidate_count,
            &mut decoy_count,
            pair,
            true,
            "live",
        )?;
    }
    for pair in &protocol.decoys {
        if matches!(pair.role, Some(PairRole::Candidate)) {
            return Err(EurekaError::MalformedPayload(
                format!("pair `{}` has candidate role inside `decoys`", pair.pair_id)
                    .into_boxed_str(),
            ));
        }
        push_live_pair(
            &mut seen_ids,
            &mut all_pairs,
            &mut candidate_count,
            &mut decoy_count,
            pair,
            false,
            "live",
        )?;
    }
    for (sec_opt, dpanel) in [(&protocol.panel_a, "A"), (&protocol.panel_b, "B")] {
        if let Some(sec) = sec_opt {
            push_section_pairs(
                &mut seen_ids,
                &mut all_pairs,
                &mut candidate_count,
                &mut decoy_count,
                sec,
                dpanel,
            )?;
        }
    }

    if candidate_count == 0 {
        return Err(EurekaError::MalformedPayload(
            "live protocol must contain at least 1 candidate pair".into(),
        ));
    }
    if candidate_count > max_candidates {
        return Err(EurekaError::MalformedPayload(
            format!(
                "candidate count {candidate_count} exceeds --max-candidates ({max_candidates})"
            )
            .into_boxed_str(),
        ));
    }
    if decoy_count == 0 {
        return Err(EurekaError::MalformedPayload(
            "live protocol must contain at least 1 matched decoy pair for Coupled Bipartite Null"
                .into(),
        ));
    }
    Ok(ExtractedLivePairs {
        pairs: all_pairs,
        candidate_count,
        decoy_count,
    })
}

fn sort_records_deterministic(records: &mut [PairScoreRecord]) {
    records.sort_by(|a, b| {
        b.final_score
            .total_cmp(&a.final_score)
            .then_with(|| b.pair_id.cmp(&a.pair_id))
    });
}

struct SafetyAndHits {
    by_drug: BTreeMap<Box<str>, DrugSafetySummary>,
    surviving_hits: Vec<LiveSweepHit>,
}

struct RankedPartition {
    ranked_all: Vec<PairScoreRecord>,
    excluded_out_of_scope: Vec<PairScoreRecord>,
    fdr_summary: FdrSummary,
}

fn partition_and_apply_fdr(
    all_scored: Vec<PairScoreRecord>,
    scope: ModalityScope,
    drug_profiles: &BTreeMap<Box<str>, crate::gate3_stats::profile::DrugProfile>,
    scoring_params: &crate::gate3_stats::scorer::ScoringParams,
    stat: &StatisticalTestSpec,
) -> RankedPartition {
    let mut ranked_all = Vec::with_capacity(all_scored.len());
    let mut excluded_out_of_scope = Vec::new();
    for rec in all_scored {
        let in_scope = match scope {
            ModalityScope::Track1AKnownTargetPathway => rec.track1a_eligible,
            ModalityScope::FullUnfiltered | ModalityScope::Track1BOffTargetDocking => true,
        };
        if in_scope {
            ranked_all.push(rec);
        } else {
            excluded_out_of_scope.push(rec);
        }
    }
    let fdr_summary = apply_coupled_bipartite_fdr(
        &mut ranked_all,
        drug_profiles,
        scoring_params,
        stat.permutation_seed,
        stat.permutation_iterations,
        stat.fdr_alpha,
    );
    sort_records_deterministic(&mut ranked_all);
    sort_records_deterministic(&mut excluded_out_of_scope);
    RankedPartition {
        ranked_all,
        excluded_out_of_scope,
        fdr_summary,
    }
}

fn collect_safety_and_hits(
    protocol: &LiveProtocolSpec,
    store: &SnapshotStore,
    ctx_data: &crate::gate3_stats::LoadedScoringContext<'_>,
    ranked_all: &[PairScoreRecord],
    fdr_alpha: f64,
    min_active_axes: usize,
) -> Result<SafetyAndHits, EurekaError> {
    let mut by_drug = BTreeMap::new();
    for dr in &protocol.drugs {
        let pre_fda = ctx_data
            .drug_profiles
            .get(dr.drug_id.as_ref())
            .is_some_and(|p| p.pre_tcut_fda);
        let summary = resolve_drug_safety_summary(dr, store, pre_fda)?;
        by_drug.insert(dr.drug_id.as_ref().into(), summary);
    }

    let mut surviving_hits = Vec::new();
    for rec in ranked_all {
        if rec.is_positive && rec.q_bh_fdr <= fdr_alpha && rec.n_active_axes >= min_active_axes {
            let safety = by_drug.get(rec.drug_id.as_ref()).cloned().ok_or_else(|| {
                EurekaError::MalformedPayload(
                    format!("missing safety summary for `{}`", rec.drug_id).into_boxed_str(),
                )
            })?;
            surviving_hits.push(LiveSweepHit {
                record: rec.clone(),
                safety,
            });
        }
    }
    Ok(SafetyAndHits {
        by_drug,
        surviving_hits,
    })
}

/// Runs a deterministic live discovery sweep against SHA-256 verified snapshots.
pub fn run_live_sweep_from_store(
    protocol_bytes: &[u8],
    store: &SnapshotStore,
    cfg: &LiveSweepConfig,
) -> Result<LiveSweepReport, EurekaError> {
    let (_proto_text, _proto_val, track) =
        evaluate_gate0_protocol_json(None, "live_sweep_protocol", protocol_bytes)?;
    let protocol_sha256 = sha256_hex(protocol_bytes);
    let protocol: LiveProtocolSpec = serde_json::from_slice(protocol_bytes).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid live protocol JSON: {err}").into_boxed_str())
    })?;
    let (t_cut_date, t_cut_year) = resolve_t_cut_date_and_year(
        &protocol.t_cut,
        protocol.t_cut_year,
        cfg.t_cut_override.as_deref(),
    )?;
    let science_skills_commit =
        resolve_science_skills_commit(store, &protocol.science_skills_commit)?;
    let extracted = extract_live_pairs(&protocol, cfg.max_candidates)?;

    let snapshots_verified = store.verify_all_blobs()?;
    let scoring_params = build_scoring_params_parts(
        &protocol.scoring_specification.axes,
        &protocol.scoring_specification.constants,
        &protocol.scoring_specification.statistical_tests,
    )?;
    let ctx_data = load_scoring_context(
        &protocol.drugs,
        &protocol.diseases,
        &protocol.scoring_specification.constants,
        t_cut_year,
        store,
        &t_cut_date,
    )?;
    let scoring_ctx = ScoringContext {
        store,
        target_pathways_up: &ctx_data.target_pathways_up,
        disease_pathways_up: &ctx_data.disease_pathways_up,
        string_edges: &ctx_data.string_edges,
        string_hi_deg: &ctx_data.string_hi_deg,
        params: &scoring_params,
    };
    let all_scored = score_all_pairs(&extracted.pairs, &ctx_data, &scoring_ctx)?;
    let candidate_count = extracted.candidate_count;
    let decoy_count = extracted.decoy_count;

    let stat = &protocol.scoring_specification.statistical_tests;
    let RankedPartition {
        ranked_all,
        excluded_out_of_scope,
        fdr_summary,
    } = partition_and_apply_fdr(
        all_scored,
        cfg.scope,
        &ctx_data.drug_profiles,
        &scoring_params,
        stat,
    );

    let results_bytes =
        serde_json::to_vec(&(&ranked_all, &excluded_out_of_scope)).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("serialize live sweep failed: {err}").into_boxed_str(),
            )
        })?;
    let results_sha256 = sha256_hex(&results_bytes);
    let SafetyAndHits {
        by_drug: safety_warnings_by_drug,
        surviving_hits,
    } = collect_safety_and_hits(
        &protocol,
        store,
        &ctx_data,
        &ranked_all,
        stat.fdr_alpha,
        scoring_params.min_active_axes,
    )?;

    let eligible_candidate_count = ranked_all.iter().filter(|r| r.is_positive).count();
    let eligible_decoy_count = ranked_all.iter().filter(|r| !r.is_positive).count();
    let surviving_hit_count = surviving_hits.len();

    Ok(LiveSweepReport {
        schema: "cs-eureka/live-sweep-report/v1".into(),
        track,
        scope: cfg.scope,
        t_cut: protocol.t_cut,
        science_skills_commit,
        protocol_sha256,
        snapshot_manifest_sha256: store.manifest_sha256().into(),
        results_sha256,
        snapshots_verified,
        fdr_alpha: stat.fdr_alpha,
        min_active_axes: scoring_params.min_active_axes,
        candidate_count,
        decoy_count,
        eligible_candidate_count,
        eligible_decoy_count,
        surviving_hit_count,
        fdr_summary,
        leakage_audit: ctx_data.audit_combined,
        surviving_hits,
        ranked_all,
        excluded_out_of_scope,
        safety_warnings_by_drug,
    })
}

/// Recomputes and verifies `results_sha256` on a loaded `LiveSweepReport` (`ExitCode 5` on tamper).
pub fn verify_live_sweep_report_digest(report: &LiveSweepReport) -> Result<(), EurekaError> {
    let bytes = serde_json::to_vec(&(&report.ranked_all, &report.excluded_out_of_scope)).map_err(
        |err| {
            EurekaError::MalformedPayload(
                format!("serialize sweep digest failed: {err}").into_boxed_str(),
            )
        },
    )?;
    let actual = sha256_hex(&bytes);
    if actual.as_ref() != report.results_sha256.as_ref() {
        return Err(EurekaError::ChainTamper(
            format!(
                "sweep results_sha256 mismatch: computed={actual} != stored={}",
                report.results_sha256
            )
            .into_boxed_str(),
        ));
    }
    Ok(())
}
