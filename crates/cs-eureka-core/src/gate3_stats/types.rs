//! Protocol specification and calibration certificate schema types (`Gate 3`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::gate3_stats::coupled_null::FdrSummary;
use crate::gate3_stats::disease_profile::TemporalLeakageAudit;
use crate::gate3_stats::profile::{DiseaseSpec, DrugSpec};
use crate::gate3_stats::scorer::{PairScoreRecord, RankingMetrics};
use crate::gate4_novelty::Gate4PairResult;
use crate::schema::{DiscoveryTrack, ModalityScope};

/// Default max human subunit count allowed for curated `PROTEIN FAMILY` `MoA` targets (`0` disables).
pub const DEFAULT_MAX_PROTEIN_FAMILY_SUBUNITS: usize = 6;
/// Hard upper bound on `max_protein_family_subunits` (`ExitCode 2` if exceeded).
pub const MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT: usize = 12;
/// Default minimum curated `pChEMBL` (`<= 100 nM`) required on a `PROTEIN FAMILY` target/subunit (`0.0` disables).
pub const DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL: f64 = 7.0;
/// Minimum active `min_protein_family_pchembl` when non-zero (matches `ChEMBL` `pChEMBL >= 6.0` ingestion floor).
pub const MIN_PROTEIN_FAMILY_PCHEMBL_ACTIVE: f64 = 6.0;
/// Hard upper bound for `min_protein_family_pchembl`.
pub const MAX_MIN_PROTEIN_FAMILY_PCHEMBL: f64 = 10.0;
/// Default minimum STRING combined score (`0.70..=1.0`) for 2-hop pathway bridging.
pub const DEFAULT_STRING_2HOP_MIN_SCORE: f64 = 0.95;
/// Hard lower bound for `string_2hop_min_score`.
pub const MIN_STRING_2HOP_MIN_SCORE: f64 = 0.70;
/// Default `MoA` weight for anti-hub degree-damped 2-hop STRING edges (`0.0` disables).
pub const DEFAULT_STRING_2HOP_MOA_WEIGHT: f64 = 0.45;
/// Hard upper bound for `string_2hop_moa_weight` (`MoA` and off-target branches are mutually exclusive in `scorer.rs`).
pub const MAX_STRING_2HOP_MOA_WEIGHT: f64 = 0.80;
/// Default off-target weight for 2-hop STRING edges (`0.0` blocks off-target 2-hop noise).
pub const DEFAULT_STRING_2HOP_OFFTARGET_WEIGHT: f64 = 0.0;
/// Hard upper bound for `string_2hop_offtarget_weight` (never summed with `string_2hop_moa_weight`).
pub const MAX_STRING_2HOP_OFFTARGET_WEIGHT: f64 = 0.50;
/// Minimum anti-hub degree damping factor (`clamp01(..., 0.25, 1.0)`).
pub const STRING_2HOP_MIN_HUB_DAMP: f64 = 0.25;
/// Direct 1-hop `STRING` weight for curated `MoA` targets (`edge_w = 0.80 * fw`).
pub const STRING_1HOP_MOA_WEIGHT: f64 = 0.80;
/// Direct 1-hop `STRING` weight for non-`MoA` off-targets (`edge_w = 0.50`).
pub const STRING_1HOP_OFFTARGET_WEIGHT: f64 = 0.50;
/// Hard upper bound on unique `STRING` protein nodes in `StringEdgeMap` / `StringDegreeMap`.
pub const MAX_STRING_NODES: usize = 50_000;
/// Hard upper bound on directed edges in `StringEdgeMap` (`250_000` undirected PPIs).
pub const MAX_STRING_EDGES: usize = 500_000;

const fn default_max_protein_family_subunits() -> usize {
    DEFAULT_MAX_PROTEIN_FAMILY_SUBUNITS
}

const fn default_min_protein_family_pchembl() -> f64 {
    DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL
}

const fn default_string_2hop_min_score() -> f64 {
    DEFAULT_STRING_2HOP_MIN_SCORE
}

const fn default_string_2hop_moa_weight() -> f64 {
    DEFAULT_STRING_2HOP_MOA_WEIGHT
}

const fn default_string_2hop_offtarget_weight() -> f64 {
    DEFAULT_STRING_2HOP_OFFTARGET_WEIGHT
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRole {
    Candidate,
    Decoy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairSpec {
    pub pair_id: Box<str>,
    pub drug_id: Box<str>,
    pub disease_id: Box<str>,
    #[serde(default)]
    pub panel: Option<Box<str>>,
    #[serde(default)]
    pub role: Option<PairRole>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PanelSection {
    pub positives: Vec<PairSpec>,
    pub decoys: Vec<PairSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AxisWeightSpec {
    pub id: Box<str>,
    pub weight: f64,
    #[serde(default)]
    pub active_threshold: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatisticalTestSpec {
    pub fdr_alpha: f64,
    pub permutation_iterations: usize,
    pub permutation_seed: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationPassGates {
    pub combined_min_auroc: f64,
    pub panel_b_min_auroc: f64,
    pub combined_min_recall_at_10: f64,
    pub panel_b_min_recall_at_5_or_10: RecallOrSpec,
    pub max_empirical_decoy_fpr_at_q05_panel_a: f64,
    pub max_empirical_decoy_fpr_at_q05_panel_b: f64,
    pub min_gate4_current_2026_catch_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallOrSpec {
    pub recall_at_5: f64,
    pub recall_at_10: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtocolConstants {
    pub mendelian_sources: Vec<Box<str>>,
    pub retroactive_audit_sources: Vec<Box<str>>,
    pub min_mendelian_score: f64,
    pub orthogonality_active_threshold: f64,
    pub orthogonality_min_active_axes: usize,
    pub orthogonality_under3_penalty: f64,
    pub reactome_max_entities: usize,
    pub reactome_total_pathways: f64,
    pub string_min_score: f64,
    #[serde(default = "default_max_protein_family_subunits")]
    pub max_protein_family_subunits: usize,
    #[serde(default = "default_min_protein_family_pchembl")]
    pub min_protein_family_pchembl: f64,
    #[serde(default = "default_string_2hop_min_score")]
    pub string_2hop_min_score: f64,
    #[serde(default = "default_string_2hop_moa_weight")]
    pub string_2hop_moa_weight: f64,
    #[serde(default = "default_string_2hop_offtarget_weight")]
    pub string_2hop_offtarget_weight: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoringSpecification {
    pub axes: Vec<AxisWeightSpec>,
    pub constants: ProtocolConstants,
    pub statistical_tests: StatisticalTestSpec,
    pub calibration_pass_gates: CalibrationPassGates,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtocolV2 {
    pub schema: Box<str>,
    pub track: Box<str>,
    pub t_cut: Box<str>,
    pub t_cut_year: i32,
    #[serde(default)]
    pub science_skills_commit: Box<str>,
    pub drugs: Vec<DrugSpec>,
    pub diseases: Vec<DiseaseSpec>,
    pub panel_a: PanelSection,
    pub panel_b: PanelSection,
    pub scoring_specification: ScoringSpecification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateChecksSummary {
    pub checks: BTreeMap<Box<str>, bool>,
    pub all_passed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeCalibrationCert {
    pub scope: ModalityScope,
    pub panel_a: RankingMetrics,
    pub panel_a_fdr: FdrSummary,
    pub panel_b_holdout: RankingMetrics,
    pub panel_b_fdr: FdrSummary,
    pub combined: RankingMetrics,
    pub combined_fdr: FdrSummary,
    pub gate_checks: GateChecksSummary,
    pub verdict: Box<str>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BacktestCalibrationReport {
    pub schema: Box<str>,
    pub track: DiscoveryTrack,
    pub t_cut: Box<str>,
    pub science_skills_commit: Box<str>,
    pub protocol_sha256: Box<str>,
    pub snapshot_manifest_sha256: Box<str>,
    pub results_sha256: Box<str>,
    pub cert_sha256: Box<str>,
    pub snapshots_verified: usize,
    pub full_unfiltered: ScopeCalibrationCert,
    pub track1a_known_target_pathway: ScopeCalibrationCert,
    pub naive_combined_auroc: f64,
    pub leakage_audit_combined: TemporalLeakageAudit,
    pub gate4_caught_count: usize,
    pub gate4_total_positives: usize,
    pub gate4_catch_rate: f64,
    pub gate4_decoy_false_hits: usize,
    pub gate4_results: Vec<Gate4PairResult>,
    pub ranked_combined: Vec<PairScoreRecord>,
}
