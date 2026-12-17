//! Gate 3: Time-Blinded Retrospective Backtest, Orthogonal Axes, Coupled Bipartite Null,
//! Objective `Track1AKnownTargetPathway` Partition & Hard Calibration Lock.

pub mod coupled_null;
pub mod disease_profile;
pub mod profile;
pub mod safety;
pub mod scorer;
pub mod sweep;
pub mod types;

pub use profile::ProteinFamilyPolicy;
pub use sweep::{
    LiveSweepConfig, LiveSweepHit, LiveSweepReport, run_live_sweep_from_store,
    verify_live_sweep_report_digest,
};
pub use types::{
    AxisWeightSpec, BacktestCalibrationReport, CalibrationPassGates,
    DEFAULT_MAX_PROTEIN_FAMILY_SUBUNITS, DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL,
    DEFAULT_STRING_2HOP_MIN_SCORE, DEFAULT_STRING_2HOP_MOA_WEIGHT,
    DEFAULT_STRING_2HOP_OFFTARGET_WEIGHT, GateChecksSummary, MAX_MIN_PROTEIN_FAMILY_PCHEMBL,
    MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT, MAX_STRING_2HOP_MOA_WEIGHT,
    MAX_STRING_2HOP_OFFTARGET_WEIGHT, MAX_STRING_EDGES, MAX_STRING_NODES,
    MIN_PROTEIN_FAMILY_PCHEMBL_ACTIVE, MIN_STRING_2HOP_MIN_SCORE, PairRole, PairSpec, PanelSection,
    ProtocolConstants, ProtocolV2, RecallOrSpec, STRING_2HOP_MIN_HUB_DAMP, ScopeCalibrationCert,
    ScoringSpecification, StatisticalTestSpec,
};

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;

use crate::gate0_biosecurity::evaluate_gate0_protocol_json;
use crate::gate1_snapshot::SnapshotStore;
use crate::gate3_stats::coupled_null::apply_coupled_bipartite_fdr;
use crate::gate3_stats::disease_profile::{
    DiseaseExtractCfg, DiseaseProfile, PathwayInfo, StringDegreeMap, StringEdgeMap,
    TemporalLeakageAudit, compute_string_hi_deg, extract_disease_profile,
    extract_reactome_pathways, load_string_edges,
};
use crate::gate3_stats::profile::{
    DiseaseSpec, DrugProfile, DrugSpec, extract_drug_profile, load_retro_dates,
    load_symbol_uniprot_map, load_target_info_map,
};
pub(crate) use crate::gate3_stats::scorer::build_scoring_params_parts;
use crate::gate3_stats::scorer::{
    PairScoreRecord, ScoringContext, ScoringParams, compute_metrics, round4, score_pair,
};
use crate::gate4_novelty::{Gate4PairRequest, Gate4PairResult, evaluate_gate4_pair};
use crate::schema::{
    EurekaError, ModalityScope, NoveltyVerdict, count_to_f64, sha256_hex, validate_t_cut_with_year,
};

fn build_scoring_params(spec: &ScoringSpecification) -> Result<ScoringParams, EurekaError> {
    build_scoring_params_parts(&spec.axes, &spec.constants, &spec.statistical_tests)
}

fn evaluate_gate4_batch(
    protocol: &ProtocolV2,
    drug_by_id: &BTreeMap<Box<str>, &DrugSpec>,
    dis_by_id: &BTreeMap<Box<str>, &DiseaseSpec>,
    disease_profiles: &BTreeMap<Box<str>, DiseaseProfile>,
    store: &SnapshotStore,
    t_cut_date: &str,
) -> Result<(Vec<Gate4PairResult>, usize, f64, usize), EurekaError> {
    let mut g4_pos = Vec::new();
    for (p, default_panel) in protocol
        .panel_a
        .positives
        .iter()
        .map(|p| (p, "A"))
        .chain(protocol.panel_b.positives.iter().map(|p| (p, "B")))
    {
        let dr = drug_by_id.get(p.drug_id.as_ref()).ok_or_else(|| {
            EurekaError::MalformedPayload(format!("missing drug {}", p.drug_id).into_boxed_str())
        })?;
        let ds = dis_by_id.get(p.disease_id.as_ref()).ok_or_else(|| {
            EurekaError::MalformedPayload(
                format!("missing disease {}", p.disease_id).into_boxed_str(),
            )
        })?;
        let mend: Vec<Box<str>> = disease_profiles
            .get(p.disease_id.as_ref())
            .map_or_default(|r| r.mend_scores.keys().map(|k| k.as_ref().into()).collect());
        g4_pos.push(evaluate_gate4_pair(
            &Gate4PairRequest {
                pair_id: &p.pair_id,
                panel: p.panel.as_deref().unwrap_or(default_panel),
                drug: dr,
                disease: ds,
                mend_genes: &mend,
                crosswalks: &[],
                t_cut_date,
            },
            store,
        )?);
    }
    let g4_caught = g4_pos
        .iter()
        .filter(|r| {
            matches!(
                r.current_view.verdict,
                NoveltyVerdict::KnownPublished | NoveltyVerdict::ActiveClinicalTrial
            )
        })
        .count();
    let g4_rate = if g4_pos.is_empty() {
        0.0
    } else {
        round4(count_to_f64(g4_caught) / count_to_f64(g4_pos.len()))
    };

    let mut g4_dec_fp = 0_usize;
    for (d, default_panel) in protocol
        .panel_a
        .decoys
        .iter()
        .take(7)
        .map(|d| (d, "A"))
        .chain(protocol.panel_b.decoys.iter().take(7).map(|d| (d, "B")))
    {
        if let (Some(&dr), Some(&ds)) = (
            drug_by_id.get(d.drug_id.as_ref()),
            dis_by_id.get(d.disease_id.as_ref()),
        ) {
            let mend: Vec<Box<str>> = disease_profiles
                .get(d.disease_id.as_ref())
                .map_or_default(|r| r.mend_scores.keys().map(|k| k.as_ref().into()).collect());
            let res = evaluate_gate4_pair(
                &Gate4PairRequest {
                    pair_id: &d.pair_id,
                    panel: d.panel.as_deref().unwrap_or(default_panel),
                    drug: dr,
                    disease: ds,
                    mend_genes: &mend,
                    crosswalks: &[],
                    t_cut_date,
                },
                store,
            )?;
            if res.current_view.verdict != NoveltyVerdict::CandidateNovelInSilico {
                g4_dec_fp += 1;
            }
        }
    }
    Ok((g4_pos, g4_caught, g4_rate, g4_dec_fp))
}

pub(crate) struct LoadedScoringContext<'a> {
    pub drug_profiles: BTreeMap<Box<str>, DrugProfile>,
    pub drug_by_id: BTreeMap<Box<str>, &'a DrugSpec>,
    pub disease_profiles: BTreeMap<Box<str>, DiseaseProfile>,
    pub dis_by_id: BTreeMap<Box<str>, &'a DiseaseSpec>,
    pub audit_combined: TemporalLeakageAudit,
    pub target_pathways_up: BTreeMap<Box<str>, BTreeMap<Box<str>, PathwayInfo>>,
    pub disease_pathways_up: BTreeMap<Box<str>, BTreeMap<Box<str>, PathwayInfo>>,
    pub string_edges: StringEdgeMap,
    pub string_hi_deg: StringDegreeMap,
}

pub(crate) fn load_scoring_context<'a>(
    drugs: &'a [DrugSpec],
    diseases: &'a [DiseaseSpec],
    consts: &ProtocolConstants,
    t_cut_year: i32,
    store: &SnapshotStore,
    t_cut_date: &str,
) -> Result<LoadedScoringContext<'a>, EurekaError> {
    let target_info_map = load_target_info_map(store)?;
    let sym_to_up = load_symbol_uniprot_map(store)?;
    let retro_dates = load_retro_dates(store)?;

    let mend_sources: BTreeSet<Box<str>> = consts
        .mendelian_sources
        .iter()
        .map(|s| s.as_ref().into())
        .collect();
    let retro_sources: BTreeSet<Box<str>> = consts
        .retroactive_audit_sources
        .iter()
        .map(|s| s.as_ref().into())
        .collect();

    let family_policy = ProteinFamilyPolicy {
        max_subunits: consts.max_protein_family_subunits,
        min_pchembl: consts.min_protein_family_pchembl,
    };
    let mut drug_profiles = BTreeMap::new();
    let mut drug_by_id = BTreeMap::new();
    for dr in drugs {
        drug_by_id.insert(dr.drug_id.as_ref().into(), dr);
        drug_profiles.insert(
            dr.drug_id.as_ref().into(),
            extract_drug_profile(
                dr,
                store,
                &target_info_map,
                t_cut_year,
                t_cut_date,
                family_policy,
            )?,
        );
    }

    let extract_cfg = DiseaseExtractCfg {
        mend_sources: &mend_sources,
        retro_sources: &retro_sources,
        min_mend_score: consts.min_mendelian_score,
        retro_dates: &retro_dates,
        t_cut_year,
        t_cut_date_prefix: t_cut_date,
    };
    let mut disease_profiles = BTreeMap::new();
    let mut dis_by_id = BTreeMap::new();
    let mut audit_combined = TemporalLeakageAudit::default();
    for ds in diseases {
        dis_by_id.insert(ds.disease_id.as_ref().into(), ds);
        let prof = extract_disease_profile(ds, store, &extract_cfg)?;
        audit_combined.add_assign(&prof.audit);
        disease_profiles.insert(ds.disease_id.as_ref().into(), prof);
    }

    let mut target_pathways_up = BTreeMap::new();
    for (sym, up) in &sym_to_up {
        if let Some(val) = store.read_verified_json(&format!("reactome::up_target::{up}"), false)? {
            target_pathways_up.insert(sym.as_ref().into(), extract_reactome_pathways(&val));
        }
    }
    let mut disease_pathways_up = BTreeMap::new();
    for ds in diseases {
        let pws = store
            .read_verified_json(&format!("reactome::up_disease::{}", ds.disease_id), false)?
            .map_or_else(BTreeMap::new, |v| extract_reactome_pathways(&v));
        disease_pathways_up.insert(ds.disease_id.as_ref().into(), pws);
    }
    let string_edges = load_string_edges(store)?;
    let string_hi_deg = compute_string_hi_deg(&string_edges, consts.string_2hop_min_score)?;
    Ok(LoadedScoringContext {
        drug_profiles,
        drug_by_id,
        disease_profiles,
        dis_by_id,
        audit_combined,
        target_pathways_up,
        disease_pathways_up,
        string_edges,
        string_hi_deg,
    })
}

fn collect_all_pairs(protocol: &ProtocolV2) -> Vec<(&PairSpec, bool, &str)> {
    let mut all = Vec::with_capacity(
        protocol.panel_a.positives.len()
            + protocol.panel_a.decoys.len()
            + protocol.panel_b.positives.len()
            + protocol.panel_b.decoys.len(),
    );
    for p in &protocol.panel_a.positives {
        all.push((p, true, "A"));
    }
    for d in &protocol.panel_a.decoys {
        all.push((d, false, "A"));
    }
    for p in &protocol.panel_b.positives {
        all.push((p, true, "B"));
    }
    for d in &protocol.panel_b.decoys {
        all.push((d, false, "B"));
    }
    all
}

pub(crate) fn score_all_pairs(
    all_pairs: &[(&PairSpec, bool, &str)],
    ctx_data: &LoadedScoringContext<'_>,
    scoring_ctx: &ScoringContext<'_>,
) -> Result<Vec<PairScoreRecord>, EurekaError> {
    all_pairs
        .par_iter()
        .map(|&(pair, is_pos, ptag)| {
            let dprof = ctx_data
                .drug_profiles
                .get(pair.drug_id.as_ref())
                .ok_or_else(|| {
                    EurekaError::MalformedPayload(
                        format!("unknown drug `{}`", pair.drug_id).into_boxed_str(),
                    )
                })?;
            let rprof = ctx_data
                .disease_profiles
                .get(pair.disease_id.as_ref())
                .ok_or_else(|| {
                    EurekaError::MalformedPayload(
                        format!("unknown disease `{}`", pair.disease_id).into_boxed_str(),
                    )
                })?;
            score_pair(
                &pair.pair_id,
                pair.panel.as_deref().unwrap_or(ptag),
                is_pos,
                dprof,
                rprof,
                scoring_ctx,
            )
        })
        .collect()
}

pub(crate) fn resolve_science_skills_commit(
    store: &SnapshotStore,
    protocol_commit: &str,
) -> Result<Box<str>, EurekaError> {
    let manifest_commit = store.manifest().science_skills_commit.trim();
    let proto_commit = protocol_commit.trim();
    if !manifest_commit.is_empty() && !proto_commit.is_empty() && manifest_commit != proto_commit {
        return Err(EurekaError::ChainTamper(
            format!(
                "manifest science_skills_commit `{manifest_commit}` != protocol `{proto_commit}`"
            )
            .into_boxed_str(),
        ));
    }
    if !manifest_commit.is_empty() {
        Ok(manifest_commit.into())
    } else if !proto_commit.is_empty() {
        Ok(proto_commit.into())
    } else {
        Ok("unspecified".into())
    }
}

/// Runs the complete 100% offline time-blinded backtest against verified snapshots.
pub fn run_backtest_from_store(
    protocol_bytes: &[u8],
    store: &SnapshotStore,
) -> Result<BacktestCalibrationReport, EurekaError> {
    let (_proto_text, _proto_val, track) =
        evaluate_gate0_protocol_json(None, "backtest_protocol", protocol_bytes)?;
    let protocol_sha256 = sha256_hex(protocol_bytes);
    let protocol: ProtocolV2 = serde_json::from_slice(protocol_bytes).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid protocol JSON: {err}").into_boxed_str())
    })?;
    let t_cut_date = validate_t_cut_with_year(&protocol.t_cut, protocol.t_cut_year)?.to_owned();
    let science_skills_commit =
        resolve_science_skills_commit(store, &protocol.science_skills_commit)?;

    let snapshots_verified = store.verify_all_blobs()?;
    let scoring_params = build_scoring_params(&protocol.scoring_specification)?;
    let ctx_data = load_scoring_context(
        &protocol.drugs,
        &protocol.diseases,
        &protocol.scoring_specification.constants,
        protocol.t_cut_year,
        store,
        &t_cut_date,
    )?;
    let all_pairs = collect_all_pairs(&protocol);

    let scoring_ctx = ScoringContext {
        store,
        target_pathways_up: &ctx_data.target_pathways_up,
        disease_pathways_up: &ctx_data.disease_pathways_up,
        string_edges: &ctx_data.string_edges,
        string_hi_deg: &ctx_data.string_hi_deg,
        params: &scoring_params,
    };
    let mut records = score_all_pairs(&all_pairs, &ctx_data, &scoring_ctx)?;

    let (g4_pos, g4_caught, g4_rate, g4_dec_fp) = evaluate_gate4_batch(
        &protocol,
        &ctx_data.drug_by_id,
        &ctx_data.dis_by_id,
        &ctx_data.disease_profiles,
        store,
        &t_cut_date,
    )?;

    let gates = &protocol.scoring_specification.calibration_pass_gates;
    let stat = &protocol.scoring_specification.statistical_tests;
    let full_unfiltered = evaluate_scope(
        ModalityScope::FullUnfiltered,
        &mut records,
        &ctx_data.drug_profiles,
        &scoring_params,
        stat,
        gates,
        g4_rate,
    );

    let mut t1a_records: Vec<PairScoreRecord> = records
        .iter()
        .filter(|r| r.track1a_eligible)
        .cloned()
        .collect();
    let track1a_known_target_pathway = evaluate_scope(
        ModalityScope::Track1AKnownTargetPathway,
        &mut t1a_records,
        &ctx_data.drug_profiles,
        &scoring_params,
        stat,
        gates,
        g4_rate,
    );

    let naive_combined_auroc = compute_metrics(&records, true).auroc;
    records.sort_by(|a, b| {
        b.final_score
            .total_cmp(&a.final_score)
            .then_with(|| b.pair_id.cmp(&a.pair_id))
    });

    let results_bytes = serde_json::to_vec(&records).map_err(|err| {
        EurekaError::MalformedPayload(format!("serialize results failed: {err}").into_boxed_str())
    })?;
    let results_sha256 = sha256_hex(&results_bytes);
    let cert_bytes = serde_json::to_vec(&(&full_unfiltered, &track1a_known_target_pathway))
        .map_err(|err| {
            EurekaError::MalformedPayload(format!("serialize cert failed: {err}").into_boxed_str())
        })?;

    Ok(BacktestCalibrationReport {
        schema: "cs-eureka/backtest-report/v3".into(),
        track,
        t_cut: protocol.t_cut.as_ref().into(),
        science_skills_commit,
        protocol_sha256,
        snapshot_manifest_sha256: store.manifest_sha256().into(),
        results_sha256,
        cert_sha256: sha256_hex(&cert_bytes),
        snapshots_verified,
        full_unfiltered,
        track1a_known_target_pathway,
        naive_combined_auroc,
        leakage_audit_combined: ctx_data.audit_combined,
        gate4_caught_count: g4_caught,
        gate4_total_positives: g4_pos.len(),
        gate4_catch_rate: g4_rate,
        gate4_decoy_false_hits: g4_dec_fp,
        gate4_results: g4_pos,
        ranked_combined: records,
    })
}

fn evaluate_scope(
    scope: ModalityScope,
    records: &mut [PairScoreRecord],
    drug_profiles: &BTreeMap<Box<str>, DrugProfile>,
    params: &ScoringParams,
    stat: &StatisticalTestSpec,
    gates: &CalibrationPassGates,
    gate4_catch_rate: f64,
) -> ScopeCalibrationCert {
    let mut pa: Vec<PairScoreRecord> = records
        .iter()
        .filter(|r| r.panel.as_ref() == "A")
        .cloned()
        .collect();
    let mut pb: Vec<PairScoreRecord> = records
        .iter()
        .filter(|r| r.panel.as_ref() == "B")
        .cloned()
        .collect();

    let fdr_a = apply_coupled_bipartite_fdr(
        &mut pa,
        drug_profiles,
        params,
        stat.permutation_seed,
        stat.permutation_iterations,
        stat.fdr_alpha,
    );
    let fdr_b = apply_coupled_bipartite_fdr(
        &mut pb,
        drug_profiles,
        params,
        stat.permutation_seed,
        stat.permutation_iterations,
        stat.fdr_alpha,
    );
    let fdr_comb = apply_coupled_bipartite_fdr(
        records,
        drug_profiles,
        params,
        stat.permutation_seed,
        stat.permutation_iterations,
        stat.fdr_alpha,
    );

    let metrics_a = compute_metrics(&pa, false);
    let metrics_b = compute_metrics(&pb, false);
    let metrics_comb = compute_metrics(records, false);

    let mut checks = BTreeMap::new();
    checks.insert(
        "combined_auroc_ok".into(),
        metrics_comb.auroc >= gates.combined_min_auroc,
    );
    checks.insert(
        "panel_b_auroc_ok".into(),
        metrics_b.auroc >= gates.panel_b_min_auroc,
    );
    checks.insert(
        "combined_recall_at_10_ok".into(),
        metrics_comb.recall_at_10 >= gates.combined_min_recall_at_10,
    );
    checks.insert(
        "panel_b_recall_ok".into(),
        metrics_b.recall_at_5 >= gates.panel_b_min_recall_at_5_or_10.recall_at_5
            || metrics_b.recall_at_10 >= gates.panel_b_min_recall_at_5_or_10.recall_at_10,
    );
    checks.insert(
        "panel_a_decoy_fpr_ok".into(),
        fdr_a.empirical_decoy_fpr_at_q05 <= gates.max_empirical_decoy_fpr_at_q05_panel_a,
    );
    checks.insert(
        "panel_b_decoy_fpr_ok".into(),
        fdr_b.empirical_decoy_fpr_at_q05 <= gates.max_empirical_decoy_fpr_at_q05_panel_b,
    );
    checks.insert(
        "gate4_catch_100pct_ok".into(),
        gate4_catch_rate >= gates.min_gate4_current_2026_catch_rate,
    );
    let all_passed = checks.values().all(|&v| v);
    let verdict = if all_passed {
        "PASS"
    } else {
        "NEEDS_RECALIBRATION"
    };

    ScopeCalibrationCert {
        scope,
        panel_a: metrics_a,
        panel_a_fdr: fdr_a,
        panel_b_holdout: metrics_b,
        panel_b_fdr: fdr_b,
        combined: metrics_comb,
        combined_fdr: fdr_comb,
        gate_checks: GateChecksSummary { checks, all_passed },
        verdict: verdict.into(),
    }
}
