//! Pure-Rust 4-Axis Orthogonal Blinded Scorer & Ranking Metrics (`Gate 3`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate0_biosecurity::ensure_finite_f64;
use crate::gate1_snapshot::SnapshotStore;
use crate::gate3_stats::disease_profile::{
    DiseaseProfile, PathwayInfo, StringDegreeMap, StringEdgeMap,
};
use crate::gate3_stats::profile::{
    DrugProfile, ProteinFamilyPolicy, clamp01, validate_protein_family_policy,
};
use crate::gate3_stats::types::{
    AxisWeightSpec, MAX_MIN_PROTEIN_FAMILY_PCHEMBL, MAX_STRING_2HOP_MOA_WEIGHT,
    MAX_STRING_2HOP_OFFTARGET_WEIGHT, MIN_PROTEIN_FAMILY_PCHEMBL_ACTIVE, MIN_STRING_2HOP_MIN_SCORE,
    ProtocolConstants, STRING_1HOP_MOA_WEIGHT, STRING_1HOP_OFFTARGET_WEIGHT,
    STRING_2HOP_MIN_HUB_DAMP, StatisticalTestSpec,
};
use crate::schema::{EurekaError, count_to_f64};

const MAX_PERMUTATION_ITERATIONS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoringParams {
    pub weights: (f64, f64, f64, f64),
    pub active_threshold: f64,
    pub min_active_axes: usize,
    pub under3_penalty: f64,
    pub reactome_max_entities: usize,
    pub reactome_total_pathways: f64,
    pub string_min_score: f64,
    pub string_2hop_min_score: f64,
    pub string_2hop_moa_weight: f64,
    pub string_2hop_offtarget_weight: f64,
}

pub(crate) fn validate_bounded_f64(
    val: f64,
    lo: f64,
    hi: f64,
    label: &str,
) -> Result<f64, EurekaError> {
    let finite = ensure_finite_f64(val, label)?;
    if !(lo..=hi).contains(&finite) {
        return Err(EurekaError::MalformedPayload(
            format!("{label} must be within {lo}..={hi}").into_boxed_str(),
        ));
    }
    Ok(finite)
}

pub(crate) fn validate_min_protein_family_pchembl(val: f64) -> Result<f64, EurekaError> {
    let finite = ensure_finite_f64(val, "min_protein_family_pchembl")?;
    if finite != 0.0
        && !(MIN_PROTEIN_FAMILY_PCHEMBL_ACTIVE..=MAX_MIN_PROTEIN_FAMILY_PCHEMBL).contains(&finite)
    {
        return Err(EurekaError::MalformedPayload(
            format!(
                "min_protein_family_pchembl ({finite}) must be 0.0 or within {MIN_PROTEIN_FAMILY_PCHEMBL_ACTIVE}..={MAX_MIN_PROTEIN_FAMILY_PCHEMBL}"
            )
            .into_boxed_str(),
        ));
    }
    Ok(finite)
}

pub(crate) fn build_scoring_params_parts(
    axes: &[AxisWeightSpec],
    consts: &ProtocolConstants,
    stat: &StatisticalTestSpec,
) -> Result<ScoringParams, EurekaError> {
    let axes_map: BTreeMap<&str, f64> = axes.iter().map(|a| (a.id.as_ref(), a.weight)).collect();
    let get_w = |id: &str| -> Result<f64, EurekaError> {
        let w = axes_map.get(id).copied().ok_or_else(|| {
            EurekaError::MalformedPayload(format!("missing axis `{id}`").into_boxed_str())
        })?;
        validate_bounded_f64(w, 0.0, 1.0, id)
    };
    let active_threshold = validate_bounded_f64(
        consts.orthogonality_active_threshold,
        0.0,
        1.0,
        "orthogonality_active_threshold",
    )?;
    let under3_penalty = validate_bounded_f64(
        consts.orthogonality_under3_penalty,
        0.0,
        1.0,
        "orthogonality_under3_penalty",
    )?;
    let string_min_score =
        validate_bounded_f64(consts.string_min_score, 0.0, 1.0, "string_min_score")?;
    let _ = validate_bounded_f64(consts.min_mendelian_score, 0.0, 1.0, "min_mendelian_score")?;
    validate_protein_family_policy(ProteinFamilyPolicy {
        max_subunits: consts.max_protein_family_subunits,
        min_pchembl: consts.min_protein_family_pchembl,
    })?;
    // Enforce MIN_STRING_2HOP_MIN_SCORE (0.70)..=1.0 and string_2hop_min_score >= string_min_score.
    let string_2hop_min_score = validate_bounded_f64(
        consts.string_2hop_min_score,
        MIN_STRING_2HOP_MIN_SCORE,
        1.0,
        "string_2hop_min_score",
    )?;
    if string_2hop_min_score < string_min_score {
        return Err(EurekaError::MalformedPayload(
            format!(
                "string_2hop_min_score ({string_2hop_min_score}) must be >= string_min_score ({string_min_score})"
            )
            .into_boxed_str(),
        ));
    }
    // `string_2hop_moa_weight` and `string_2hop_offtarget_weight` govern mutually exclusive
    // branches (`is_moa` vs `!is_moa`) in `compute_string_ppi_score` and are never summed.
    let string_2hop_moa_weight = validate_bounded_f64(
        consts.string_2hop_moa_weight,
        0.0,
        MAX_STRING_2HOP_MOA_WEIGHT,
        "string_2hop_moa_weight",
    )?;
    let string_2hop_offtarget_weight = validate_bounded_f64(
        consts.string_2hop_offtarget_weight,
        0.0,
        MAX_STRING_2HOP_OFFTARGET_WEIGHT,
        "string_2hop_offtarget_weight",
    )?;
    let fdr_alpha = ensure_finite_f64(stat.fdr_alpha, "fdr_alpha")?;
    if fdr_alpha <= 0.0 || fdr_alpha > 1.0 {
        return Err(EurekaError::MalformedPayload(
            "fdr_alpha must be in (0.0, 1.0]".into(),
        ));
    }
    if stat.permutation_iterations == 0 || stat.permutation_iterations > MAX_PERMUTATION_ITERATIONS
    {
        return Err(EurekaError::MalformedPayload(
            format!("permutation_iterations must be in 1..={MAX_PERMUTATION_ITERATIONS}")
                .into_boxed_str(),
        ));
    }
    let reactome_total =
        ensure_finite_f64(consts.reactome_total_pathways, "reactome_total_pathways")?;
    if reactome_total <= 10.0 {
        return Err(EurekaError::MalformedPayload(
            "reactome_total_pathways must be > 10.0".into(),
        ));
    }
    Ok(ScoringParams {
        weights: (
            get_w("axis1_mendelian_genetics_and_disamb_lit")?,
            get_w("axis2_selectivity_potency_moa")?,
            get_w("axis3_causal_uniprot_reactome_idf_and_string700")?,
            get_w("axis4_fda_safety_feasibility")?,
        ),
        active_threshold,
        min_active_axes: consts.orthogonality_min_active_axes,
        under3_penalty,
        reactome_max_entities: consts.reactome_max_entities,
        reactome_total_pathways: reactome_total,
        string_min_score,
        string_2hop_min_score,
        string_2hop_moa_weight,
        string_2hop_offtarget_weight,
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairScoreRecord {
    pub pair_id: Box<str>,
    pub panel: Box<str>,
    pub drug_id: Box<str>,
    pub disease_id: Box<str>,
    pub is_positive: bool,
    pub track1a_eligible: bool,
    pub axis1: f64,
    pub axis2: f64,
    pub axis3: f64,
    pub axis4: f64,
    pub n_active_axes: usize,
    pub raw_score: f64,
    pub final_score: f64,
    pub naive_unblinded_score: f64,
    pub p_perm: f64,
    pub q_bh_fdr: f64,
    pub p_empirical_decoy: f64,
    pub linked_targets: Vec<Box<str>>,
    pub shared_pathway_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankingMetrics {
    pub total_pairs: usize,
    pub positives: usize,
    pub decoys: usize,
    pub auroc: f64,
    pub auprc: f64,
    pub recall_at_5: f64,
    pub recall_at_10: f64,
    pub positive_ranks: BTreeMap<Box<str>, usize>,
}

#[must_use]
pub fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

#[must_use]
pub fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

/// Shared immutable network context for parallel scoring across candidate pairs.
pub struct ScoringContext<'a> {
    pub store: &'a SnapshotStore,
    pub target_pathways_up: &'a BTreeMap<Box<str>, BTreeMap<Box<str>, PathwayInfo>>,
    pub disease_pathways_up: &'a BTreeMap<Box<str>, BTreeMap<Box<str>, PathwayInfo>>,
    pub string_edges: &'a StringEdgeMap,
    pub string_hi_deg: &'a StringDegreeMap,
    pub params: &'a ScoringParams,
}

fn compute_axis1_and_pm(
    dprof: &DrugProfile,
    rprof: &DiseaseProfile,
    store: &SnapshotStore,
) -> Result<(f64, BTreeSet<Box<str>>), EurekaError> {
    let max_mend_hit = dprof
        .t_sel
        .iter()
        .filter_map(|t| rprof.mend_scores.get(t.as_ref()).copied())
        .fold(0.0_f64, f64::max);
    let mut best_pm_term = 0.0_f64;
    let mut pm_linked: BTreeSet<Box<str>> = BTreeSet::new();
    for t in &dprof.t_sel {
        let v2_key = format!("pubmed::tgt_dis_v2::{t}::{}", rprof.disease_id);
        let fallback_key = format!("pubmed::tgt_dis_pre2024::{t}::{}", rprof.disease_id);
        let arr_opt = match store.read_verified_json(&v2_key, false)? {
            Some(v) => Some(v),
            None => store.read_verified_json(&fallback_key, false)?,
        };
        let cnt = arr_opt
            .as_ref()
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if cnt > 0 {
            pm_linked.insert(t.as_ref().into());
            let t_moa_w = if dprof.moa_syms.contains(t.as_ref()) {
                1.0
            } else {
                0.50
            };
            let val = f64::min(1.0, count_to_f64(1 + cnt).ln() / 11.0_f64.ln())
                * (0.45 + 0.55 * dprof.inv_prom_norm)
                * t_moa_w;
            if val > best_pm_term {
                best_pm_term = val;
            }
        }
    }
    Ok((
        f64::min(1.0, f64::max(max_mend_hit, best_pm_term)),
        pm_linked,
    ))
}

fn compute_string_ppi_score(
    t: &str,
    is_moa: bool,
    fw: f64,
    rprof: &DiseaseProfile,
    ctx: &ScoringContext<'_>,
) -> f64 {
    let mut p_sc = 0.0_f64;
    for g in rprof.mend_scores.keys() {
        if t == g.as_ref() {
            return 1.0;
        }
        if let Some(&sc) = ctx
            .string_edges
            .get(t)
            .and_then(|nbrs| nbrs.get(g.as_ref()))
            && sc >= ctx.params.string_min_score
        {
            let edge_w = if is_moa {
                STRING_1HOP_MOA_WEIGHT * fw.clamp(0.0, 1.0)
            } else {
                STRING_1HOP_OFFTARGET_WEIGHT
            };
            p_sc = f64::max(p_sc, edge_w * sc);
        }
    }
    // Mutually exclusive branches (`is_moa` <= 0.80 * fw, `!is_moa` <= 0.50); never summed.
    let w_2hop = if is_moa {
        ctx.params.string_2hop_moa_weight * fw.clamp(0.0, 1.0)
    } else {
        ctx.params.string_2hop_offtarget_weight
    };
    if w_2hop <= 0.0 {
        return p_sc;
    }
    let Some(t_nbrs) = ctx.string_edges.get(t) else {
        return p_sc;
    };
    for (u, &e1) in t_nbrs {
        if e1 < ctx.params.string_2hop_min_score || u.as_ref() == t {
            continue;
        }
        let Some(u_nbrs) = ctx.string_edges.get(u.as_ref()) else {
            continue;
        };
        let deg_u = ctx
            .string_hi_deg
            .get(u.as_ref())
            .copied()
            .unwrap_or(1)
            .max(1);
        let hub_damp = clamp01(
            1.0 / (1.0 + count_to_f64(deg_u)).log2(),
            STRING_2HOP_MIN_HUB_DAMP,
            1.0,
        );
        for g in rprof.mend_scores.keys() {
            if g.as_ref() == u.as_ref() {
                continue;
            }
            if let Some(&e2) = u_nbrs.get(g.as_ref())
                && e2 >= ctx.params.string_2hop_min_score
            {
                p_sc = f64::max(p_sc, w_2hop * (e1 * e2) * hub_damp);
            }
        }
    }
    p_sc
}

fn compute_axis3_and_links(
    dprof: &DrugProfile,
    rprof: &DiseaseProfile,
    ctx: &ScoringContext<'_>,
) -> (f64, BTreeSet<Box<str>>, usize) {
    let empty_pw = BTreeMap::new();
    let rp = ctx
        .disease_pathways_up
        .get(rprof.disease_id.as_ref())
        .unwrap_or(&empty_pw);
    let mut best_a3 = 0.0_f64;
    let mut a3_linked: BTreeSet<Box<str>> = BTreeSet::new();
    let mut shared_pw_cnt = 0_usize;

    for t in &dprof.t_sel {
        let is_moa = dprof.moa_syms.contains(t.as_ref());
        let fw = if is_moa {
            dprof.moa_family_w.get(t.as_ref()).copied().unwrap_or(1.0)
        } else {
            0.55
        };
        let tpw = ctx.target_pathways_up.get(t.as_ref()).unwrap_or(&empty_pw);
        let shared: Vec<usize> = rp
            .iter()
            .filter_map(|(st, info)| {
                if info.total_entities <= ctx.params.reactome_max_entities
                    && tpw.contains_key(st.as_ref())
                {
                    Some(info.total_entities)
                } else {
                    None
                }
            })
            .collect();
        let mut r_sc = 0.0_f64;
        if !shared.is_empty() {
            shared_pw_cnt = shared_pw_cnt.max(shared.len());
            let denom = (ctx.params.reactome_total_pathways / 10.0).ln();
            let best_idf = if denom.is_finite() && denom > 0.0 {
                shared
                    .iter()
                    .map(|&ent| {
                        let ratio = ctx.params.reactome_total_pathways / count_to_f64(ent.max(1));
                        clamp01(ratio.ln() / denom, 0.10, 1.0)
                    })
                    .fold(0.0_f64, f64::max)
            } else {
                0.0
            };
            r_sc = (0.75 * best_idf
                + 0.25 * f64::min(1.0, count_to_f64(1 + shared.len()).ln() / 6.0_f64.ln()))
                * fw;
        }
        let p_sc = compute_string_ppi_score(t.as_ref(), is_moa, fw, rprof, ctx);
        let t_a3 = f64::max(r_sc, p_sc);
        if t_a3 > 0.0 {
            a3_linked.insert(t.as_ref().into());
            if t_a3 > best_a3 {
                best_a3 = t_a3;
            }
        }
    }
    (f64::min(1.0, best_a3), a3_linked, shared_pw_cnt)
}

pub fn score_pair(
    pair_id: &str,
    panel: &str,
    is_positive: bool,
    dprof: &DrugProfile,
    rprof: &DiseaseProfile,
    ctx: &ScoringContext<'_>,
) -> Result<PairScoreRecord, EurekaError> {
    let (axis1, pm_linked) = compute_axis1_and_pm(dprof, rprof, ctx.store)?;
    let (axis3, a3_linked, shared_pw_cnt) = compute_axis3_and_links(dprof, rprof, ctx);

    let mut linked: BTreeSet<Box<str>> = pm_linked;
    linked.extend(a3_linked);
    for t in &dprof.t_sel {
        if rprof.mend_scores.contains_key(t.as_ref()) {
            linked.insert(t.as_ref().into());
        }
    }
    let axis2 = if linked.is_empty() {
        0.0
    } else {
        linked
            .iter()
            .map(|t| {
                let pc_val = dprof.pc_eff.get(t.as_ref()).copied().unwrap_or(0.0);
                let is_moa = dprof.moa_syms.contains(t.as_ref());
                let pot = if pc_val >= 5.0 {
                    clamp01((pc_val - 5.0) / 4.0, 0.0, 1.0)
                } else if is_moa {
                    0.50
                } else {
                    0.0
                };
                let pot_moa = f64::min(1.0, pot + if is_moa && pc_val >= 5.0 { 0.25 } else { 0.0 });
                0.55 * pot_moa + 0.45 * dprof.inv_prom_norm
            })
            .fold(0.0_f64, f64::max)
    };
    let axis4 = dprof.base_feas
        * if axis1 > 0.0 || axis3 > 0.0 {
            1.0
        } else {
            0.25
        };

    let (w1, w2, w3, w4) = ctx.params.weights;
    let raw_score = w1 * axis1 + w2 * axis2 + w3 * axis3 + w4 * axis4;
    let n_active_axes = [axis1, axis2, axis3, axis4]
        .into_iter()
        .filter(|&a| a >= ctx.params.active_threshold)
        .count();
    let mult = if n_active_axes >= ctx.params.min_active_axes {
        1.0
    } else {
        ctx.params.under3_penalty
    };

    let max_undated = dprof
        .t_sel
        .iter()
        .filter_map(|t| rprof.undated_assoc_scores.get(t.as_ref()).copied())
        .fold(0.0_f64, f64::max);
    let known_bonus = if rprof
        .undated_known_drugs
        .contains_key(dprof.chembl_id.as_ref())
    {
        0.5
    } else {
        0.0
    };

    Ok(PairScoreRecord {
        pair_id: pair_id.into(),
        panel: panel.into(),
        drug_id: dprof.drug_id.as_ref().into(),
        disease_id: rprof.disease_id.as_ref().into(),
        is_positive,
        track1a_eligible: dprof.has_curated_human_protein_target
            && rprof.has_curated_mendelian_gene,
        axis1: round6(axis1),
        axis2: round6(axis2),
        axis3: round6(axis3),
        axis4: round6(axis4),
        n_active_axes,
        raw_score: round6(raw_score),
        final_score: round6(raw_score * mult),
        naive_unblinded_score: round6(f64::min(1.0, 0.5 * max_undated + 0.5 * axis3 + known_bonus)),
        p_perm: 1.0,
        q_bh_fdr: 1.0,
        p_empirical_decoy: 1.0,
        linked_targets: linked.into_iter().collect(),
        shared_pathway_count: shared_pw_cnt,
    })
}

/// Computes AUROC, AUPRC, Recall@5, Recall@10, and per-positive ranks deterministically.
#[must_use]
pub fn compute_metrics(records: &[PairScoreRecord], use_naive: bool) -> RankingMetrics {
    let mut ranked: Vec<&PairScoreRecord> = records.iter().collect();
    let score_of = |r: &PairScoreRecord| {
        if use_naive {
            r.naive_unblinded_score
        } else {
            r.final_score
        }
    };
    ranked.sort_by(|a, b| {
        score_of(b)
            .total_cmp(&score_of(a))
            .then_with(|| b.pair_id.cmp(&a.pair_id))
    });

    let positives: Vec<&PairScoreRecord> =
        ranked.iter().copied().filter(|r| r.is_positive).collect();
    let negatives: Vec<&PairScoreRecord> =
        ranked.iter().copied().filter(|r| !r.is_positive).collect();
    let pos_total = positives.len();
    let neg_total = negatives.len();

    let mut wins = 0.0_f64;
    for p in &positives {
        let ps = score_of(p);
        for n in &negatives {
            let ns = score_of(n);
            if ps > ns {
                wins += 1.0;
            } else if (ps - ns).abs() <= f64::EPSILON {
                wins += 0.5;
            }
        }
    }
    let auroc = if pos_total > 0 && neg_total > 0 {
        wins / count_to_f64(pos_total * neg_total)
    } else {
        0.0
    };

    let mut tp = 0_usize;
    let mut ap_sum = 0.0_f64;
    let mut pos_ranks = BTreeMap::new();
    for (idx, r) in ranked.iter().enumerate() {
        let rank = idx + 1;
        if r.is_positive {
            tp += 1;
            ap_sum += count_to_f64(tp) / count_to_f64(rank);
            pos_ranks.insert(r.pair_id.as_ref().into(), rank);
        }
    }
    let auprc = if pos_total > 0 {
        ap_sum / count_to_f64(pos_total)
    } else {
        0.0
    };
    let rec5 = if pos_total > 0 {
        count_to_f64(ranked.iter().take(5).filter(|r| r.is_positive).count())
            / count_to_f64(pos_total)
    } else {
        0.0
    };
    let rec10 = if pos_total > 0 {
        count_to_f64(ranked.iter().take(10).filter(|r| r.is_positive).count())
            / count_to_f64(pos_total)
    } else {
        0.0
    };

    RankingMetrics {
        total_pairs: records.len(),
        positives: pos_total,
        decoys: neg_total,
        auroc: round4(auroc),
        auprc: round4(auprc),
        recall_at_5: round4(rec5),
        recall_at_10: round4(rec10),
        positive_ranks: pos_ranks,
    }
}
