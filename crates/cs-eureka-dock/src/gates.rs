//! Track 2 Calibration Protocol Schema & Gate Evaluator (`T2-1`..`T2-4`, Fail-Closed).

use std::collections::{BTreeMap, BTreeSet};

use cs_eureka_core::gate0_biosecurity::ensure_finite_f64;
use cs_eureka_core::gate3_stats::coupled_null::SplitMix64;
use cs_eureka_core::gate3_stats::scorer::round4;
use cs_eureka_core::schema::{EurekaError, count_to_f64, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::policy::check_pdb_allowed;

/// Gate T2-1 maximum allowed heavy-atom co-crystal redocking RMSD (`2.0 A`).
pub const MAX_REDOCK_RMSD_ANGSTROM: f64 = 2.0;
/// Gate T2-2 minimum matched decoys required per target (`>= 20`).
pub const MIN_MATCHED_DECOYS_PER_TARGET: usize = 20;
/// Gate T2-2 maximum decoy Morgan Tanimoto similarity vs known actives (`< 0.35`).
pub const MAX_DECOY_TANIMOTO: f64 = 0.35;
/// Gate T2-2 minimum target & combined structural `AUROC` (`>= 0.75`).
pub const MIN_ENRICHMENT_AUROC: f64 = 0.75;
/// Gate T2-3 maximum pre-reactive `Cys491.SG..acrylamide_C_beta` distance (`<= 4.0 A`).
pub const MAX_PREREACTIVE_CYS_DIST_ANGSTROM: f64 = 4.0;
/// Gate T2-3 maximum `binimetinib` cofactor-coordination distance (`min(d_ANP, d_MG) <= 3.5 A`).
pub const MAX_MG_COORD_DIST_ANGSTROM: f64 = 3.5;
/// Deterministic label-permutation count for Gate T2-2 `p_perm`.
pub const DECOY_PERM_ITERS: usize = 10_000;

/// Co-crystal redocking control entry in the pre-registered Track 2 protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoCrystalControlSpec {
    pub control_id: Box<str>,
    pub target_family: Box<str>,
    pub pdb_id: Box<str>,
    pub ligand_id: Box<str>,
    pub ligand_ccd: Box<str>,
    pub formal_charge: i32,
    pub require_cofactor_retention: bool,
    #[serde(default)]
    pub required_cofactors: Vec<Box<str>>,
    pub is_covalent: bool,
}

/// Decoy or active entry pre-registered before docking (`T2-2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreRegisteredCompoundSpec {
    pub compound_id: Box<str>,
    pub target_family: Box<str>,
    pub role: Box<str>,
    pub formal_charge: i32,
    pub max_tanimoto_to_actives: f64,
    pub no_activity_le_10um: bool,
    pub smiles: Box<str>,
}

/// Target decoy panel specification (`T2-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyPanelSpec {
    pub target_family: Box<str>,
    pub receptor_pdb_id: Box<str>,
    pub expected_formal_charge: i32,
    pub min_decoys: usize,
}

/// Covalent & cofactor control expectation (`T2-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CovalentCofactorSpec {
    pub check_id: Box<str>,
    pub kind: Box<str>,
    pub pdb_id: Box<str>,
    pub ligand_id: Box<str>,
}

/// Selectivity counter-screen expectation (`T2-4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectivityPanelSpec {
    pub ligand_id: Box<str>,
    pub on_target_pdb: Box<str>,
    pub counter_pdbs: Vec<Box<str>>,
}

/// Pre-registered Track 2 calibration protocol (`p4_track2_cal_v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Track2ProtocolV1 {
    pub schema: Box<str>,
    pub track: Box<str>,
    pub t_cut: Box<str>,
    pub t_cut_year: i32,
    pub autodock_gpu_commit: Box<str>,
    pub co_crystal_controls: Vec<CoCrystalControlSpec>,
    pub decoy_panels: Vec<DecoyPanelSpec>,
    pub compounds: Vec<PreRegisteredCompoundSpec>,
    pub covalent_cofactor_checks: Vec<CovalentCofactorSpec>,
    pub selectivity_panel: SelectivityPanelSpec,
}

/// Observed docking outcome for a single pre-registered control or compound.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockingOutcomeRecord {
    pub record_id: Box<str>,
    pub pdb_id: Box<str>,
    pub target_family: Box<str>,
    pub compound_id: Box<str>,
    pub best_binding_energy_kcal: f64,
    #[serde(default)]
    pub heavy_atom_rmsd_angstrom: Option<f64>,
    #[serde(default)]
    pub cofactors_retained: bool,
    #[serde(default)]
    pub mg_coord_dist_angstrom: Option<f64>,
    #[serde(default)]
    pub anp_coord_dist_angstrom: Option<f64>,
    #[serde(default)]
    pub covalent_sg_dist_angstrom: Option<f64>,
    #[serde(default)]
    pub dlg_sha256: Option<Box<str>>,
}

/// Input bundle passed to `evaluate_track2_gates`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Track2EvaluationInput {
    pub schema: Box<str>,
    pub outcomes: Vec<DockingOutcomeRecord>,
}

/// Gate T2-1 per-control verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlGateVerdict {
    pub control_id: Box<str>,
    pub pdb_id: Box<str>,
    pub ligand_id: Box<str>,
    pub best_binding_energy_kcal: f64,
    pub rmsd_angstrom: f64,
    pub cofactors_ok: bool,
    pub passed: bool,
}

/// Gate T2-2 enrichment metrics for one target panel or combined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrichmentMetrics {
    pub target_family: Box<str>,
    pub active_count: usize,
    pub decoy_count: usize,
    pub auroc: f64,
    pub ef5_pct: f64,
    pub ef10_pct: f64,
    pub p_perm: f64,
    pub passed: bool,
}

/// Gate T2-3 per-check verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CovalentCofactorVerdict {
    pub check_id: Box<str>,
    pub pdb_id: Box<str>,
    pub measured_dist_angstrom: f64,
    pub cofactors_ok: bool,
    pub passed: bool,
}

/// Gate T2-4 selectivity verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectivityVerdict {
    pub ligand_id: Box<str>,
    pub on_target_pdb: Box<str>,
    pub on_target_kcal: f64,
    pub counter_scores_kcal: BTreeMap<Box<str>, f64>,
    pub passed: bool,
}

/// Complete sealed Track 2 Calibration Certificate (`T2-1`..`T2-4`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Track2CalibrationCert {
    pub schema: Box<str>,
    pub protocol_sha256: Box<str>,
    pub results_sha256: Box<str>,
    pub cert_sha256: Box<str>,
    pub gate_checks: BTreeMap<Box<str>, bool>,
    pub all_passed: bool,
    pub verdict: Box<str>,
    pub t2_1_controls: Vec<ControlGateVerdict>,
    pub t2_2_panels: Vec<EnrichmentMetrics>,
    pub t2_2_combined: EnrichmentMetrics,
    pub t2_3_checks: Vec<CovalentCofactorVerdict>,
    pub t2_4_selectivity: SelectivityVerdict,
}

impl Track2CalibrationCert {
    /// Returns whether a named gate (`T2-1`..`T2-4`) passed.
    #[must_use]
    pub fn gate_passed(&self, gate_id: &str) -> bool {
        self.gate_checks.get(gate_id).copied().unwrap_or(false)
    }
}

fn compute_auroc(actives: &[f64], decoys: &[f64]) -> f64 {
    if actives.is_empty() || decoys.is_empty() {
        return 0.0;
    }
    let mut wins = 0.0_f64;
    for &act in actives {
        for &dec in decoys {
            if act < dec {
                wins += 1.0;
            } else if (act - dec).abs() <= 1e-12 {
                wins += 0.5;
            }
        }
    }
    wins / count_to_f64(actives.len().saturating_mul(decoys.len()))
}

fn compute_ef(actives: &[f64], decoys: &[f64], frac: f64) -> f64 {
    let n_total = actives.len().saturating_add(decoys.len());
    if actives.is_empty() || n_total == 0 {
        return 0.0;
    }
    let mut combined: Vec<(f64, bool)> = Vec::with_capacity(n_total);
    for &act in actives {
        combined.push((act, true));
    }
    for &dec in decoys {
        combined.push((dec, false));
    }
    // Conservative tie-breaker: sort decoys (false) ahead of actives (true) on identical scores.
    combined.sort_by(|lhs, rhs| lhs.0.total_cmp(&rhs.0).then_with(|| lhs.1.cmp(&rhs.1)));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let top_k = ((count_to_f64(n_total) * frac).ceil() as usize).clamp(1, n_total);
    let hits = combined.iter().take(top_k).filter(|entry| entry.1).count();
    let expected = count_to_f64(actives.len()) * (count_to_f64(top_k) / count_to_f64(n_total));
    if expected <= 0.0 {
        0.0
    } else {
        round4(count_to_f64(hits) / expected)
    }
}

fn compute_perm_p(actives: &[f64], decoys: &[f64], observed_auroc: f64, seed: u64) -> f64 {
    if actives.is_empty() || decoys.is_empty() {
        return 1.0;
    }
    let mut pool: Vec<f64> = Vec::with_capacity(actives.len().saturating_add(decoys.len()));
    pool.extend_from_slice(actives);
    pool.extend_from_slice(decoys);
    let n_act = actives.len();
    let total_len = pool.len();
    let mut rng = SplitMix64::new(seed);
    let mut ge_count: usize = 0;
    for _ in 0..DECOY_PERM_ITERS {
        for idx in (1..total_len).rev() {
            let swap_idx = rng.index(idx + 1);
            pool.swap(idx, swap_idx);
        }
        let auc = compute_auroc(&pool[..n_act], &pool[n_act..]);
        if auc >= observed_auroc - 1e-12 {
            ge_count = ge_count.saturating_add(1);
        }
    }
    round4(count_to_f64(ge_count.saturating_add(1)) / count_to_f64(DECOY_PERM_ITERS + 1))
}

/// Validates protocol invariants (`C491A` blocked, decoy similarity `< 0.35`, `>= 20` decoys).
pub fn validate_protocol_integrity(proto: &Track2ProtocolV1) -> Result<(), EurekaError> {
    if proto.co_crystal_controls.is_empty() || proto.decoy_panels.is_empty() {
        return Err(EurekaError::MalformedPayload(
            "Track 2 protocol missing co_crystal_controls or decoy_panels".into(),
        ));
    }
    for ctrl in &proto.co_crystal_controls {
        let _ = check_pdb_allowed(&ctrl.pdb_id)?;
    }
    for panel in &proto.decoy_panels {
        let _ = check_pdb_allowed(&panel.receptor_pdb_id)?;
        if panel.min_decoys < MIN_MATCHED_DECOYS_PER_TARGET {
            return Err(EurekaError::GateBlocked(
                format!(
                    "panel `{}` min_decoys={} < required {MIN_MATCHED_DECOYS_PER_TARGET}",
                    panel.target_family, panel.min_decoys
                )
                .into_boxed_str(),
            ));
        }
    }
    for chk in &proto.covalent_cofactor_checks {
        let _ = check_pdb_allowed(&chk.pdb_id)?;
    }
    let _ = check_pdb_allowed(&proto.selectivity_panel.on_target_pdb)?;
    for pdb in &proto.selectivity_panel.counter_pdbs {
        let _ = check_pdb_allowed(pdb)?;
    }
    for comp in &proto.compounds {
        let _ = ensure_finite_f64(comp.max_tanimoto_to_actives, "max_tanimoto_to_actives")?;
        match comp.role.as_ref() {
            "active" => {}
            "decoy" => {
                if comp.max_tanimoto_to_actives >= MAX_DECOY_TANIMOTO {
                    return Err(EurekaError::GateBlocked(
                        format!(
                            "decoy `{}` Tanimoto {:.3} >= {MAX_DECOY_TANIMOTO}",
                            comp.compound_id, comp.max_tanimoto_to_actives
                        )
                        .into_boxed_str(),
                    ));
                }
                if !comp.no_activity_le_10um {
                    return Err(EurekaError::GateBlocked(
                        format!(
                            "decoy `{}` violates 0 activity <= 10 uM requirement",
                            comp.compound_id
                        )
                        .into_boxed_str(),
                    ));
                }
            }
            other => {
                return Err(EurekaError::MalformedPayload(
                    format!(
                        "compound `{}` has unknown role `{other}`; expected `active` or `decoy`",
                        comp.compound_id
                    )
                    .into_boxed_str(),
                ));
            }
        }
    }
    Ok(())
}

type OutcomeMap<'a> = BTreeMap<(Box<str>, Box<str>), &'a DockingOutcomeRecord>;

fn ensure_non_negative_finite(value: f64, field: &str) -> Result<f64, EurekaError> {
    let val = ensure_finite_f64(value, field)?;
    if val < 0.0 {
        return Err(EurekaError::MalformedPayload(
            format!("negative distance/rmsd in `{field}`").into_boxed_str(),
        ));
    }
    Ok(val)
}

fn index_outcomes(input: &Track2EvaluationInput) -> Result<OutcomeMap<'_>, EurekaError> {
    let mut by_key = BTreeMap::new();
    for out in &input.outcomes {
        let norm_pdb = check_pdb_allowed(&out.pdb_id)?;
        let _ = ensure_finite_f64(out.best_binding_energy_kcal, "best_binding_energy_kcal")?;
        if let Some(rmsd) = out.heavy_atom_rmsd_angstrom {
            let _ = ensure_non_negative_finite(rmsd, "heavy_atom_rmsd_angstrom")?;
        }
        if let Some(dist) = out.mg_coord_dist_angstrom {
            let _ = ensure_non_negative_finite(dist, "mg_coord_dist_angstrom")?;
        }
        if let Some(dist) = out.anp_coord_dist_angstrom {
            let _ = ensure_non_negative_finite(dist, "anp_coord_dist_angstrom")?;
        }
        if let Some(dist) = out.covalent_sg_dist_angstrom {
            let _ = ensure_non_negative_finite(dist, "covalent_sg_dist_angstrom")?;
        }
        if by_key
            .insert((norm_pdb.clone(), out.compound_id.clone()), out)
            .is_some()
        {
            return Err(EurekaError::MalformedPayload(
                format!(
                    "duplicate docking outcome for ({norm_pdb}, `{}`)",
                    out.compound_id
                )
                .into_boxed_str(),
            ));
        }
    }
    Ok(by_key)
}

fn eval_t2_1(
    controls: &[CoCrystalControlSpec],
    by_key: &OutcomeMap<'_>,
) -> Result<(Vec<ControlGateVerdict>, bool), EurekaError> {
    let mut verdicts = Vec::with_capacity(controls.len());
    let mut all_pass = true;
    for ctrl in controls {
        let norm_pdb = check_pdb_allowed(&ctrl.pdb_id)?;
        let rec = by_key.get(&(norm_pdb.clone(), ctrl.ligand_id.clone()));
        let (kcal, rmsd, cofactors_ok) = rec.map_or((99.0, 99.0, false), |row| {
            let rmsd_val = row.heavy_atom_rmsd_angstrom.unwrap_or(99.0);
            let cof_ok = !ctrl.require_cofactor_retention || row.cofactors_retained;
            (row.best_binding_energy_kcal, rmsd_val, cof_ok)
        });
        let passed = rec.is_some() && rmsd <= MAX_REDOCK_RMSD_ANGSTROM && cofactors_ok;
        if !passed {
            all_pass = false;
        }
        verdicts.push(ControlGateVerdict {
            control_id: ctrl.control_id.clone(),
            pdb_id: norm_pdb,
            ligand_id: ctrl.ligand_id.clone(),
            best_binding_energy_kcal: kcal,
            rmsd_angstrom: round4(rmsd),
            cofactors_ok,
            passed,
        });
    }
    Ok((verdicts, all_pass))
}

fn eval_t2_2(
    panels: &[DecoyPanelSpec],
    compounds: &[PreRegisteredCompoundSpec],
    by_key: &OutcomeMap<'_>,
) -> Result<(Vec<EnrichmentMetrics>, EnrichmentMetrics, bool), EurekaError> {
    let mut comp_by_family: BTreeMap<&str, Vec<&PreRegisteredCompoundSpec>> = BTreeMap::new();
    for comp in compounds {
        comp_by_family
            .entry(comp.target_family.as_ref())
            .or_default()
            .push(comp);
    }
    let mut all_actives = Vec::new();
    let mut all_decoys = Vec::new();
    let mut panel_metrics = Vec::with_capacity(panels.len());
    let mut all_pass = true;

    for (idx, panel) in panels.iter().enumerate() {
        let rec_pdb = check_pdb_allowed(&panel.receptor_pdb_id)?;
        let mut acts = Vec::new();
        let mut decs = Vec::new();
        let mut charge_ok = true;
        let mut missing_count: usize = 0;
        for comp in comp_by_family
            .get(panel.target_family.as_ref())
            .into_iter()
            .flatten()
        {
            let Some(out) = by_key.get(&(rec_pdb.clone(), comp.compound_id.clone())) else {
                missing_count = missing_count.saturating_add(1);
                continue;
            };
            if comp.formal_charge != panel.expected_formal_charge {
                charge_ok = false;
            }
            if comp.role.as_ref() == "active" {
                acts.push(out.best_binding_energy_kcal);
            } else if comp.role.as_ref() == "decoy" {
                decs.push(out.best_binding_energy_kcal);
            }
        }
        let raw_auroc = compute_auroc(&acts, &decs);
        let auroc = round4(raw_auroc);
        let ef5_pct = compute_ef(&acts, &decs, 0.05);
        let ef10_pct = compute_ef(&acts, &decs, 0.10);
        let p_perm = compute_perm_p(
            &acts,
            &decs,
            raw_auroc,
            0x5EED_0000_0000_0000_u64 + idx as u64,
        );
        let required_decoys = panel.min_decoys.max(MIN_MATCHED_DECOYS_PER_TARGET);
        let passed = charge_ok
            && missing_count == 0
            && decs.len() >= required_decoys
            && !acts.is_empty()
            && raw_auroc >= MIN_ENRICHMENT_AUROC;
        if !passed {
            all_pass = false;
        }
        all_actives.extend_from_slice(&acts);
        all_decoys.extend_from_slice(&decs);
        panel_metrics.push(EnrichmentMetrics {
            target_family: panel.target_family.clone(),
            active_count: acts.len(),
            decoy_count: decs.len(),
            auroc,
            ef5_pct,
            ef10_pct,
            p_perm,
            passed,
        });
    }

    let raw_comb_auroc = compute_auroc(&all_actives, &all_decoys);
    let comb_auroc = round4(raw_comb_auroc);
    let comb_ef5 = compute_ef(&all_actives, &all_decoys, 0.05);
    let comb_ef10 = compute_ef(&all_actives, &all_decoys, 0.10);
    let comb_p = compute_perm_p(
        &all_actives,
        &all_decoys,
        raw_comb_auroc,
        0x5EED_CAFE_BABE_0001,
    );
    let comb_passed =
        !all_actives.is_empty() && !all_decoys.is_empty() && raw_comb_auroc >= MIN_ENRICHMENT_AUROC;
    if !comb_passed {
        all_pass = false;
    }
    let combined = EnrichmentMetrics {
        target_family: "COMBINED".into(),
        active_count: all_actives.len(),
        decoy_count: all_decoys.len(),
        auroc: comb_auroc,
        ef5_pct: comb_ef5,
        ef10_pct: comb_ef10,
        p_perm: comb_p,
        passed: comb_passed,
    };
    Ok((panel_metrics, combined, all_pass))
}

fn eval_t2_3(
    checks: &[CovalentCofactorSpec],
    by_key: &OutcomeMap<'_>,
) -> Result<(Vec<CovalentCofactorVerdict>, bool), EurekaError> {
    let mut verdicts = Vec::with_capacity(checks.len());
    let mut all_pass = !checks.is_empty();
    for chk in checks {
        let norm_pdb = check_pdb_allowed(&chk.pdb_id)?;
        let out_opt = by_key.get(&(norm_pdb.clone(), chk.ligand_id.clone()));
        let (dist, cof_ok, passed) = match (chk.kind.as_ref(), out_opt) {
            ("covalent_sg_adduct" | "prereactive_sg_distance", Some(row)) => {
                let d = row.covalent_sg_dist_angstrom.unwrap_or(99.0);
                let rmsd_ok = row
                    .heavy_atom_rmsd_angstrom
                    .is_none_or(|val| val <= MAX_REDOCK_RMSD_ANGSTROM);
                (d, true, d <= MAX_PREREACTIVE_CYS_DIST_ANGSTROM && rmsd_ok)
            }
            ("mg_anp_coordination", Some(row)) => {
                let d = match (row.anp_coord_dist_angstrom, row.mg_coord_dist_angstrom) {
                    (Some(d_anp), Some(d_mg)) => d_anp.min(d_mg),
                    (Some(d_anp), None) => d_anp,
                    (None, Some(d_mg)) => d_mg,
                    (None, None) => 99.0,
                };
                let rmsd_ok = row
                    .heavy_atom_rmsd_angstrom
                    .is_none_or(|val| val <= MAX_REDOCK_RMSD_ANGSTROM);
                (
                    d,
                    row.cofactors_retained,
                    row.cofactors_retained && rmsd_ok && d <= MAX_MG_COORD_DIST_ANGSTROM,
                )
            }
            _ => (99.0, false, false),
        };
        if !passed {
            all_pass = false;
        }
        verdicts.push(CovalentCofactorVerdict {
            check_id: chk.check_id.clone(),
            pdb_id: norm_pdb,
            measured_dist_angstrom: round4(dist),
            cofactors_ok: cof_ok,
            passed,
        });
    }
    Ok((verdicts, all_pass))
}

fn eval_t2_4(
    sel: &SelectivityPanelSpec,
    by_key: &OutcomeMap<'_>,
) -> Result<(SelectivityVerdict, bool), EurekaError> {
    let on_pdb = check_pdb_allowed(&sel.on_target_pdb)?;
    let on_out = by_key.get(&(on_pdb.clone(), sel.ligand_id.clone()));
    let on_kcal = on_out.map_or(99.0, |row| row.best_binding_energy_kcal);
    let on_rmsd_ok = on_out.is_some_and(|row| {
        row.heavy_atom_rmsd_angstrom
            .is_some_and(|val| val <= MAX_REDOCK_RMSD_ANGSTROM)
    });
    let mut counter_scores = BTreeMap::new();
    let mut sel_ok = on_out.is_some() && on_rmsd_ok && !sel.counter_pdbs.is_empty();
    let counter_set: BTreeSet<Box<str>> = sel
        .counter_pdbs
        .iter()
        .map(|pdb| check_pdb_allowed(pdb))
        .collect::<Result<_, _>>()?;
    for cpdb in counter_set {
        let c_kcal = by_key
            .get(&(cpdb.clone(), sel.ligand_id.clone()))
            .map_or(-999.0, |row| row.best_binding_energy_kcal);
        if on_kcal >= c_kcal {
            sel_ok = false;
        }
        counter_scores.insert(cpdb, c_kcal);
    }
    Ok((
        SelectivityVerdict {
            ligand_id: sel.ligand_id.clone(),
            on_target_pdb: on_pdb,
            on_target_kcal: on_kcal,
            counter_scores_kcal: counter_scores,
            passed: sel_ok,
        },
        sel_ok,
    ))
}

/// Evaluates all 4 Track 2 Calibration Gates (`T2-1`..`T2-4`) deterministically and fail-closed.
pub fn evaluate_track2_gates(
    proto: &Track2ProtocolV1,
    proto_bytes: &[u8],
    input: &Track2EvaluationInput,
) -> Result<Track2CalibrationCert, EurekaError> {
    validate_protocol_integrity(proto)?;
    let protocol_sha256 = sha256_hex(proto_bytes);
    let by_key = index_outcomes(input)?;

    let (t2_1_controls, gate_t2_1_pass) = eval_t2_1(&proto.co_crystal_controls, &by_key)?;
    let (t2_2_panels, t2_2_combined, gate_t2_2_pass) =
        eval_t2_2(&proto.decoy_panels, &proto.compounds, &by_key)?;
    let (t2_3_checks, gate_t2_3_pass) = eval_t2_3(&proto.covalent_cofactor_checks, &by_key)?;
    let (t2_4_selectivity, gate_t2_4_pass) = eval_t2_4(&proto.selectivity_panel, &by_key)?;

    let all_passed = gate_t2_1_pass && gate_t2_2_pass && gate_t2_3_pass && gate_t2_4_pass;
    let verdict: Box<str> = if all_passed {
        "PASS".into()
    } else {
        "NEEDS_RECALIBRATION".into()
    };

    let results_payload = serde_json::to_vec(&(
        &t2_1_controls,
        &t2_2_panels,
        &t2_2_combined,
        &t2_3_checks,
        &t2_4_selectivity,
    ))
    .map_err(|err| {
        EurekaError::MalformedPayload(format!("results serialize error: {err}").into_boxed_str())
    })?;
    let results_sha256 = sha256_hex(&results_payload);
    let mut gate_checks = BTreeMap::new();
    gate_checks.insert("T2-1".into(), gate_t2_1_pass);
    gate_checks.insert("T2-2".into(), gate_t2_2_pass);
    gate_checks.insert("T2-3".into(), gate_t2_3_pass);
    gate_checks.insert("T2-4".into(), gate_t2_4_pass);

    let mut cert = Track2CalibrationCert {
        schema: "cs-eureka-dock/track2-calibration-cert/v1".into(),
        protocol_sha256,
        results_sha256,
        cert_sha256: "".into(),
        gate_checks,
        all_passed,
        verdict,
        t2_1_controls,
        t2_2_panels,
        t2_2_combined,
        t2_3_checks,
        t2_4_selectivity,
    };
    let cert_bytes = serde_json::to_vec(&cert).map_err(|err| {
        EurekaError::MalformedPayload(format!("cert serialize error: {err}").into_boxed_str())
    })?;
    cert.cert_sha256 = sha256_hex(&cert_bytes);
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_t2_2_rejects_raw_auroc_below_threshold_even_when_rounded_is_075() {
        let mut compounds = vec![PreRegisteredCompoundSpec {
            compound_id: "act_0".into(),
            target_family: "MAP2K1".into(),
            role: "active".into(),
            formal_charge: 0,
            max_tanimoto_to_actives: 1.0,
            no_activity_le_10um: false,
            smiles: "CC".into(),
        }];
        let mut outcomes = vec![DockingOutcomeRecord {
            record_id: "act_0".into(),
            pdb_id: "7M0U".into(),
            target_family: "MAP2K1".into(),
            compound_id: "act_0".into(),
            best_binding_energy_kcal: -10.0,
            heavy_atom_rmsd_angstrom: None,
            cofactors_retained: true,
            mg_coord_dist_angstrom: None,
            anp_coord_dist_angstrom: None,
            covalent_sg_dist_angstrom: None,
            dlg_sha256: None,
        }];
        // 3752 / 5003 = 0.74995002998... -> round4 gives 0.75, raw_auroc < 0.75.
        for idx in 0..5003 {
            let id: Box<str> = format!("dec_{idx}").into_boxed_str();
            let kcal = if idx < 3752 { -9.0 } else { -11.0 };
            compounds.push(PreRegisteredCompoundSpec {
                compound_id: id.clone(),
                target_family: "MAP2K1".into(),
                role: "decoy".into(),
                formal_charge: 0,
                max_tanimoto_to_actives: 0.1,
                no_activity_le_10um: true,
                smiles: "CCC".into(),
            });
            outcomes.push(DockingOutcomeRecord {
                record_id: id.clone(),
                pdb_id: "7M0U".into(),
                target_family: "MAP2K1".into(),
                compound_id: id,
                best_binding_energy_kcal: kcal,
                heavy_atom_rmsd_angstrom: None,
                cofactors_retained: true,
                mg_coord_dist_angstrom: None,
                anp_coord_dist_angstrom: None,
                covalent_sg_dist_angstrom: None,
                dlg_sha256: None,
            });
        }
        let panels = vec![DecoyPanelSpec {
            target_family: "MAP2K1".into(),
            receptor_pdb_id: "7M0U".into(),
            expected_formal_charge: 0,
            min_decoys: 20,
        }];
        let input = Track2EvaluationInput {
            schema: "cs-eureka-dock/outcomes/v1".into(),
            outcomes,
        };
        let by_key_res = index_outcomes(&input);
        assert!(by_key_res.is_ok());
        if let Ok(by_key) = by_key_res {
            let res = eval_t2_2(&panels, &compounds, &by_key);
            assert!(res.is_ok());
            if let Ok((panel_metrics, combined, all_pass)) = res {
                assert!((panel_metrics[0].auroc - 0.75).abs() < 1e-12);
                assert!(!panel_metrics[0].passed);
                assert!(!combined.passed);
                assert!(!all_pass);
            }
        }
    }
}
