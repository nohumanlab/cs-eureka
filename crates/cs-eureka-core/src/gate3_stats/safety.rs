//! Shared pre-`T_cut` drug safety & route feasibility extractor (`openFDA` + `ChEMBL` + `OpenTargets`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate1_snapshot::{
    SnapshotStore, extract_openfda_single_ingredient_safety, has_ot_black_box_warning,
};
use crate::gate3_stats::profile::{DrugSpec, RouteFeasibility, json_as_f64, json_as_i32};
use crate::schema::{EurekaError, is_year_upper_bound_pre_tcut, redact_error_text};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrugSafetySummary {
    pub drug_id: Box<str>,
    pub chembl_id: Box<str>,
    pub pre_tcut_fda: bool,
    pub route_feasibility: RouteFeasibility,
    pub black_box_warning: bool,
    pub single_ingredient_openfda_labels: usize,
    pub warnings: Vec<Box<str>>,
}

#[must_use]
pub fn is_pre_tcut_fda_approved(mol: &Value, t_cut_date_prefix: &str) -> bool {
    let first_app = mol.get("first_approval").and_then(json_as_i32);
    let max_phase = mol.get("max_phase").and_then(json_as_f64).unwrap_or(0.0);
    first_app.is_some_and(|y| is_year_upper_bound_pre_tcut(y, t_cut_date_prefix))
        && max_phase >= 4.0
}

fn collect_chembl_warning_notes(warn: &Value, notes: &mut BTreeSet<Box<str>>) -> bool {
    let mut has_boxed = false;
    let Some(arr) = warn.get("drug_warnings").and_then(Value::as_array) else {
        return false;
    };
    for w in arr {
        let wt = w
            .get("warning_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let wc = w
            .get("warning_class")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(wt_s) = wt
            && wt_s.to_ascii_lowercase().contains("black box")
        {
            has_boxed = true;
        }
        match (wt, wc) {
            (Some(t), Some(c)) => {
                notes.insert(redact_error_text(&format!("ChEMBL {t}: {c}")));
            }
            (Some(t), None) => {
                notes.insert(redact_error_text(&format!("ChEMBL {t}")));
            }
            (None, Some(c)) => {
                notes.insert(redact_error_text(&format!("ChEMBL warning: {c}")));
            }
            (None, None) => {}
        }
    }
    has_boxed
}

fn collect_ot_warning_notes(ot_dr: &Value, notes: &mut BTreeSet<Box<str>>) {
    let Some(warnings) = ot_dr
        .get("drug")
        .and_then(|d| d.get("drugWarnings"))
        .and_then(Value::as_array)
    else {
        return;
    };
    for w in warnings {
        let wt = w
            .get("warningType")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tc = w
            .get("toxicityClass")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (wt, tc) {
            (Some(t), Some(c)) => {
                notes.insert(redact_error_text(&format!("OpenTargets {t}: {c}")));
            }
            (Some(t), None) => {
                notes.insert(redact_error_text(&format!("OpenTargets {t}")));
            }
            _ => {}
        }
    }
}

/// Extracts single-ingredient openFDA route/boxed-warning + `ChEMBL` + `OpenTargets` safety warnings.
pub fn resolve_drug_safety_summary(
    dr: &DrugSpec,
    store: &SnapshotStore,
    pre_tcut_fda: bool,
) -> Result<DrugSafetySummary, EurekaError> {
    let cid = dr.chembl_id.as_ref();
    let warn = store
        .read_verified_json(&format!("chembl::warning::{cid}"), true)?
        .unwrap_or(Value::Null);
    let mut fda = store
        .read_verified_json(&format!("openfda::label::{}", dr.drug_id), true)?
        .unwrap_or(Value::Null);
    if fda
        .get("results")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
        && let Some(v2_fda) =
            store.read_verified_json(&format!("openfda::label_v2::{}", dr.drug_id), false)?
    {
        fda = v2_fda;
    }
    let ot_dr = store
        .read_verified_json(&format!("opentargets::drug::{cid}"), true)?
        .unwrap_or(Value::Null);

    let (routes, has_boxed_fda, single_cnt) = extract_openfda_single_ingredient_safety(&fda);
    let mut notes = BTreeSet::new();
    let has_boxed_chembl = collect_chembl_warning_notes(&warn, &mut notes);
    collect_ot_warning_notes(&ot_dr, &mut notes);
    let has_boxed_ot = has_ot_black_box_warning(&ot_dr);
    if has_boxed_fda {
        notes.insert("openFDA single-ingredient Black Box Warning".into());
    }
    let black_box_warning = has_boxed_fda || has_boxed_chembl || has_boxed_ot;
    let route_feasibility = if routes.is_empty() {
        if pre_tcut_fda {
            RouteFeasibility::Systemic
        } else {
            RouteFeasibility::None
        }
    } else if routes.iter().any(|r| r.as_ref() != "TOPICAL") {
        RouteFeasibility::Systemic
    } else {
        RouteFeasibility::TopicalOnly
    };
    if route_feasibility == RouteFeasibility::TopicalOnly {
        notes.insert("Topical-only route in openFDA single-ingredient labels".into());
    }
    if !pre_tcut_fda {
        notes.insert("No pre-T_cut FDA approval (investigational or unapproved)".into());
    }

    Ok(DrugSafetySummary {
        drug_id: dr.drug_id.as_ref().into(),
        chembl_id: dr.chembl_id.as_ref().into(),
        pre_tcut_fda,
        route_feasibility,
        black_box_warning,
        single_ingredient_openfda_labels: single_cnt,
        warnings: notes.into_iter().collect(),
    })
}
