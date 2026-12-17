//! Pure-Rust pre-`T_cut` drug profile extraction (`Gate 3`, `ChEMBL` + `openFDA` + `OpenTargets`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate1_snapshot::{SnapshotStore, canonical_chembl_parent};
use crate::gate3_stats::safety::{is_pre_tcut_fda_approved, resolve_drug_safety_summary};
use crate::gate3_stats::scorer::validate_min_protein_family_pchembl;
use crate::gate3_stats::types::{
    DEFAULT_MAX_PROTEIN_FAMILY_SUBUNITS, DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL,
    MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT,
};
use crate::schema::{EurekaError, count_to_f64, is_year_upper_bound_pre_tcut};

/// Policy governing curated human `PROTEIN FAMILY` `MoA` admission.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProteinFamilyPolicy {
    pub max_subunits: usize,
    pub min_pchembl: f64,
}

impl Default for ProteinFamilyPolicy {
    fn default() -> Self {
        Self {
            max_subunits: DEFAULT_MAX_PROTEIN_FAMILY_SUBUNITS,
            min_pchembl: DEFAULT_MIN_PROTEIN_FAMILY_PCHEMBL,
        }
    }
}

pub(crate) fn validate_protein_family_policy(
    policy: ProteinFamilyPolicy,
) -> Result<(), EurekaError> {
    if policy.max_subunits > MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT {
        return Err(EurekaError::MalformedPayload(
            format!(
                "max_protein_family_subunits ({}) exceeds limit ({MAX_PROTEIN_FAMILY_SUBUNITS_LIMIT})",
                policy.max_subunits
            )
            .into_boxed_str(),
        ));
    }
    let _ = validate_min_protein_family_pchembl(policy.min_pchembl)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalGeneRef {
    pub symbol: Box<str>,
    #[serde(default)]
    pub ensembl_id: Option<Box<str>>,
    #[serde(default)]
    pub uniprot_id: Option<Box<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrugSpec {
    pub drug_id: Box<str>,
    pub chembl_id: Box<str>,
    #[serde(default)]
    pub first_approval_year: Option<i32>,
    #[serde(default)]
    pub inchikey: Option<Box<str>>,
    #[serde(default)]
    pub original_indication: Option<Box<str>>,
    #[serde(default)]
    pub panel: Option<Box<str>>,
    #[serde(default)]
    pub pubchem_cid: Option<u64>,
    #[serde(default)]
    pub search_terms: Vec<Box<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiseaseSpec {
    pub disease_id: Box<str>,
    pub mondo_id: Box<str>,
    pub name: Box<str>,
    #[serde(default)]
    pub panel: Option<Box<str>>,
    pub pubmed_query_terms: Box<str>,
    #[serde(default)]
    pub ct_condition: Option<Box<str>>,
    #[serde(default)]
    pub orphanet_id: Option<Box<str>>,
    #[serde(default)]
    pub efo_id: Option<Box<str>>,
    #[serde(default)]
    pub causal_genes: Vec<CausalGeneRef>,
    #[serde(default)]
    pub causal_genes_hint: Vec<Box<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteFeasibility {
    None,
    Systemic,
    TopicalOnly,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DrugProfile {
    pub drug_id: Box<str>,
    pub chembl_id: Box<str>,
    pub parent_chembl_id: Box<str>,
    pub pre_tcut_fda: bool,
    pub route_feasibility: RouteFeasibility,
    pub black_box_warning: bool,
    pub has_curated_human_protein_target: bool,
    pub moa_syms: BTreeSet<Box<str>>,
    pub moa_family_w: BTreeMap<Box<str>, f64>,
    pub pc_eff: BTreeMap<Box<str>, f64>,
    pub inv_prom_norm: f64,
    pub t_sel: Vec<Box<str>>,
    pub typical_a2_linked: f64,
    pub base_feas: f64,
}

#[must_use]
pub fn clamp01(v: f64, lo: f64, hi: f64) -> f64 {
    v.clamp(lo, hi)
}

pub(crate) fn json_as_f64(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

pub(crate) fn json_as_i32(val: &Value) -> Option<i32> {
    match val {
        Value::Number(n) => n.as_i64().and_then(|x| i32::try_from(x).ok()),
        Value::String(s) => s.trim().parse::<i32>().ok(),
        _ => None,
    }
}

pub fn load_target_info_map(
    store: &SnapshotStore,
) -> Result<BTreeMap<Box<str>, Value>, EurekaError> {
    let mut map = BTreeMap::new();
    let mut keys: Vec<String> = store
        .keys_with_prefix("chembl::targets_batch_v2::")
        .into_iter()
        .chain(store.keys_with_prefix("chembl::targets_batch::"))
        .map(str::to_owned)
        .collect();
    keys.sort();
    for k in keys {
        if let Some(val) = store.read_verified_json(&k, false)?
            && let Some(arr) = val.get("targets").and_then(Value::as_array)
        {
            for t in arr {
                if let Some(tid) = t.get("target_chembl_id").and_then(Value::as_str) {
                    map.insert(tid.into(), t.clone());
                }
            }
        }
    }
    Ok(map)
}

pub fn load_symbol_uniprot_map(
    store: &SnapshotStore,
) -> Result<BTreeMap<Box<str>, Box<str>>, EurekaError> {
    let mut map: BTreeMap<Box<str>, Box<str>> = BTreeMap::new();
    let keys: Vec<String> = store
        .keys_with_prefix("opentargets::map_targets_v2::")
        .into_iter()
        .map(str::to_owned)
        .collect();
    for k in keys {
        if let Some(val) = store.read_verified_json(&k, false)?
            && let Some(mappings) = val
                .get("mapIds")
                .and_then(|m| m.get("mappings"))
                .and_then(Value::as_array)
        {
            extract_uniprot_mappings(mappings, &mut map);
        }
    }
    Ok(map)
}

fn extract_uniprot_mappings(mappings: &[Value], map: &mut BTreeMap<Box<str>, Box<str>>) {
    for mp in mappings {
        let Some(term) = mp.get("term").and_then(Value::as_str) else {
            continue;
        };
        let Some(hits) = mp.get("hits").and_then(Value::as_array) else {
            continue;
        };
        for h in hits {
            let Some(obj) = h.get("object") else { continue };
            if obj.get("approvedSymbol").and_then(Value::as_str) == Some(term) {
                if let Some(pids) = obj.get("proteinIds").and_then(Value::as_array) {
                    for pid in pids {
                        if pid.get("source").and_then(Value::as_str) == Some("uniprot_swissprot")
                            && let Some(id) = pid.get("id").and_then(Value::as_str)
                        {
                            map.entry(term.into()).or_insert_with(|| id.into());
                        }
                    }
                }
                break;
            }
        }
    }
}

pub fn load_retro_dates(
    store: &SnapshotStore,
) -> Result<BTreeMap<Box<str>, Box<str>>, EurekaError> {
    let mut out = BTreeMap::new();
    let Some(val) = store.read_verified_json("pubmed::retro_audit::batch_v2", false)? else {
        return Ok(out);
    };
    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(pmid) = item.get("pmid").and_then(Value::as_str) {
                let pd = item.get("pubdate").and_then(Value::as_str).unwrap_or("");
                out.insert(pmid.into(), pd.into());
            }
        }
    }
    Ok(out)
}

fn gene_symbols_for_target(info: &Value) -> Vec<Box<str>> {
    if info.get("organism").and_then(Value::as_str) != Some("Homo sapiens") {
        return Vec::new();
    }
    let mut syms: BTreeSet<&str> = BTreeSet::new();
    if let Some(comps) = info.get("target_components").and_then(Value::as_array) {
        for comp in comps {
            if let Some(syns) = comp
                .get("target_component_synonyms")
                .and_then(Value::as_array)
            {
                for syn in syns {
                    if syn.get("syn_type").and_then(Value::as_str) == Some("GENE_SYMBOL")
                        && let Some(sym) = syn.get("component_synonym").and_then(Value::as_str)
                    {
                        let trimmed = sym.trim();
                        if !trimmed.is_empty() {
                            syms.insert(trimmed);
                        }
                        break;
                    }
                }
            }
        }
    }
    syms.into_iter().map(Into::into).collect()
}

fn collect_drug_mechanisms_and_acts(
    store: &SnapshotStore,
    cid: &str,
    parent_cid: &str,
) -> Result<(Vec<Value>, Vec<Value>), EurekaError> {
    let mut merged_mechs = Vec::new();
    let mut seen_mec = BTreeSet::new();
    for key in [
        format!("chembl::mechanism::{cid}"),
        format!("chembl::mechanism_parent::{parent_cid}"),
    ] {
        if let Some(val) = store.read_verified_json(&key, false)?
            && let Some(arr) = val.get("mechanisms").and_then(Value::as_array)
        {
            for m in arr {
                let mid = m.get("mec_id").and_then(Value::as_i64).unwrap_or(-1);
                if mid < 0 || seen_mec.insert(mid) {
                    merged_mechs.push(m.clone());
                }
            }
        }
    }

    let mut acts = Vec::new();
    let mut cids = BTreeSet::new();
    cids.insert(cid);
    cids.insert(parent_cid);
    for tcid in cids {
        if let Some(base) =
            store.read_verified_json(&format!("chembl::activity_p5::{tcid}"), false)?
            && let Some(arr) = base.get("activities").and_then(Value::as_array)
        {
            acts.extend(arr.iter().cloned());
        }
        let off_prefix = format!("chembl::activity_p5::{tcid}::off");
        let off_keys: Vec<String> = store
            .keys_with_prefix(&off_prefix)
            .into_iter()
            .map(str::to_owned)
            .collect();
        for ok_key in off_keys {
            if let Some(pg) = store.read_verified_json(&ok_key, false)?
                && let Some(arr) = pg.get("activities").and_then(Value::as_array)
            {
                acts.extend(arr.iter().cloned());
            }
        }
    }
    Ok((merged_mechs, acts))
}

struct MoaPotencyData {
    moa_syms: BTreeSet<Box<str>>,
    moa_family_w: BTreeMap<Box<str>, f64>,
    pc_raw: BTreeMap<Box<str>, f64>,
    pc_eff: BTreeMap<Box<str>, f64>,
}

fn collect_pre_tcut_potencies(
    acts: &[Value],
    target_info_map: &BTreeMap<Box<str>, Value>,
    t_cut_date_prefix: &str,
) -> (BTreeMap<Box<str>, f64>, BTreeMap<Box<str>, f64>) {
    let mut pc_raw: BTreeMap<Box<str>, f64> = BTreeMap::new();
    let mut fam_pc_raw: BTreeMap<Box<str>, f64> = BTreeMap::new();
    for a in acts {
        let (Some(dy), Some(fval), Some(tid)) = (
            a.get("document_year").and_then(json_as_i32),
            a.get("pchembl_value").and_then(json_as_f64),
            a.get("target_chembl_id").and_then(Value::as_str),
        ) else {
            continue;
        };
        if !is_year_upper_bound_pre_tcut(dy, t_cut_date_prefix) || !fval.is_finite() || fval < 6.0 {
            continue;
        }
        let Some(info) = target_info_map.get(tid) else {
            continue;
        };
        if info.get("organism").and_then(Value::as_str) != Some("Homo sapiens") {
            continue;
        }
        match info.get("target_type").and_then(Value::as_str) {
            Some("SINGLE PROTEIN") => {
                for sym in gene_symbols_for_target(info) {
                    let prev = pc_raw.get(sym.as_ref()).copied().unwrap_or(0.0);
                    if fval > prev {
                        pc_raw.insert(sym, fval);
                    }
                }
            }
            Some("PROTEIN FAMILY") => {
                let prev = fam_pc_raw.get(tid).copied().unwrap_or(0.0);
                if fval > prev {
                    fam_pc_raw.insert(tid.into(), fval);
                }
            }
            _ => {}
        }
    }
    (pc_raw, fam_pc_raw)
}

fn extract_moa_and_pc(
    merged_mechs: &[Value],
    acts: &[Value],
    target_info_map: &BTreeMap<Box<str>, Value>,
    t_cut_date_prefix: &str,
    family_policy: ProteinFamilyPolicy,
) -> MoaPotencyData {
    let (pc_raw, fam_pc_raw) = collect_pre_tcut_potencies(acts, target_info_map, t_cut_date_prefix);
    let mut moa_syms: BTreeSet<Box<str>> = BTreeSet::new();
    let mut moa_groups: Vec<Vec<Box<str>>> = Vec::new();
    let mut moa_family_w: BTreeMap<Box<str>, f64> = BTreeMap::new();
    for m in merged_mechs {
        let Some(tid) = m.get("target_chembl_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(info) = target_info_map.get(tid) else {
            continue;
        };
        let ttype = info
            .get("target_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let is_core_moa = matches!(
            ttype,
            "SINGLE PROTEIN" | "PROTEIN COMPLEX" | "PROTEIN COMPLEX GROUP"
        );
        let is_family = ttype == "PROTEIN FAMILY";
        if !is_core_moa && !is_family {
            continue;
        }
        let grp = gene_symbols_for_target(info);
        if grp.is_empty() {
            continue;
        }
        if is_family {
            if family_policy.max_subunits == 0 || grp.len() > family_policy.max_subunits {
                continue;
            }
            if family_policy.min_pchembl > 0.0 {
                let best_pc = grp
                    .iter()
                    .filter_map(|s| pc_raw.get(s.as_ref()).copied())
                    .chain(fam_pc_raw.get(tid).copied())
                    .fold(0.0_f64, f64::max);
                if best_pc < family_policy.min_pchembl {
                    continue;
                }
            }
        }
        let fw = if grp.len() <= 3 {
            1.0
        } else {
            clamp01(1.0 / count_to_f64(grp.len()).log2(), 0.45, 1.0)
        };
        for sym in &grp {
            moa_syms.insert(sym.as_ref().into());
            let prev = moa_family_w.get(sym.as_ref()).copied().unwrap_or(0.0);
            if fw > prev {
                moa_family_w.insert(sym.as_ref().into(), fw);
            }
        }
        moa_groups.push(grp);
    }

    let mut pc_eff = pc_raw.clone();
    for grp in &moa_groups {
        let grp_max = grp
            .iter()
            .filter_map(|s| pc_raw.get(s.as_ref()).copied())
            .fold(0.0_f64, f64::max);
        if grp_max > 0.0 {
            for s in grp {
                pc_eff.entry(s.as_ref().into()).or_insert(grp_max);
            }
        }
    }
    MoaPotencyData {
        moa_syms,
        moa_family_w,
        pc_raw,
        pc_eff,
    }
}

fn select_drug_targets(
    pc_raw: &BTreeMap<Box<str>, f64>,
    moa_syms: &BTreeSet<Box<str>>,
) -> Vec<Box<str>> {
    let mx = pc_raw.values().copied().fold(0.0_f64, f64::max);
    if !moa_syms.is_empty() || mx >= 7.0 {
        let cutoff = f64::max(7.0, mx - 1.5);
        let mut extras: Vec<(&str, f64)> = pc_raw
            .iter()
            .filter(|(k, v)| **v >= cutoff && !moa_syms.contains(k.as_ref()))
            .map(|(k, v)| (k.as_ref(), *v))
            .collect();
        extras.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let mut merged: BTreeSet<Box<str>> = moa_syms.iter().map(|s| s.as_ref().into()).collect();
        for (sym, _) in extras.into_iter().take(5) {
            merged.insert(sym.into());
        }
        merged.into_iter().collect()
    } else {
        let cutoff = f64::max(6.0, mx - 1.0);
        let mut ranked: Vec<(&str, f64)> = pc_raw
            .iter()
            .filter(|(_, v)| **v >= cutoff)
            .map(|(k, v)| (k.as_ref(), *v))
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        ranked.into_iter().take(5).map(|(s, _)| s.into()).collect()
    }
}

pub fn extract_drug_profile(
    dr: &DrugSpec,
    store: &SnapshotStore,
    target_info_map: &BTreeMap<Box<str>, Value>,
    _t_cut_year: i32,
    t_cut_date_prefix: &str,
    family_policy: ProteinFamilyPolicy,
) -> Result<DrugProfile, EurekaError> {
    validate_protein_family_policy(family_policy)?;
    let cid = dr.chembl_id.as_ref();
    let mol = store
        .read_verified_json(&format!("chembl::molecule::{cid}"), true)?
        .unwrap_or(Value::Null);
    let parent_cid: Box<str> = canonical_chembl_parent(&mol, cid).into();
    let (merged_mechs, acts) = collect_drug_mechanisms_and_acts(store, cid, &parent_cid)?;

    let pre_tcut_fda = is_pre_tcut_fda_approved(&mol, t_cut_date_prefix);
    let safety = resolve_drug_safety_summary(dr, store, pre_tcut_fda)?;
    let (route_feasibility, black_box_warning) =
        (safety.route_feasibility, safety.black_box_warning);

    let moa_data = extract_moa_and_pc(
        &merged_mechs,
        &acts,
        target_info_map,
        t_cut_date_prefix,
        family_policy,
    );
    let n_act = moa_data
        .pc_raw
        .keys()
        .map(Box::as_ref)
        .chain(moa_data.moa_syms.iter().map(Box::as_ref))
        .collect::<BTreeSet<&str>>()
        .len()
        .max(1);
    let inv_prom = 1.0 / (2.0 + count_to_f64(n_act)).log2();
    let inv_prom_norm = clamp01(inv_prom / (1.0 / 3.0_f64.log2()), 0.25, 1.0);
    let t_sel = select_drug_targets(&moa_data.pc_raw, &moa_data.moa_syms);

    let typical_a2_linked = t_sel
        .iter()
        .map(|t| {
            let pc_val = moa_data.pc_eff.get(t.as_ref()).copied().unwrap_or(0.0);
            let is_moa = moa_data.moa_syms.contains(t.as_ref());
            let pot = if pc_val >= 5.0 {
                clamp01((pc_val - 5.0) / 4.0, 0.0, 1.0)
            } else if is_moa {
                0.50
            } else {
                0.0
            };
            let pot_moa = f64::min(1.0, pot + if is_moa && pc_val >= 5.0 { 0.25 } else { 0.0 });
            0.55 * pot_moa + 0.45 * inv_prom_norm
        })
        .fold(0.0_f64, f64::max);

    let raw_feas = if pre_tcut_fda {
        let route_base = match route_feasibility {
            RouteFeasibility::Systemic => 0.85,
            RouteFeasibility::TopicalOnly => 0.50,
            RouteFeasibility::None => 0.0,
        };
        route_base - if black_box_warning { 0.25 } else { 0.0 }
    } else {
        0.0
    };

    Ok(DrugProfile {
        drug_id: dr.drug_id.as_ref().into(),
        chembl_id: dr.chembl_id.as_ref().into(),
        parent_chembl_id: parent_cid,
        pre_tcut_fda,
        route_feasibility,
        black_box_warning,
        has_curated_human_protein_target: !moa_data.moa_syms.is_empty(),
        moa_syms: moa_data.moa_syms,
        moa_family_w: moa_data.moa_family_w,
        pc_eff: moa_data.pc_eff,
        inv_prom_norm,
        t_sel,
        typical_a2_linked,
        base_feas: clamp01(raw_feas, 0.0, 1.0),
    })
}
