//! Pure-Rust pre-`T_cut` disease profile, temporal leakage audit, `Reactome` & `STRING` loaders.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate1_snapshot::{BANNED_OT_DATASOURCES, SnapshotStore};
use crate::gate3_stats::profile::{DiseaseSpec, json_as_f64, json_as_i32};
use crate::gate3_stats::scorer::validate_bounded_f64;
use crate::gate3_stats::types::{MAX_STRING_EDGES, MAX_STRING_NODES, MIN_STRING_2HOP_MIN_SCORE};
use crate::schema::{
    EurekaError, MAX_IDENT_CHARS, is_year_upper_bound_pre_tcut, parse_pubmed_ymd, parse_ymd_prefix,
};

pub type StringEdgeMap = BTreeMap<Box<str>, BTreeMap<Box<str>, f64>>;
pub type StringDegreeMap = BTreeMap<Box<str>, usize>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalLeakageAudit {
    pub total_evidence_rows: usize,
    pub chembl_excluded: usize,
    pub clinical_precedence_excluded: usize,
    pub europepmc_excluded: usize,
    pub impc_exp_excluded: usize,
    pub eva_germline_excluded: usize,
    pub other_excluded: usize,
    pub dated_clean_mendelian: usize,
    pub retroactive_verified_pre_tcut: usize,
    pub dated_dropped_post_tcut: usize,
    pub undated_dropped: usize,
}

impl TemporalLeakageAudit {
    pub fn add_assign(&mut self, other: &Self) {
        self.total_evidence_rows += other.total_evidence_rows;
        self.chembl_excluded += other.chembl_excluded;
        self.clinical_precedence_excluded += other.clinical_precedence_excluded;
        self.europepmc_excluded += other.europepmc_excluded;
        self.impc_exp_excluded += other.impc_exp_excluded;
        self.eva_germline_excluded += other.eva_germline_excluded;
        self.other_excluded += other.other_excluded;
        self.dated_clean_mendelian += other.dated_clean_mendelian;
        self.retroactive_verified_pre_tcut += other.retroactive_verified_pre_tcut;
        self.dated_dropped_post_tcut += other.dated_dropped_post_tcut;
        self.undated_dropped += other.undated_dropped;
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiseaseProfile {
    pub disease_id: Box<str>,
    pub mondo_id: Box<str>,
    pub panel: Box<str>,
    pub has_curated_mendelian_gene: bool,
    pub mend_scores: BTreeMap<Box<str>, f64>,
    pub undated_assoc_scores: BTreeMap<Box<str>, f64>,
    pub undated_known_drugs: BTreeMap<Box<str>, Box<str>>,
    pub audit: TemporalLeakageAudit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathwayInfo {
    pub total_entities: usize,
}

/// Configuration context for extracting time-blinded disease profiles (`Gate 3`).
pub struct DiseaseExtractCfg<'a> {
    pub mend_sources: &'a BTreeSet<Box<str>>,
    pub retro_sources: &'a BTreeSet<Box<str>>,
    pub min_mend_score: f64,
    pub retro_dates: &'a BTreeMap<Box<str>, Box<str>>,
    pub t_cut_year: i32,
    pub t_cut_date_prefix: &'a str,
}

pub fn extract_disease_profile(
    ds: &DiseaseSpec,
    store: &SnapshotStore,
    cfg: &DiseaseExtractCfg<'_>,
) -> Result<DiseaseProfile, EurekaError> {
    let mondo = ds.mondo_id.as_ref();
    let agg = store
        .read_verified_json(&format!("opentargets::disease_agg::{mondo}"), false)?
        .and_then(|v| v.get("disease").cloned())
        .unwrap_or(Value::Null);

    let agg_data = parse_undated_aggregates(&agg);

    let collect_keys = |prefix: &str| -> Vec<String> {
        store
            .keys_with_prefix(prefix)
            .into_iter()
            .map(str::to_owned)
            .collect()
    };
    let panel = ds.panel.as_deref().unwrap_or("live");
    let ev_keys: Vec<String> = match ds.panel.as_deref() {
        Some("A") => collect_keys(&format!("opentargets::evidences_b8::{mondo}::")),
        Some("B") => collect_keys(&format!("opentargets::evidences_v2::{mondo}::")),
        _ => {
            let v2 = collect_keys(&format!("opentargets::evidences_v2::{mondo}::"));
            if v2.is_empty() {
                let b8 = collect_keys(&format!("opentargets::evidences_b8::{mondo}::"));
                if b8.is_empty() {
                    collect_keys(&format!("opentargets::evidences::{mondo}::"))
                } else {
                    b8
                }
            } else {
                v2
            }
        }
    };

    let mut mend_scores: BTreeMap<Box<str>, f64> = BTreeMap::new();
    let mut audit = TemporalLeakageAudit::default();
    for k in ev_keys {
        let Some(evd) = store.read_verified_json(&k, false)? else {
            continue;
        };
        let Some(rows) = evd
            .get("disease")
            .and_then(|d| d.get("evidences"))
            .and_then(|e| e.get("rows"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        audit_and_filter_rows(rows, cfg, &mut mend_scores, &mut audit);
    }

    Ok(DiseaseProfile {
        disease_id: ds.disease_id.as_ref().into(),
        mondo_id: ds.mondo_id.as_ref().into(),
        panel: panel.into(),
        has_curated_mendelian_gene: !mend_scores.is_empty(),
        mend_scores,
        undated_assoc_scores: agg_data.assoc_scores,
        undated_known_drugs: agg_data.known_drugs,
        audit,
    })
}

struct UndatedAggregates {
    assoc_scores: BTreeMap<Box<str>, f64>,
    known_drugs: BTreeMap<Box<str>, Box<str>>,
}

fn parse_undated_aggregates(agg: &Value) -> UndatedAggregates {
    let mut undated_assoc_scores = BTreeMap::new();
    if let Some(rows) = agg
        .get("associatedTargets")
        .and_then(|a| a.get("rows"))
        .and_then(Value::as_array)
    {
        for r in rows {
            if let Some(sym) = r
                .get("target")
                .and_then(|t| t.get("approvedSymbol"))
                .and_then(Value::as_str)
            {
                let sc = r.get("score").and_then(json_as_f64).unwrap_or(0.0);
                undated_assoc_scores.insert(sym.into(), sc);
            }
        }
    }
    let mut undated_known_drugs = BTreeMap::new();
    if let Some(rows) = agg
        .get("drugAndClinicalCandidates")
        .and_then(|a| a.get("rows"))
        .and_then(Value::as_array)
    {
        for r in rows {
            if let Some(id) = r
                .get("drug")
                .and_then(|d| d.get("id"))
                .and_then(Value::as_str)
            {
                let stage = r
                    .get("maxClinicalStage")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                undated_known_drugs.insert(id.into(), stage.into());
            }
        }
    }
    UndatedAggregates {
        assoc_scores: undated_assoc_scores,
        known_drugs: undated_known_drugs,
    }
}

fn is_retroactive_pre_tcut(r: &Value, src: &str, cfg: &DiseaseExtractCfg<'_>) -> bool {
    if !cfg.retro_sources.contains(src) {
        return false;
    }
    let Some(lits) = r.get("literature").and_then(Value::as_array) else {
        return false;
    };
    let pmids: Vec<&str> = lits
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    !pmids.is_empty()
        && pmids.iter().all(|pm| {
            cfg.retro_dates
                .get(*pm)
                .and_then(|d| parse_pubmed_ymd(Some(d)))
                .is_some_and(|ymd| ymd.as_str() <= cfg.t_cut_date_prefix)
        })
}

fn audit_and_filter_rows(
    rows: &[Value],
    cfg: &DiseaseExtractCfg<'_>,
    mend_scores: &mut BTreeMap<Box<str>, f64>,
    audit: &mut TemporalLeakageAudit,
) {
    for r in rows {
        audit.total_evidence_rows += 1;
        let src = r
            .get("datasourceId")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        match src {
            "chembl" => {
                audit.chembl_excluded += 1;
                continue;
            }
            "clinical_precedence" => {
                audit.clinical_precedence_excluded += 1;
                continue;
            }
            "europepmc" => {
                audit.europepmc_excluded += 1;
                continue;
            }
            "impc" | "expression_atlas" => {
                audit.impc_exp_excluded += 1;
                continue;
            }
            "eva" => {
                audit.eva_germline_excluded += 1;
                continue;
            }
            other
                if BANNED_OT_DATASOURCES.contains(&other) || !cfg.mend_sources.contains(other) =>
            {
                audit.other_excluded += 1;
                continue;
            }
            _ => {}
        }
        let py = r.get("publicationYear").and_then(json_as_i32);
        let pd_str = r
            .get("publicationDate")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let pd = match pd_str {
            Some(s) => {
                if let Some(valid) = parse_ymd_prefix(s) {
                    Some(valid)
                } else {
                    audit.undated_dropped += 1;
                    continue;
                }
            }
            None => None,
        };
        if py.is_none() && pd.is_none() {
            audit.undated_dropped += 1;
            continue;
        }
        let mut is_pre = match pd {
            Some(d) => py.is_none_or(|y| y <= cfg.t_cut_year) && d <= cfg.t_cut_date_prefix,
            None => py.is_some_and(|y| is_year_upper_bound_pre_tcut(y, cfg.t_cut_date_prefix)),
        };
        let mut retro_ok = false;
        if !is_pre && is_retroactive_pre_tcut(r, src, cfg) {
            is_pre = true;
            retro_ok = true;
        }
        if is_pre {
            if retro_ok {
                audit.retroactive_verified_pre_tcut += 1;
            } else {
                audit.dated_clean_mendelian += 1;
            }
            if let Some(sym) = r
                .get("target")
                .and_then(|t| t.get("approvedSymbol"))
                .and_then(Value::as_str)
            {
                let sc = r.get("score").and_then(json_as_f64).unwrap_or(0.0);
                if sc >= cfg.min_mend_score {
                    let prev = mend_scores.get(sym).copied().unwrap_or(0.0);
                    if sc > prev {
                        mend_scores.insert(sym.into(), sc);
                    }
                }
            }
        } else {
            audit.dated_dropped_post_tcut += 1;
        }
    }
}

pub fn extract_reactome_pathways(val: &Value) -> BTreeMap<Box<str>, PathwayInfo> {
    let mut out = BTreeMap::new();
    let Some(arr) = val.get("pathways").and_then(Value::as_array) else {
        return out;
    };
    for p in arr {
        let Some(stid) = p.get("stId").and_then(Value::as_str) else {
            continue;
        };
        let tot = p
            .get("entities")
            .and_then(|e| e.get("total"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1)
            .max(1);
        out.insert(
            stid.into(),
            PathwayInfo {
                total_entities: tot,
            },
        );
    }
    out
}

fn insert_directed_string_edge_bounded(
    edges: &mut StringEdgeMap,
    directed_edges: &mut usize,
    src: &str,
    dst: &str,
    sc: f64,
    max_nodes: usize,
    max_edges: usize,
) -> Result<(), EurekaError> {
    if let Some(nbrs) = edges.get_mut(src) {
        if let Some(prev) = nbrs.get_mut(dst) {
            if sc > *prev {
                *prev = sc;
            }
            return Ok(());
        }
        if *directed_edges >= max_edges {
            return Err(EurekaError::MalformedPayload(
                format!("STRING directed edge count exceeds limit ({max_edges})").into_boxed_str(),
            ));
        }
        nbrs.insert(dst.into(), sc);
        *directed_edges += 1;
        return Ok(());
    }
    if edges.len() >= max_nodes {
        return Err(EurekaError::MalformedPayload(
            format!("STRING node count exceeds limit ({max_nodes})").into_boxed_str(),
        ));
    }
    if *directed_edges >= max_edges {
        return Err(EurekaError::MalformedPayload(
            format!("STRING directed edge count exceeds limit ({max_edges})").into_boxed_str(),
        ));
    }
    let mut nbrs = BTreeMap::new();
    nbrs.insert(dst.into(), sc);
    edges.insert(src.into(), nbrs);
    *directed_edges += 1;
    Ok(())
}

fn parse_string_tsv_into_bounded(
    edges: &mut StringEdgeMap,
    directed_edges: &mut usize,
    text: &str,
    max_nodes: usize,
    max_edges: usize,
) -> Result<(), EurekaError> {
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (_id_a, _id_b) = (cols.next(), cols.next());
        let (Some(a_raw), Some(b_raw), Some(_taxon), Some(sc_raw)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let a = a_raw.trim();
        let b = b_raw.trim();
        if a.is_empty() || b.is_empty() || a == b {
            continue;
        }
        if a.chars().count() > MAX_IDENT_CHARS || b.chars().count() > MAX_IDENT_CHARS {
            return Err(EurekaError::MalformedPayload(
                format!("STRING gene symbol exceeds {MAX_IDENT_CHARS} chars").into_boxed_str(),
            ));
        }
        if let Ok(sc) = sc_raw.trim().parse::<f64>()
            && sc.is_finite()
            && (0.0..=1.0).contains(&sc)
        {
            insert_directed_string_edge_bounded(
                edges,
                directed_edges,
                a,
                b,
                sc,
                max_nodes,
                max_edges,
            )?;
            insert_directed_string_edge_bounded(
                edges,
                directed_edges,
                b,
                a,
                sc,
                max_nodes,
                max_edges,
            )?;
        }
    }
    Ok(())
}

/// Loads and deterministically merges all `string::network_v2::*` TSV snapshots within explicit
/// node and directed-edge capacity bounds (`1..=MAX_STRING_NODES`, `1..=MAX_STRING_EDGES`).
pub fn load_string_edges_with_bounds(
    store: &SnapshotStore,
    max_nodes: usize,
    max_edges: usize,
) -> Result<StringEdgeMap, EurekaError> {
    if max_nodes == 0 || max_nodes > MAX_STRING_NODES {
        return Err(EurekaError::MalformedPayload(
            format!("max_nodes ({max_nodes}) must be within 1..={MAX_STRING_NODES}")
                .into_boxed_str(),
        ));
    }
    if max_edges == 0 || max_edges > MAX_STRING_EDGES {
        return Err(EurekaError::MalformedPayload(
            format!("max_edges ({max_edges}) must be within 1..={MAX_STRING_EDGES}")
                .into_boxed_str(),
        ));
    }
    let mut edges: StringEdgeMap = BTreeMap::new();
    let mut directed_edges = 0_usize;
    for key in store.keys_with_prefix("string::network_v2::") {
        let Some(raw) = store.read_verified_bytes(key, false)? else {
            continue;
        };
        let text = std::str::from_utf8(&raw).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("STRING TSV `{key}` invalid UTF-8: {err}").into_boxed_str(),
            )
        })?;
        parse_string_tsv_into_bounded(&mut edges, &mut directed_edges, text, max_nodes, max_edges)?;
    }
    Ok(edges)
}

/// Loads and deterministically merges all `string::network_v2::*` TSV snapshots (undirected max score),
/// enforcing `MAX_STRING_NODES` and `MAX_STRING_EDGES` capacity limits fail-closed (`ExitCode 2`).
pub fn load_string_edges(store: &SnapshotStore) -> Result<StringEdgeMap, EurekaError> {
    load_string_edges_with_bounds(store, MAX_STRING_NODES, MAX_STRING_EDGES)
}

/// Precomputes per-node `STRING` neighbor degrees at or above `min_score` (once per sweep/backtest),
/// enforcing `MAX_STRING_NODES`, `MAX_STRING_EDGES`, and `MIN_STRING_2HOP_MIN_SCORE..=1.0` fail-closed.
pub fn compute_string_hi_deg(
    edges: &StringEdgeMap,
    min_score: f64,
) -> Result<StringDegreeMap, EurekaError> {
    let min_score = validate_bounded_f64(
        min_score,
        MIN_STRING_2HOP_MIN_SCORE,
        1.0,
        "string_2hop_min_score",
    )?;
    if edges.len() > MAX_STRING_NODES {
        return Err(EurekaError::MalformedPayload(
            format!(
                "STRING node count ({}) exceeds limit ({MAX_STRING_NODES})",
                edges.len()
            )
            .into_boxed_str(),
        ));
    }
    let total_edges: usize = edges.values().map(BTreeMap::len).sum();
    if total_edges > MAX_STRING_EDGES {
        return Err(EurekaError::MalformedPayload(
            format!(
                "STRING directed edge count ({total_edges}) exceeds limit ({MAX_STRING_EDGES})"
            )
            .into_boxed_str(),
        ));
    }
    Ok(edges
        .iter()
        .map(|(node, nbrs)| {
            let deg = nbrs
                .iter()
                .filter(|(nbr, sc)| nbr.as_ref() != node.as_ref() && **sc >= min_score)
                .count();
            (node.as_ref().into(), deg)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::schema::EurekaExitCode;

    #[test]
    fn parse_string_tsv_enforces_max_nodes_and_dedup_edges() -> Result<(), EurekaError> {
        let mut edges = BTreeMap::new();
        let mut count = 0_usize;
        let mut tsv = String::from(
            "stringId_A\tstringId_B\tpreferredName_A\tpreferredName_B\tncbiTaxonId\tscore\n",
        );
        for idx in 0..MAX_STRING_NODES {
            let _ = writeln!(tsv, "9606.A\t9606.N{idx}\tROOT\tN{idx}\t9606\t0.950");
        }
        let err = parse_string_tsv_into_bounded(
            &mut edges,
            &mut count,
            &tsv,
            MAX_STRING_NODES,
            MAX_STRING_EDGES,
        )
        .err()
        .ok_or_else(|| EurekaError::MalformedPayload("expected node limit error".into()))?;
        assert_eq!(err.exit_code(), EurekaExitCode::MalformedPayload);

        let mut dedup_edges = BTreeMap::new();
        let mut dedup_cnt = 0_usize;
        let dup_tsv = "h\n1\t2\tA\tB\t9606\t0.800\n1\t2\tA\tB\t9606\t0.960\n";
        parse_string_tsv_into_bounded(&mut dedup_edges, &mut dedup_cnt, dup_tsv, 2, 2)?;
        assert_eq!(dedup_cnt, 2);
        assert!((dedup_edges["A"]["B"] - 0.960).abs() < 1e-12);
        for bad_score in [0.69, 1.01, f64::NAN] {
            let err = compute_string_hi_deg(&dedup_edges, bad_score)
                .err()
                .ok_or_else(|| EurekaError::MalformedPayload("expected min_score err".into()))?;
            assert_eq!(err.exit_code(), EurekaExitCode::MalformedPayload);
        }
        let mut oversized: StringEdgeMap = BTreeMap::new();
        for idx in 0..=MAX_STRING_NODES {
            oversized.insert(format!("G{idx}").into_boxed_str(), BTreeMap::new());
        }
        let ov_err = compute_string_hi_deg(&oversized, 0.95)
            .err()
            .ok_or_else(|| EurekaError::MalformedPayload("expected oversized err".into()))?;
        assert_eq!(ov_err.exit_code(), EurekaExitCode::MalformedPayload);
        Ok(())
    }
}
