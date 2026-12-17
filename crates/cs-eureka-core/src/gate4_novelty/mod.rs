//! Gate 4: 5-Source Multi-Timestamp Novelty Gate & Zero-Hype Dossier Exporter.
//!
//! Cross-checks `PubMed`, `OpenAlex`, `EuropePMC` (`OPEN_ACCESS:y OR OPEN_ACCESS:n`),
//! preprints (`SRC:PPR` / `bioRxiv` DOI fallback), and `ClinicalTrials.gov` with `IdCrosswalkV1`
//! causal-gene aliases, separating *in-silico candidates* from *Lean 4 formal proofs*.

pub mod dossier;
pub mod indications;
pub mod live;

pub use dossier::{
    DiscoveryDossierEntry, LiveDossierExport, export_live_novelty_dossier, export_novelty_dossier,
};
pub use indications::{IndicationAudit, check_chembl_and_ot_indications};
pub use live::{
    LiveNoveltyConfig, LiveNoveltyDisposition, LiveNoveltyEntry, LiveNoveltyReport,
    run_live_novelty_audit,
};

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate1_snapshot::{IdCrosswalkV1, SnapshotStore, expand_causal_gene_aliases};
use crate::gate3_stats::profile::{DiseaseSpec, DrugSpec};
use crate::schema::{
    EurekaError, NoveltyVerdict, parse_conservative_ymd_upper_bound, parse_pubmed_ymd,
    validate_t_cut_prefix,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampNoveltyView {
    pub verdict: NoveltyVerdict,
    pub pubmed_hits: Vec<Box<str>>,
    pub openalex_hits: Vec<Box<str>>,
    pub europepmc_hits: Vec<Box<str>>,
    pub preprint_hits: Vec<Box<str>>,
    pub clinicaltrials_hits: Vec<Box<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate4PairResult {
    pub pair_id: Box<str>,
    pub panel: Box<str>,
    pub pre_tcut_view: TimestampNoveltyView,
    pub current_view: TimestampNoveltyView,
}

/// Request payload for `Gate 4` multi-timestamp novelty evaluation.
pub struct Gate4PairRequest<'a> {
    pub pair_id: &'a str,
    pub panel: &'a str,
    pub drug: &'a DrugSpec,
    pub disease: &'a DiseaseSpec,
    pub mend_genes: &'a [Box<str>],
    pub crosswalks: &'a [IdCrosswalkV1],
    pub t_cut_date: &'a str,
}

struct Gate4Corpus {
    pm_abs: Vec<Value>,
    oa: Value,
    epmc_rows: Vec<Value>,
    ppr: Value,
    ct: Value,
    drug_terms: Vec<Box<str>>,
    dis_kws: Vec<Box<str>>,
    gene_kws: Vec<Box<str>>,
}

/// Checks if `kw` appears in `haystack_lower` at ASCII alphanumeric word boundaries.
#[must_use]
pub fn contains_word_bounded(haystack_lower: &str, kw_lower: &str) -> bool {
    if kw_lower.is_empty() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let klen = kw_lower.len();
    let mut start = 0;
    while let Some(pos) = haystack_lower[start..].find(kw_lower) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_word_byte(bytes[abs - 1]);
        let right_idx = abs + klen;
        let right_ok = right_idx >= bytes.len() || !is_word_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = haystack_lower[abs..]
            .chars()
            .next()
            .map_or(bytes.len(), |c| abs + c.len_utf8());
    }
    false
}

const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn parse_source_date_upper_bound(
    primary_date: Option<&str>,
    fallback_year: Option<&Value>,
) -> Option<String> {
    if let Some(pd) = primary_date.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_conservative_ymd_upper_bound(pd);
    }
    let yr_val = fallback_year?;
    if let Some(n) = yr_val.as_i64()
        && (1800..=9999).contains(&n)
    {
        return Some(format!("{n:04}-12-31"));
    }
    if let Some(s) = yr_val.as_str() {
        let trimmed = s.trim();
        if trimmed.len() == 4
            && trimmed.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = trimmed.parse::<u32>()
            && (1800..=9999).contains(&n)
        {
            return Some(format!("{n:04}-12-31"));
        }
    }
    None
}

fn passes_cutoff(parsed_ymd: Option<&str>, cutoff: Option<&str>) -> bool {
    match cutoff {
        None => true,
        Some(cut) => parsed_ymd.is_some_and(|d| d <= cut),
    }
}

fn matches_pair_text(
    title: &str,
    abstract_text: &str,
    drug_terms: &[Box<str>],
    dis_kws: &[Box<str>],
    gene_kws: &[Box<str>],
) -> bool {
    let t_lo = title.to_ascii_lowercase();
    let full_lo = format!("{t_lo} {}", abstract_text.to_ascii_lowercase());
    if !drug_terms
        .iter()
        .any(|dt| contains_word_bounded(&full_lo, dt))
    {
        return false;
    }
    if dis_kws.iter().any(|dk| contains_word_bounded(&full_lo, dk)) {
        return true;
    }
    if gene_kws.iter().any(|gk| contains_word_bounded(&t_lo, gk)) {
        let rare_ctx = [
            "interferonopathy",
            "autoimmune",
            "syndrome",
            "deficiency",
            "rare",
        ]
        .iter()
        .any(|k| contains_word_bounded(&full_lo, k));
        let noise_ctx = [
            "breast cancer",
            "head and neck",
            "melanoma",
            "squamous cell",
            "carcinoma",
            "pik3ca-mutant",
            "cardiomyocyte",
            "myocardial",
            "wound healing",
            "angiogenesis",
        ]
        .iter()
        .any(|k| full_lo.contains(k));
        return rare_ctx && !noise_ctx;
    }
    false
}

fn read_first_present(store: &SnapshotStore, keys: &[&str]) -> Result<Option<Value>, EurekaError> {
    for &k in keys {
        if let Some(v) = store.read_verified_json(k, false)? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

pub(crate) fn extract_disease_keywords(ds: &DiseaseSpec) -> Vec<Box<str>> {
    ds.pubmed_query_terms
        .split(" OR ")
        .map(|s| s.trim().trim_matches('"').to_ascii_lowercase())
        .filter(|s| s.len() >= 3)
        .map(String::into_boxed_str)
        .collect()
}

fn collect_drug_terms(req: &Gate4PairRequest<'_>) -> Vec<Box<str>> {
    let mut drug_term_set = BTreeSet::new();
    let mut drug_terms: Vec<Box<str>> = Vec::new();
    let base_terms: Vec<String> = if req.drug.search_terms.is_empty() {
        vec![req.drug.drug_id.replace('_', " ")]
    } else {
        req.drug
            .search_terms
            .iter()
            .map(|s| s.as_ref().to_owned())
            .collect()
    };
    for t in base_terms {
        let lo = t.trim().to_ascii_lowercase();
        if !lo.is_empty() && drug_term_set.insert(lo.clone()) {
            drug_terms.push(lo.into_boxed_str());
        }
    }
    for cw in req.crosswalks {
        let matches_drug = cw.symbol.eq_ignore_ascii_case(req.drug.drug_id.as_ref())
            || cw
                .chembl_id
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(req.drug.chembl_id.as_ref()))
            || cw
                .parent_chembl_id
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(req.drug.chembl_id.as_ref()));
        if matches_drug {
            for alias in &cw.aliases {
                let lo = alias.trim().to_ascii_lowercase();
                if lo.len() >= 3 && drug_term_set.insert(lo.clone()) {
                    drug_terms.push(lo.into_boxed_str());
                }
            }
        }
    }
    drug_terms
}

fn load_gate4_corpus(
    req: &Gate4PairRequest<'_>,
    store: &SnapshotStore,
) -> Result<Gate4Corpus, EurekaError> {
    let pid = req.pair_id;
    let mut pm_abs: Vec<Value> = Vec::new();
    let mut seen_pm = BTreeSet::new();
    for k in [
        format!("pubmed::novelty_pm_abs_v2_dis::{pid}"),
        format!("pubmed::novelty_pm_abs_v2::{pid}"),
        format!("pubmed::novelty_pm_abs::{pid}"),
    ] {
        if let Some(Value::Array(arr)) = store.read_verified_json(&k, false)? {
            for item in arr {
                let pm_str = item.get("pmid").and_then(Value::as_str).unwrap_or("");
                if !pm_str.is_empty() && seen_pm.insert(pm_str.to_owned()) {
                    pm_abs.push(item);
                }
            }
        }
    }

    let oa_v2 = format!("openalex::novelty_oa_v2::{pid}");
    let oa_v1 = format!("openalex::novelty_oa::{pid}");
    let oa = read_first_present(store, &[&oa_v2, &oa_v1])?.unwrap_or(Value::Null);

    let mut epmc_rows: Vec<Value> = Vec::new();
    let mut seen_ep = BTreeSet::new();
    for k in [
        format!("europepmc::novelty_epmc_v2_dis::{pid}"),
        format!("europepmc::novelty_epmc_v2::{pid}"),
        format!("europepmc::novelty_epmc::{pid}"),
    ] {
        if let Some(val) = store.read_verified_json(&k, false)?
            && let Some(arr) = val.get("results").and_then(Value::as_array)
        {
            for r in arr {
                let eid = r
                    .get("pmid")
                    .or_else(|| r.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !eid.is_empty() && seen_ep.insert(eid.to_owned()) {
                    epmc_rows.push(r.clone());
                }
            }
        }
    }

    let ppr_v2 = format!("europepmc::novelty_ppr_v2::{pid}");
    let ppr_v1 = format!("europepmc::novelty_ppr::{pid}");
    let ppr = read_first_present(store, &[&ppr_v2, &ppr_v1])?.unwrap_or(Value::Null);
    let ct_v2 = format!("clinicaltrials::novelty_ct_v2::{pid}");
    let ct_v1 = format!("clinicaltrials::novelty_ct::{pid}");
    let ct = read_first_present(store, &[&ct_v2, &ct_v1])?.unwrap_or(Value::Null);

    let drug_terms = collect_drug_terms(req);
    let dis_kws = extract_disease_keywords(req.disease);
    let mut raw_genes: Vec<Box<str>> = req.mend_genes.iter().map(|g| g.as_ref().into()).collect();
    for c in &req.disease.causal_genes {
        raw_genes.push(c.symbol.as_ref().into());
    }
    raw_genes.extend(
        req.disease
            .causal_genes_hint
            .iter()
            .map(|s| s.as_ref().into()),
    );
    let gene_kws: Vec<Box<str>> = expand_causal_gene_aliases(&[], &raw_genes, req.crosswalks)
        .into_iter()
        .map(|g| g.to_ascii_lowercase().into())
        .collect();

    Ok(Gate4Corpus {
        pm_abs,
        oa,
        epmc_rows,
        ppr,
        ct,
        drug_terms,
        dis_kws,
        gene_kws,
    })
}

fn collect_pubmed_and_oa(
    corpus: &Gate4Corpus,
    cutoff: Option<&str>,
) -> (Vec<Box<str>>, Vec<Box<str>>) {
    let mut pm_hits = Vec::new();
    for a in &corpus.pm_abs {
        let ymd = parse_pubmed_ymd(a.get("pubdate").and_then(Value::as_str));
        if !passes_cutoff(ymd.as_deref(), cutoff) {
            continue;
        }
        let title = a.get("title").and_then(Value::as_str).unwrap_or("");
        let abs = a.get("abstract").and_then(Value::as_str).unwrap_or("");
        if matches_pair_text(
            title,
            abs,
            &corpus.drug_terms,
            &corpus.dis_kws,
            &corpus.gene_kws,
        ) && let Some(pmid) = a.get("pmid").and_then(Value::as_str)
        {
            pm_hits.push(pmid.into());
        }
    }

    let mut oa_hits = Vec::new();
    if let Some(arr) = corpus.oa.get("results").and_then(Value::as_array) {
        for w in arr {
            let ymd = parse_source_date_upper_bound(
                w.get("publication_date").and_then(Value::as_str),
                w.get("publication_year"),
            );
            if !passes_cutoff(ymd.as_deref(), cutoff) {
                continue;
            }
            let title = w
                .get("title")
                .or_else(|| w.get("display_name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches_pair_text(
                title,
                "",
                &corpus.drug_terms,
                &corpus.dis_kws,
                &corpus.gene_kws,
            ) && let Some(id) = w.get("id").and_then(Value::as_str)
            {
                oa_hits.push(id.into());
            }
        }
    }
    (pm_hits, oa_hits)
}

fn collect_epmc_and_ppr(
    corpus: &Gate4Corpus,
    cutoff: Option<&str>,
) -> (Vec<Box<str>>, Vec<Box<str>>) {
    let mut ep_hits = Vec::new();
    for r in &corpus.epmc_rows {
        let ymd = parse_source_date_upper_bound(
            r.get("firstPublicationDate").and_then(Value::as_str),
            r.get("pubYear"),
        );
        if !passes_cutoff(ymd.as_deref(), cutoff) {
            continue;
        }
        let title = r.get("title").and_then(Value::as_str).unwrap_or("");
        let abs = r.get("abstractText").and_then(Value::as_str).unwrap_or("");
        if matches_pair_text(
            title,
            abs,
            &corpus.drug_terms,
            &corpus.dis_kws,
            &corpus.gene_kws,
        ) && let Some(id) = r
            .get("pmid")
            .or_else(|| r.get("id"))
            .and_then(Value::as_str)
        {
            ep_hits.push(id.into());
        }
    }

    let mut ppr_hits = Vec::new();
    if let Some(arr) = corpus.ppr.get("results").and_then(Value::as_array) {
        for r in arr {
            let ymd = parse_source_date_upper_bound(
                r.get("firstPublicationDate").and_then(Value::as_str),
                r.get("pubYear"),
            );
            if !passes_cutoff(ymd.as_deref(), cutoff) {
                continue;
            }
            let title = r.get("title").and_then(Value::as_str).unwrap_or("");
            let abs = r.get("abstractText").and_then(Value::as_str).unwrap_or("");
            if matches_pair_text(
                title,
                abs,
                &corpus.drug_terms,
                &corpus.dis_kws,
                &corpus.gene_kws,
            ) && let Some(id) = r.get("doi").or_else(|| r.get("id")).and_then(Value::as_str)
            {
                ppr_hits.push(id.into());
            }
        }
    }
    (ep_hits, ppr_hits)
}

fn collect_clinical_trials(corpus: &Gate4Corpus, cutoff: Option<&str>) -> Vec<Box<str>> {
    let mut ct_hits = Vec::new();
    let Some(arr) = corpus.ct.get("studies").and_then(Value::as_array) else {
        return ct_hits;
    };
    for s in arr {
        let Some(ps) = s.get("protocolSection") else {
            continue;
        };
        let stm = ps.get("statusModule").unwrap_or(&Value::Null);
        let sd = stm
            .get("startDateStruct")
            .and_then(|d| d.get("date"))
            .or_else(|| {
                stm.get("studyFirstPostDateStruct")
                    .and_then(|d| d.get("date"))
            })
            .and_then(Value::as_str);
        let ymd = parse_source_date_upper_bound(sd, None);
        if !passes_cutoff(ymd.as_deref(), cutoff) {
            continue;
        }
        let conds = ps
            .get("conditionsModule")
            .and_then(|c| c.get("conditions"))
            .and_then(Value::as_array)
            .map_or_default(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            });
        let title = ps
            .get("identificationModule")
            .and_then(|i| i.get("briefTitle"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let intervs = ps
            .get("armsInterventionsModule")
            .and_then(|m| m.get("interventions"))
            .and_then(Value::as_array)
            .map_or_default(|a| {
                a.iter()
                    .filter_map(|i| i.get("name").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(" ")
            });
        let interv_lo = format!("{intervs} {title}").to_ascii_lowercase();
        let cond_lo = format!("{conds} {title}").to_ascii_lowercase();
        if corpus
            .drug_terms
            .iter()
            .any(|dt| contains_word_bounded(&interv_lo, dt))
            && corpus
                .dis_kws
                .iter()
                .any(|dk| contains_word_bounded(&cond_lo, dk))
            && let Some(nct) = ps
                .get("identificationModule")
                .and_then(|i| i.get("nctId"))
                .and_then(Value::as_str)
        {
            ct_hits.push(nct.into());
        }
    }
    ct_hits
}

fn classify_timestamp_view(corpus: &Gate4Corpus, cutoff: Option<&str>) -> TimestampNoveltyView {
    let (pm_hits, oa_hits) = collect_pubmed_and_oa(corpus, cutoff);
    let (ep_hits, ppr_hits) = collect_epmc_and_ppr(corpus, cutoff);
    let ct_hits = collect_clinical_trials(corpus, cutoff);
    let verdict = if !ct_hits.is_empty() {
        NoveltyVerdict::ActiveClinicalTrial
    } else if !pm_hits.is_empty() || !oa_hits.is_empty() || !ep_hits.is_empty() {
        NoveltyVerdict::KnownPublished
    } else if !ppr_hits.is_empty() {
        NoveltyVerdict::PreprintClaimed
    } else {
        NoveltyVerdict::CandidateNovelInSilico
    };
    TimestampNoveltyView {
        verdict,
        pubmed_hits: pm_hits,
        openalex_hits: oa_hits,
        europepmc_hits: ep_hits,
        preprint_hits: ppr_hits,
        clinicaltrials_hits: ct_hits,
    }
}

/// Evaluates `Gate 4` across all 5 sources under dual-timestamp (`<= T_cut` vs live).
pub fn evaluate_gate4_pair(
    req: &Gate4PairRequest<'_>,
    store: &SnapshotStore,
) -> Result<Gate4PairResult, EurekaError> {
    let t_cut_ymd = validate_t_cut_prefix(req.t_cut_date)?;
    let corpus = load_gate4_corpus(req, store)?;
    Ok(Gate4PairResult {
        pair_id: req.pair_id.into(),
        panel: req.panel.into(),
        pre_tcut_view: classify_timestamp_view(&corpus, Some(t_cut_ymd)),
        current_view: classify_timestamp_view(&corpus, None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_word_bounded_handles_multibyte_utf8_without_panic() {
        assert!(contains_word_bounded(
            "1β-blocker and β-blocker",
            "β-blocker"
        ));
        assert!(!contains_word_bounded("1α-synuclein and xα", "α-synuclein"));
        assert!(contains_word_bounded("selective μm potency", "μm"));
        assert!(!contains_word_bounded("1β2", "β"));
    }

    #[test]
    fn gate4_date_filters_handle_partial_and_malformed_dates_conservatively() {
        assert_eq!(
            parse_pubmed_ymd(Some("2024")).as_deref(),
            Some("2024-12-31")
        );
        assert_eq!(
            parse_pubmed_ymd(Some("2024 Jun")).as_deref(),
            Some("2024-06-30")
        );
        assert!(parse_pubmed_ymd(Some("2024 Winter")).is_none());
        assert!(parse_pubmed_ymd(Some("2024 Jun 15-20")).is_none());
        assert_eq!(
            parse_source_date_upper_bound(Some("2024-06"), None).as_deref(),
            Some("2024-06-30")
        );
        assert!(parse_source_date_upper_bound(Some("01-15-2024"), None).is_none());
        assert!(parse_source_date_upper_bound(Some("(2026)"), None).is_none());
        assert!(!passes_cutoff(
            parse_source_date_upper_bound(Some("2024-06"), None).as_deref(),
            Some("2024-06-15")
        ));
        assert!(passes_cutoff(
            parse_source_date_upper_bound(Some("2024-05"), None).as_deref(),
            Some("2024-06-15")
        ));
    }
}
