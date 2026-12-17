//! Pre-existing indication audit (`ChEMBL` + `OpenTargets`) with zero-alloc ontology matching.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate1_snapshot::{SnapshotStore, canonical_chembl_parent};
use crate::gate3_stats::profile::{DiseaseSpec, DrugSpec, json_as_f64};
use crate::gate4_novelty::{contains_word_bounded, extract_disease_keywords};
use crate::schema::{EurekaError, redact_error_text};

const MIN_WORD_BOUNDED_DISEASE_TERM_BYTES: usize = 6;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicationAudit {
    pub approved_hits: Vec<Box<str>>,
    pub phase2plus_hits: Vec<Box<str>>,
    pub early_phase_notes: Vec<Box<str>>,
}

fn next_norm_ontology_byte(bytes: &mut std::str::Bytes<'_>) -> Option<u8> {
    for b in bytes.by_ref() {
        if !b.is_ascii_whitespace() && b != b':' && b != b'_' {
            return Some(b.to_ascii_lowercase());
        }
    }
    None
}

/// Compares two ontology identifiers case-insensitively ignoring `:`, `_`, and whitespace (zero-alloc).
pub(crate) fn eq_norm_ontology_id(a: &str, b: &str) -> bool {
    let mut ia = a.trim().bytes();
    let mut ib = b.trim().bytes();
    let mut has_alnum = false;
    loop {
        match (
            next_norm_ontology_byte(&mut ia),
            next_norm_ontology_byte(&mut ib),
        ) {
            (Some(ba), Some(bb)) if ba == bb => {
                if ba.is_ascii_alphanumeric() {
                    has_alnum = true;
                }
            }
            (None, None) => return has_alnum,
            _ => return false,
        }
    }
}

struct DiseaseIndicationMatcher<'a> {
    target_ids: [Option<&'a str>; 3],
    terms_lo: Vec<Box<str>>,
}

impl<'a> DiseaseIndicationMatcher<'a> {
    fn new(disease: &'a DiseaseSpec) -> Self {
        let mut seen = BTreeSet::new();
        let mut terms_lo = Vec::new();
        let mut push_term = |raw: &str| {
            let trimmed = raw.trim();
            if trimmed.len() >= 3 {
                let lo = trimmed.to_ascii_lowercase();
                if seen.insert(lo.clone()) {
                    terms_lo.push(lo.into_boxed_str());
                }
            }
        };
        push_term(&disease.name);
        if let Some(ct) = disease.ct_condition.as_deref() {
            push_term(ct);
        }
        for kw in extract_disease_keywords(disease) {
            push_term(&kw);
        }
        Self {
            target_ids: [
                Some(disease.mondo_id.as_ref()),
                disease.efo_id.as_deref(),
                disease.orphanet_id.as_deref(),
            ],
            terms_lo,
        }
    }

    fn matches_row(&self, cand_ids: &[&str], cand_texts: &[&str], scratch: &mut String) -> bool {
        for &cid in cand_ids {
            if !cid.trim().is_empty()
                && self
                    .target_ids
                    .iter()
                    .flatten()
                    .any(|&tid| eq_norm_ontology_id(cid, tid))
            {
                return true;
            }
        }
        for &raw in cand_texts {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            scratch.clear();
            scratch.extend(trimmed.chars().map(|c| c.to_ascii_lowercase()));
            for term in &self.terms_lo {
                if scratch == term.as_ref()
                    || (term.len() >= MIN_WORD_BOUNDED_DISEASE_TERM_BYTES
                        && contains_word_bounded(scratch, term))
                {
                    return true;
                }
            }
        }
        false
    }
}

fn parse_ot_clinical_phase(row: &Value) -> Option<f64> {
    if let Some(stage) = row.get("maxClinicalStage").and_then(Value::as_str) {
        return match stage.trim().to_ascii_uppercase().as_str() {
            "APPROVAL" | "APPROVED" | "PHASE_4" => Some(4.0),
            "PHASE_3" => Some(3.0),
            "PHASE_2_3" | "PHASE_2" => Some(2.0),
            "PHASE_1_2" | "PHASE_1" => Some(1.0),
            "EARLY_PHASE_1" => Some(0.5),
            _ => None,
        };
    }
    row.get("maxPhaseForIndication").and_then(json_as_f64)
}

fn push_phase_bucket(audit: &mut IndicationAudit, phase: f64, label: &str) {
    let scrubbed = redact_error_text(label);
    if phase >= 4.0 {
        if !audit.approved_hits.contains(&scrubbed) {
            audit.approved_hits.push(scrubbed);
        }
    } else if phase >= 2.0 {
        if !audit.phase2plus_hits.contains(&scrubbed) {
            audit.phase2plus_hits.push(scrubbed);
        }
    } else if phase > 0.0 && !audit.early_phase_notes.contains(&scrubbed) {
        audit.early_phase_notes.push(scrubbed);
    }
}

/// Checks `ChEMBL` (`chembl::indication`) and `OpenTargets` (`opentargets::drug`) drug indications.
pub fn check_chembl_and_ot_indications(
    drug: &DrugSpec,
    disease: &DiseaseSpec,
    store: &SnapshotStore,
) -> Result<IndicationAudit, EurekaError> {
    let cid = drug.chembl_id.as_ref();
    let mol = store
        .read_verified_json(&format!("chembl::molecule::{cid}"), true)?
        .unwrap_or(Value::Null);
    let parent_cid = canonical_chembl_parent(&mol, cid);
    let mut cids = BTreeSet::new();
    cids.insert(cid);
    cids.insert(parent_cid);

    let matcher = DiseaseIndicationMatcher::new(disease);
    let mut text_scratch = String::with_capacity(128);
    let mut audit = IndicationAudit::default();

    for tcid in &cids {
        if let Some(val) = store.read_verified_json(&format!("chembl::indication::{tcid}"), true)?
            && let Some(rows) = val.get("drug_indications").and_then(Value::as_array)
        {
            for r in rows {
                let efo_id = r.get("efo_id").and_then(Value::as_str).unwrap_or("");
                let efo_term = r.get("efo_term").and_then(Value::as_str).unwrap_or("");
                let mesh_head = r.get("mesh_heading").and_then(Value::as_str).unwrap_or("");
                if matcher.matches_row(&[efo_id], &[efo_term, mesh_head], &mut text_scratch) {
                    let phase = r
                        .get("max_phase_for_ind")
                        .and_then(json_as_f64)
                        .unwrap_or(0.0);
                    let label = format!("ChEMBL({tcid}):{efo_id}:{efo_term}:phase={phase}");
                    push_phase_bucket(&mut audit, phase, &label);
                }
            }
        }
        if let Some(val) = store.read_verified_json(&format!("opentargets::drug::{tcid}"), true)?
            && let Some(rows) = val
                .get("drug")
                .and_then(|d| d.get("indications"))
                .and_then(|i| i.get("rows"))
                .and_then(Value::as_array)
        {
            for r in rows {
                let did = r
                    .get("disease")
                    .and_then(|d| d.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let dname = r
                    .get("disease")
                    .and_then(|d| d.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if matcher.matches_row(&[did], &[dname], &mut text_scratch) {
                    let phase = parse_ot_clinical_phase(r).unwrap_or(0.0);
                    let stage = r
                        .get("maxClinicalStage")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    let label = format!("OpenTargets({tcid}):{did}:{dname}:{stage}");
                    push_phase_bucket(&mut audit, phase, &label);
                }
            }
        }
    }
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_ontology_id_edge_and_fuzz_cases() {
        assert!(eq_norm_ontology_id("MONDO:0010726", "MONDO_0010726"));
        assert!(eq_norm_ontology_id("  MoNdO:_0010726 ", "mondo0010726"));
        assert!(eq_norm_ontology_id("Orphanet_1234", "orphanet:1234"));
        assert!(!eq_norm_ontology_id("", ""));
        assert!(!eq_norm_ontology_id(":::_", "::"));
        assert!(!eq_norm_ontology_id("   ", "___"));
        assert!(!eq_norm_ontology_id("MONDO:001", "MONDO:0010"));
        assert!(!eq_norm_ontology_id("EFO:0001", "EFO:0002"));
        assert!(!eq_norm_ontology_id("MONDO:β", "MONDO:b"));
        assert!(eq_norm_ontology_id("MONDO:β1", "mondo_β1"));
    }

    #[test]
    fn disease_indication_matcher_rejects_short_false_substrings_and_cross_field_joins() {
        let short_dis = DiseaseSpec {
            disease_id: "cad_dis".into(),
            mondo_id: "MONDO_9999".into(),
            name: "CAD".into(),
            panel: None,
            pubmed_query_terms: "\"CAD\"".into(),
            ct_condition: None,
            orphanet_id: Some("ORPHA:555".into()),
            efo_id: Some("EFO:0009".into()),
            causal_genes: Vec::new(),
            causal_genes_hint: Vec::new(),
        };
        let m_short = DiseaseIndicationMatcher::new(&short_dis);
        let mut buf = String::new();
        assert!(!m_short.matches_row(&["MONDO:0001"], &["CAD syndrome variant"], &mut buf));
        assert!(!m_short.matches_row(&["MONDO:0001"], &["CADASIL"], &mut buf));
        assert!(m_short.matches_row(&["EFO_0009"], &["unrelated"], &mut buf));
        assert!(m_short.matches_row(&["orpha:555"], &["unrelated"], &mut buf));
        assert!(m_short.matches_row(&[], &["  cad "], &mut buf));

        let long_dis = DiseaseSpec {
            disease_id: "at_dis".into(),
            mondo_id: "MONDO_0008840".into(),
            name: "Ataxia telangiectasia".into(),
            panel: None,
            pubmed_query_terms: "\"ataxia telangiectasia\"".into(),
            ct_condition: None,
            orphanet_id: None,
            efo_id: None,
            causal_genes: Vec::new(),
            causal_genes_hint: Vec::new(),
        };
        let m_long = DiseaseIndicationMatcher::new(&long_dis);
        assert!(!m_long.matches_row(&[], &["Ataxia", "Telangiectasia"], &mut buf));
        assert!(m_long.matches_row(&[], &["Ataxia telangiectasia (disorder)"], &mut buf));
    }

    #[test]
    fn check_indications_fails_closed_on_degraded_upstream_snapshot()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::TempDir::new()?;
        let snap_root = tmp.path().join("snaps");
        let (sha, blob) = crate::gate1_snapshot::write_atomic_snapshot_blob(&snap_root, b"{}")?;
        let rel = blob
            .strip_prefix(tmp.path())?
            .to_string_lossy()
            .into_owned();
        let man_path = tmp.path().join("manifest.json");
        std::fs::write(
            &man_path,
            serde_json::to_vec(&serde_json::json!({
                "schema": "cs-eureka/snapshot-manifest/v2",
                "protocol_sha256": "x",
                "entries": {
                    "opentargets::drug::C_FAIL": {
                        "source_id": "opentargets",
                        "query_key": "opentargets::drug::C_FAIL",
                        "sha256": sha.as_ref(),
                        "rel_path": rel,
                        "bytes": 2,
                        "ok": false
                    }
                }
            }))?,
        )?;
        let store = SnapshotStore::open_readonly(tmp.path(), &man_path)?;
        let dr = DrugSpec {
            drug_id: "d".into(),
            chembl_id: "C_FAIL".into(),
            first_approval_year: None,
            inchikey: None,
            original_indication: None,
            panel: None,
            pubchem_cid: None,
            search_terms: Vec::new(),
        };
        let ds = DiseaseSpec {
            disease_id: "dis".into(),
            mondo_id: "MONDO_1".into(),
            name: "Dis".into(),
            panel: None,
            pubmed_query_terms: "Dis".into(),
            ct_condition: None,
            orphanet_id: None,
            efo_id: None,
            causal_genes: Vec::new(),
            causal_genes_hint: Vec::new(),
        };
        let err = check_chembl_and_ot_indications(&dr, &ds, &store)
            .err()
            .ok_or("ok=false indication must fail closed")?;
        assert_eq!(err.exit_code(), crate::schema::EurekaExitCode::GateBlocked);
        Ok(())
    }
}
