//! Gate 1: Content-Addressed Snapshot Store, `IdCrosswalkV1`, 7 Empirical `p1` Fixes,
//! `0600` Credential Isolation, and Sandboxed `uv` Bridge Runner.

pub mod bridge;

pub use bridge::{BridgeTransportEnvelope, invoke_sandboxed_uv_bridge, load_0600_secret_key};

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate0_biosecurity::{ensure_safe_dir_no_symlink, read_regular_file_bounded};
use crate::schema::{EurekaError, MAX_SNAPSHOT_BYTES, sha256_hex};

static SNAPSHOT_PART_SEQ: AtomicU64 = AtomicU64::new(0);

/// `OpenTargets` datasources strictly banned from blinded `Gate 3` scoring (`p1` leakage audit).
pub const BANNED_OT_DATASOURCES: &[&str] = &[
    "chembl",
    "clinical_precedence",
    "europepmc",
    "impc",
    "expression_atlas",
    "eva",
];

/// Default curated Mendelian/driver datasources permitted under `<= T_cut`.
pub const DEFAULT_MENDELIAN_DATASOURCES: &[&str] = &[
    "orphanet",
    "gene2phenotype",
    "genomics_england",
    "uniprot_variants",
    "clingen",
    "uniprot_literature",
    "eva_somatic",
    "cancer_gene_census",
    "intogen",
];

/// Canonical cross-database identifier mapping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdCrosswalkV1 {
    pub symbol: Box<str>,
    pub uniprot_id: Option<Box<str>>,
    pub ensembl_id: Option<Box<str>>,
    pub chembl_id: Option<Box<str>>,
    pub parent_chembl_id: Option<Box<str>>,
    pub pubchem_cid: Option<u64>,
    pub inchikey: Option<Box<str>>,
    pub mondo_id: Option<Box<str>>,
    pub efo_id: Option<Box<str>>,
    pub orphanet_id: Option<Box<str>>,
    pub rsid: Option<Box<str>>,
    pub clinvar_id: Option<Box<str>>,
    #[serde(default)]
    pub aliases: Vec<Box<str>>,
}

/// Single content-addressed entry in `snapshot_manifest.*.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub source_id: Box<str>,
    pub query_key: Box<str>,
    pub sha256: Box<str>,
    pub rel_path: Box<str>,
    pub bytes: usize,
    #[serde(default)]
    pub collected_utc: Box<str>,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub license_terms_url: Box<str>,
    #[serde(default)]
    pub license_tag: Option<Box<str>>,
    #[serde(default)]
    pub command: Box<str>,
}

/// Content-addressed snapshot manifest compatible with `p1-calibration/snapshot_manifest.v2.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub schema: Box<str>,
    pub protocol_sha256: Box<str>,
    #[serde(default)]
    pub science_skills_commit: Box<str>,
    #[serde(default)]
    pub inherited_v1_entries: Option<usize>,
    pub entries: BTreeMap<Box<str>, SnapshotEntry>,
}

/// Read-only content-addressed snapshot store (`O_NOFOLLOW` + SHA-256 verification).
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    root_dir: PathBuf,
    manifest: SnapshotManifest,
    manifest_sha256: Box<str>,
}

impl SnapshotStore {
    /// Opens an existing snapshot directory and verifies manifest integrity (`ExitCode 3/5`).
    pub fn open_readonly(root_dir: &Path, manifest_path: &Path) -> Result<Self, EurekaError> {
        let raw = read_regular_file_bounded(manifest_path, MAX_SNAPSHOT_BYTES).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!(
                    "cannot open snapshot manifest {}: {err}",
                    manifest_path.display()
                )
                .into_boxed_str(),
            )
        })?;
        let manifest_sha256 = sha256_hex(&raw);
        let manifest: SnapshotManifest = serde_json::from_slice(&raw).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("invalid snapshot manifest JSON: {err}").into_boxed_str(),
            )
        })?;
        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            manifest,
            manifest_sha256,
        })
    }

    /// Returns manifest reference.
    #[must_use]
    pub const fn manifest(&self) -> &SnapshotManifest {
        &self.manifest
    }

    /// Returns SHA-256 of the loaded manifest file.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Returns all entry keys matching `prefix` in deterministic sorted order.
    #[must_use]
    pub fn keys_with_prefix(&self, prefix: &str) -> Vec<&str> {
        self.manifest
            .entries
            .keys()
            .filter(|k| k.starts_with(prefix))
            .map(Box::as_ref)
            .collect()
    }

    /// Reads and SHA-256-verifies a snapshot entry; returns `Ok(None)` when absent.
    pub fn read_verified_bytes(
        &self,
        key: &str,
        require_ok: bool,
    ) -> Result<Option<Vec<u8>>, EurekaError> {
        let Some(entry) = self.manifest.entries.get(key) else {
            return Ok(None);
        };
        if require_ok && !entry.ok {
            return Err(EurekaError::GateBlocked(
                format!("required snapshot `{key}` recorded ok=false").into_boxed_str(),
            ));
        }
        let rel = Path::new(entry.rel_path.as_ref());
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(EurekaError::ChainTamper(
                format!("unsafe rel_path for snapshot `{key}`").into_boxed_str(),
            ));
        }
        let full = self.root_dir.join(rel);
        let canon_root = fs::canonicalize(&self.root_dir).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("snapshot root canonicalize failed: {err}").into_boxed_str(),
            )
        })?;
        let canon_full = fs::canonicalize(&full).map_err(|err| {
            EurekaError::ChainTamper(
                format!("snapshot `{key}` canonicalize failed: {err}").into_boxed_str(),
            )
        })?;
        if !canon_full.starts_with(&canon_root) {
            return Err(EurekaError::ChainTamper(
                format!("snapshot `{key}` escapes canonical root_dir via symlink").into_boxed_str(),
            ));
        }
        let bytes = read_regular_file_bounded(&full, MAX_SNAPSHOT_BYTES).map_err(|err| {
            EurekaError::ChainTamper(format!("snapshot `{key}` unreadable: {err}").into_boxed_str())
        })?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha.as_ref() != entry.sha256.as_ref() {
            return Err(EurekaError::ChainTamper(
                format!(
                    "snapshot `{key}` SHA-256 mismatch: {actual_sha} != {}",
                    entry.sha256
                )
                .into_boxed_str(),
            ));
        }
        Ok(Some(bytes))
    }

    /// Reads and parses a verified JSON snapshot entry.
    pub fn read_verified_json(
        &self,
        key: &str,
        require_ok: bool,
    ) -> Result<Option<Value>, EurekaError> {
        let Some(bytes) = self.read_verified_bytes(key, require_ok)? else {
            return Ok(None);
        };
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("invalid JSON in snapshot `{key}`: {err}").into_boxed_str(),
            )
        })?;
        Ok(Some(parsed))
    }

    /// Verifies SHA-256 integrity of every blob listed in the manifest (`offline replay`).
    pub fn verify_all_blobs(&self) -> Result<usize, EurekaError> {
        let mut count = 0_usize;
        for key in self.manifest.entries.keys() {
            let _ = self.read_verified_bytes(key, false)?;
            count += 1;
        }
        Ok(count)
    }
}

/// Atomically writes a content-addressed snapshot blob (`O_DIRECTORY | O_NOFOLLOW`, `.part`, `sync_data`, `rename`).
pub fn write_atomic_snapshot_blob(
    snapshots_dir: &Path,
    raw_bytes: &[u8],
) -> Result<(Box<str>, PathBuf), EurekaError> {
    if raw_bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(EurekaError::MalformedPayload(
            format!("snapshot exceeds MAX_SNAPSHOT_BYTES ({MAX_SNAPSHOT_BYTES})").into_boxed_str(),
        ));
    }
    let sha = sha256_hex(raw_bytes);
    let shard_dir = snapshots_dir.join(&sha[..2]);
    ensure_safe_dir_no_symlink(&shard_dir)?;

    let target = shard_dir.join(format!("{sha}.json"));
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(EurekaError::ConfigOrReplica(
                format!(
                    "snapshot target `{}` is not a regular file",
                    target.display()
                )
                .into_boxed_str(),
            ));
        }
        let existing = read_regular_file_bounded(&target, MAX_SNAPSHOT_BYTES)?;
        if sha256_hex(&existing).as_ref() == sha.as_ref() {
            return Ok((sha, target));
        }
    }
    let seq = SNAPSHOT_PART_SEQ.fetch_add(1, Ordering::Relaxed);
    let part = shard_dir.join(format!(".part_{sha}_{}_{seq}", std::process::id()));
    let mut part_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&part)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("failed creating temp snapshot {}: {err}", part.display()).into_boxed_str(),
            )
        })?;
    part_file.write_all(raw_bytes).map_err(|err| {
        let _ = fs::remove_file(&part);
        EurekaError::ConfigOrReplica(format!("snapshot write error: {err}").into_boxed_str())
    })?;
    part_file.sync_data().map_err(|err| {
        let _ = fs::remove_file(&part);
        EurekaError::ConfigOrReplica(format!("snapshot sync_data error: {err}").into_boxed_str())
    })?;
    fs::rename(&part, &target).map_err(|err| {
        let _ = fs::remove_file(&part);
        EurekaError::ConfigOrReplica(format!("snapshot rename error: {err}").into_boxed_str())
    })?;
    Ok((sha, target))
}

/// Fix 1: Normalizes salt forms to `molecule_hierarchy.parent_chembl_id` when present.
#[must_use]
pub fn canonical_chembl_parent<'a>(mol_json: &'a Value, fallback_cid: &'a str) -> &'a str {
    mol_json
        .get("molecule_hierarchy")
        .and_then(|h| h.get("parent_chembl_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_cid)
}

/// Fix 2: Strict single-ingredient filter for openFDA drug labels (rejects combo labels like `Synjardy`).
#[must_use]
pub fn is_single_ingredient_openfda_label(label_entry: &Value) -> bool {
    let Some(openfda) = label_entry.get("openfda") else {
        return false;
    };
    let subs: Vec<&str> = openfda
        .get("substance_name")
        .and_then(Value::as_array)
        .map_or_default(|arr| arr.iter().filter_map(Value::as_str).collect());
    if !subs.is_empty() {
        return subs.len() == 1 && !has_combo_delimiter(subs[0]);
    }
    let gens: Vec<&str> = openfda
        .get("generic_name")
        .and_then(Value::as_array)
        .map_or_default(|arr| arr.iter().filter_map(Value::as_str).collect());
    gens.len() == 1 && !has_combo_delimiter(gens[0])
}

fn has_combo_delimiter(raw: &str) -> bool {
    let upper = raw.to_ascii_uppercase();
    upper.contains(" AND ") || upper.contains(',') || upper.contains('/') || upper.contains('+')
}

/// Extracts `(routes, has_boxed_warning, single_label_count)` from single-ingredient openFDA labels.
#[must_use]
pub fn extract_openfda_single_ingredient_safety(
    fda_json: &Value,
) -> (BTreeSet<Box<str>>, bool, usize) {
    let mut routes = BTreeSet::new();
    let mut has_boxed = false;
    let mut single_count = 0_usize;
    let Some(results) = fda_json.get("results").and_then(Value::as_array) else {
        return (routes, has_boxed, single_count);
    };
    for entry in results {
        if !is_single_ingredient_openfda_label(entry) {
            continue;
        }
        single_count += 1;
        if let Some(route_arr) = entry
            .get("openfda")
            .and_then(|o| o.get("route"))
            .and_then(Value::as_array)
        {
            for r in route_arr.iter().filter_map(Value::as_str) {
                routes.insert(r.to_ascii_uppercase().into_boxed_str());
            }
        }
        let boxed_non_empty = entry.get("boxed_warning").is_some_and(|bw| match bw {
            Value::Array(a) => !a.is_empty(),
            Value::String(s) => !s.trim().is_empty(),
            Value::Bool(b) => *b,
            _ => false,
        });
        if boxed_non_empty {
            has_boxed = true;
        }
    }
    (routes, has_boxed, single_count)
}

/// Fix 3: Reads `OpenTargets` `drug.drugWarnings` (replacing invalid `blackBoxWarning` field).
#[must_use]
pub fn has_ot_black_box_warning(ot_drug_json: &Value) -> bool {
    let Some(drug) = ot_drug_json.get("drug") else {
        return false;
    };
    if let Some(warnings) = drug.get("drugWarnings").and_then(Value::as_array)
        && warnings.iter().any(|w| {
            w.get("warningType")
                .and_then(Value::as_str)
                .is_some_and(|wt| wt.to_ascii_lowercase().contains("black box"))
        })
    {
        return true;
    }
    drug.get("blackBoxWarning")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Fix 5: Builds Europe PMC query preserving closed-access journals (`OPEN_ACCESS:y OR OPEN_ACCESS:n`).
#[must_use]
pub fn build_europepmc_query(core_query: &str, preprint_only: bool) -> String {
    if preprint_only {
        format!("({core_query}) AND SRC:PPR AND (OPEN_ACCESS:y OR OPEN_ACCESS:n)")
    } else {
        format!("({core_query}) AND (OPEN_ACCESS:y OR OPEN_ACCESS:n)")
    }
}

/// Fix 6: Expands deduplicated `Gate 4` causal-gene aliases (`IdCrosswalkV1` + disease terms).
#[must_use]
pub fn expand_causal_gene_aliases(
    disease_terms: &[Box<str>],
    mendelian_genes: &[Box<str>],
    crosswalks: &[IdCrosswalkV1],
) -> Vec<Box<str>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for term in disease_terms.iter().chain(mendelian_genes.iter()) {
        let trimmed = term.trim();
        if trimmed.len() >= 3 && seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.into());
        }
    }
    for cw in crosswalks {
        for candidate in std::iter::once(&cw.symbol).chain(cw.aliases.iter()) {
            let trimmed = candidate.trim();
            if trimmed.len() >= 3 && seen.insert(trimmed.to_ascii_lowercase()) {
                out.push(trimmed.into());
            }
        }
    }
    out
}
