//! One-way `0444` dropbox receipt exporter & verifier.
//!
//! Emits canonical domain-separated SHA-256 sealed `InvertedSteppingStoneV1` receipts
//! into `<workspace_root>/memory/eureka_receipts` (`EUREKA_RECEIPT_DROPBOX_REL`),
//! gated by `CS_EUREKA_RECEIPT_SPINE` (`tenet_spine_enabled_from_env()`), with `flock`-guarded
//! atomic `0444` writes, anchor-to-leaf no-symlink traversal, and recursive
//! decoded-JSON privacy firewall validation.

pub mod atomic_io;
pub mod pinned_fs;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use cs_eureka_policy::tenet::{
    EUREKA_RECEIPT_DROPBOX_REL, INVERTED_STEPPING_STONE_DOMAIN_V1,
    INVERTED_STEPPING_STONE_SCHEMA_V1, TENET_DROPBOX_FILE_MODE, TenetContractError,
    TenetPacketKind, is_valid_sha256_hex, validate_safe_relative_path,
    validate_tenet_envelope_guards,
};
use cs_eureka_policy::{MAX_RECEIPT_BYTES, tenet_spine_enabled_from_env};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::gate0_biosecurity::{read_fd_bounded, validate_identifier, validate_utf8_input};
use crate::gate2_ledger::reader::VerdictReceiptSource;
use crate::schema::{
    DiscoveryTrack, EurekaError, MAX_INPUT_BYTES, ModalityScope, scan_firewall_markers,
};
use atomic_io::{acquire_exclusive_in_dir_bounded, atomic_write_file_into_pinned_dir};
use pinned_fs::{
    companion_os_str, companion_path, create_and_pin_parent_nofollow,
    ensure_target_not_nonregular_or_symlink, open_or_create_subdirs_from_pinned,
    validate_safe_path_boundary, verify_path_hops,
};

static EUREKA_DROPBOX_TMP_NONCE: AtomicU64 = AtomicU64::new(0);
const MAX_TENET_JSON_DEPTH: usize = 128;
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const PPB_SCALE: f64 = 1_000_000_000.0;

/// Canonical `InvertedSteppingStoneV1` envelope exported from a verified `cs-eureka` verdict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EurekaSteppingStoneReceiptV1 {
    pub schema: Box<str>,
    pub packet_kind: Box<str>,
    pub auto_deploy: bool,
    pub packet_id: Box<str>,
    pub source_engine: Box<str>,
    pub protocol_id: Box<str>,
    pub track: DiscoveryTrack,
    pub modality_scope: ModalityScope,
    pub t_cut: Box<str>,
    pub verdict_id: Box<str>,
    pub pair_id: Box<str>,
    pub novelty_verdict: Box<str>,
    pub q_bh_fdr_ppb: u64,
    pub ledger_record_hash: Box<str>,
    pub weave_record_hash: Option<Box<str>>,
    pub dossier_sha256: Box<str>,
    pub created_utc: Box<str>,
    pub epistemic_hygiene: Box<str>,
    pub digest_sha256_hex: Box<str>,
}

/// Outcome of exporting a one-way receipt to `<workspace_root>/memory/eureka_receipts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TenetExportOutcome {
    Written {
        path: PathBuf,
        rel_path: Box<str>,
        packet_id: Box<str>,
        digest_sha256_hex: Box<str>,
        bytes_written: usize,
    },
    DryRun {
        target_path: PathBuf,
        rel_path: Box<str>,
        packet_id: Box<str>,
        digest_sha256_hex: Box<str>,
        bytes_planned: usize,
        packet: Box<EurekaSteppingStoneReceiptV1>,
    },
    DisabledByEnv,
}

fn map_tenet_err(err: TenetContractError) -> EurekaError {
    match err {
        TenetContractError::FirewallMarkerBlocked { marker } => EurekaError::MalformedPayload(
            format!("privacy firewall blocked marker `{marker}`").into_boxed_str(),
        ),
        TenetContractError::PayloadTooLarge {
            actual_bytes,
            max_bytes,
        } => EurekaError::MalformedPayload(
            format!("receipt {actual_bytes} bytes exceeds cap {max_bytes} bytes").into_boxed_str(),
        ),
        TenetContractError::UnknownSchema { .. }
        | TenetContractError::AutoDeployForbidden
        | TenetContractError::UnsafeRelativePath { .. }
        | TenetContractError::TurnstileThresholdViolated { .. }
        | TenetContractError::UnexpectedPacketKind { .. } => {
            EurekaError::ChainTamper(err.to_string().into_boxed_str())
        }
    }
}

fn constant_time_hex64_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != 64 || bb.len() != 64 {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn update_framed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn update_canonical_json_value(hasher: &mut Sha256, value: &Value) {
    match value {
        Value::Null => hasher.update(b"N"),
        Value::Bool(b) => hasher.update(if *b { b"T" } else { b"F" }),
        Value::Number(n) => {
            hasher.update(b"#");
            update_framed(hasher, n.to_string().as_bytes());
        }
        Value::String(s) => {
            hasher.update(b"S");
            update_framed(hasher, s.as_bytes());
        }
        Value::Array(items) => {
            hasher.update(b"[");
            hasher.update((items.len() as u64).to_le_bytes());
            for item in items {
                update_canonical_json_value(hasher, item);
            }
        }
        Value::Object(map) => {
            hasher.update(b"{");
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            hasher.update((sorted.len() as u64).to_le_bytes());
            for (k, v) in sorted {
                update_framed(hasher, k.as_bytes());
                update_canonical_json_value(hasher, v);
            }
        }
    }
}

/// Computes the canonical `INVERTED_STEPPING_STONE_DOMAIN_V1` SHA-256 hex digest over sorted
/// top-level envelope fields excluding `digest_sha256_hex`.
#[must_use]
pub fn compute_canonical_envelope_digest_hex(obj: &serde_json::Map<String, Value>) -> Box<str> {
    let mut hasher = Sha256::new();
    hasher.update(INVERTED_STEPPING_STONE_DOMAIN_V1);
    let sorted: BTreeMap<&str, &Value> = obj
        .iter()
        .filter(|(k, _)| k.as_str() != "digest_sha256_hex")
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    hasher.update((sorted.len() as u64).to_le_bytes());
    for (k, v) in sorted {
        update_framed(&mut hasher, k.as_bytes());
        update_canonical_json_value(&mut hasher, v);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.into_boxed_str()
}

struct JsonFirewallVisitor<'a> {
    depth: usize,
    blocked: &'a mut Option<&'static str>,
}

impl<'de> serde::de::DeserializeSeed<'de> for &mut JsonFirewallVisitor<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.depth > MAX_TENET_JSON_DEPTH {
            return Err(serde::de::Error::custom(
                "Tenet receipt JSON exceeds max nesting depth",
            ));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for &mut JsonFirewallVisitor<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<(), E> {
        if let Some(marker) = scan_firewall_markers(v) {
            *self.blocked = Some(marker);
            return Err(E::custom("privacy firewall blocked decoded JSON text"));
        }
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.depth += 1;
        while seq.next_element_seed(&mut *self)?.is_some() {}
        self.depth -= 1;
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.depth += 1;
        while map.next_key_seed(&mut *self)?.is_some() {
            map.next_value_seed(&mut *self)?;
        }
        self.depth -= 1;
        Ok(())
    }
}

fn scan_json_value_firewall(value: &Value, depth: usize) -> Result<(), EurekaError> {
    if depth > MAX_TENET_JSON_DEPTH {
        return Err(EurekaError::MalformedPayload(
            "Tenet receipt JSON exceeds max nesting depth".into(),
        ));
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(s) => scan_firewall_markers(s).map_or(Ok(()), |marker| {
            Err(EurekaError::MalformedPayload(
                format!("Cross-Cortex privacy firewall blocked JSON string `{marker}`")
                    .into_boxed_str(),
            ))
        }),
        Value::Array(items) => items
            .iter()
            .try_for_each(|i| scan_json_value_firewall(i, depth + 1)),
        Value::Object(map) => map.iter().try_for_each(|(k, v)| {
            if let Some(marker) = scan_firewall_markers(k) {
                return Err(EurekaError::MalformedPayload(
                    format!("Cross-Cortex privacy firewall blocked JSON key `{marker}`")
                        .into_boxed_str(),
                ));
            }
            scan_json_value_firewall(v, depth + 1)
        }),
    }
}

/// Performs raw + streaming `DeserializeSeed` + recursive `Value` Cross-Cortex DLP scan on JSON.
pub fn scan_decoded_json_firewall(raw: &str, raw_json: &Value) -> Result<(), EurekaError> {
    if let Some(marker) = scan_firewall_markers(raw) {
        return Err(EurekaError::MalformedPayload(
            format!("Cross-Cortex privacy firewall blocked raw marker `{marker}`").into_boxed_str(),
        ));
    }
    let mut blocked = None;
    let mut visitor = JsonFirewallVisitor {
        depth: 0,
        blocked: &mut blocked,
    };
    let mut de = serde_json::Deserializer::from_str(raw);
    let stream_res = serde::de::DeserializeSeed::deserialize(&mut visitor, &mut de);
    if let Some(marker) = blocked {
        return Err(EurekaError::MalformedPayload(
            format!("Cross-Cortex privacy firewall blocked decoded JSON `{marker}`")
                .into_boxed_str(),
        ));
    }
    stream_res.map_err(|err| {
        EurekaError::MalformedPayload(
            format!("invalid receipt JSON stream: {err}").into_boxed_str(),
        )
    })?;
    de.end().map_err(|err| {
        EurekaError::MalformedPayload(
            format!("trailing garbage after receipt JSON: {err}").into_boxed_str(),
        )
    })?;
    scan_json_value_firewall(raw_json, 0)
}

fn validate_safe_file_name(name: &str) -> Result<(), EurekaError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed != name
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b == 0 || b < 0x20)
        || !Path::new(trimmed)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return Err(EurekaError::MalformedPayload(
            format!("unsafe dropbox receipt filename `{name}` (must be plain `*.json`)")
                .into_boxed_str(),
        ));
    }
    if let Some(marker) = scan_firewall_markers(trimmed) {
        return Err(EurekaError::MalformedPayload(
            format!("privacy firewall blocked filename marker `{marker}`").into_boxed_str(),
        ));
    }
    Ok(())
}

fn sanitize_packet_id_component(raw: &str) -> Box<str> {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.into_boxed_str()
}

fn q_fdr_to_ppb(q_bh_fdr: f64) -> Result<u64, EurekaError> {
    if !q_bh_fdr.is_finite() || !(0.0..=1.0).contains(&q_bh_fdr) {
        return Err(EurekaError::MalformedPayload(
            "q_bh_fdr must be finite within [0.0, 1.0]".into(),
        ));
    }
    let scaled = (q_bh_fdr * PPB_SCALE).round().clamp(0.0, PPB_SCALE);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(scaled as u64)
}

impl EurekaSteppingStoneReceiptV1 {
    /// Builds and cryptographically seals a dropbox receipt from a verified `eureka.db` verdict.
    pub fn from_verdict_source(src: VerdictReceiptSource) -> Result<Self, EurekaError> {
        let _ = validate_identifier(&src.protocol_id)?;
        let _ = validate_identifier(&src.verdict_id)?;
        let _ = validate_identifier(&src.pair_id)?;
        let _ = validate_identifier(&src.novelty_verdict)?;
        let _ = validate_identifier(&src.t_cut)?;
        let _ = validate_identifier(&src.dossier_sha256)?;
        let _ = validate_identifier(&src.created_utc)?;

        if !is_valid_sha256_hex(&src.ledger_record_hash) {
            return Err(EurekaError::ChainTamper(
                "invalid lowercase 64-hex verdict ledger_record_hash".into(),
            ));
        }
        if let Some(wh) = &src.weave_record_hash
            && !is_valid_sha256_hex(wh)
        {
            return Err(EurekaError::ChainTamper(
                "invalid lowercase 64-hex weave_record_hash".into(),
            ));
        }

        let pid_part = sanitize_packet_id_component(&src.protocol_id);
        let vid_part = sanitize_packet_id_component(&src.verdict_id);
        let raw_pid = format!("eureka_{pid_part}_{vid_part}");
        let packet_id = validate_identifier(&raw_pid)?.into();
        let hygiene = if src.novelty_verdict.as_ref() == "FormallyProvenLean4" {
            "lean4_trust_0_verified"
        } else {
            "in_silico_separated_from_lean4"
        };

        let mut pkt = Self {
            schema: INVERTED_STEPPING_STONE_SCHEMA_V1.into(),
            packet_kind: "eureka_discovery_receipt".into(),
            auto_deploy: false,
            packet_id,
            source_engine: "cs-eureka".into(),
            protocol_id: src.protocol_id,
            track: src.track,
            modality_scope: src.modality_scope,
            t_cut: src.t_cut,
            verdict_id: src.verdict_id,
            pair_id: src.pair_id,
            novelty_verdict: src.novelty_verdict,
            q_bh_fdr_ppb: q_fdr_to_ppb(src.q_bh_fdr)?,
            ledger_record_hash: src.ledger_record_hash,
            weave_record_hash: src.weave_record_hash,
            dossier_sha256: src.dossier_sha256,
            created_utc: src.created_utc,
            epistemic_hygiene: hygiene.into(),
            digest_sha256_hex: Box::from(""),
        };
        let val = serde_json::to_value(&pkt).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("serialize receipt value failed: {err}").into_boxed_str(),
            )
        })?;
        let obj = val.as_object().ok_or_else(|| {
            EurekaError::MalformedPayload("receipt JSON root must be an object".into())
        })?;
        pkt.digest_sha256_hex = compute_canonical_envelope_digest_hex(obj);
        pkt.verify()?;
        Ok(pkt)
    }

    /// Default deterministic dropbox filename (`<packet_id>.json`).
    #[must_use]
    pub fn default_filename(&self) -> String {
        format!("{}.json", self.packet_id)
    }

    /// Verifies schema, `auto_deploy == false`, canonical SHA-256 digest, size cap, and DLP guards.
    pub fn verify(&self) -> Result<(), EurekaError> {
        if self.schema.as_ref() != INVERTED_STEPPING_STONE_SCHEMA_V1 {
            return Err(EurekaError::ChainTamper(
                format!(
                    "expected `{INVERTED_STEPPING_STONE_SCHEMA_V1}`, got `{}`",
                    self.schema
                )
                .into_boxed_str(),
            ));
        }
        if self.packet_kind.as_ref() != "eureka_discovery_receipt"
            || self.source_engine.as_ref() != "cs-eureka"
        {
            return Err(EurekaError::ChainTamper(
                "unexpected packet_kind or source_engine on EurekaSteppingStoneReceiptV1".into(),
            ));
        }
        let _ = validate_identifier(&self.packet_id)?;
        let _ = validate_identifier(&self.protocol_id)?;
        let _ = validate_identifier(&self.verdict_id)?;
        let _ = validate_identifier(&self.pair_id)?;
        if !is_valid_sha256_hex(&self.ledger_record_hash)
            || !is_valid_sha256_hex(&self.digest_sha256_hex)
        {
            return Err(EurekaError::ChainTamper(
                "invalid lowercase 64-hex hash in EurekaSteppingStoneReceiptV1".into(),
            ));
        }
        if let Some(wh) = &self.weave_record_hash
            && !is_valid_sha256_hex(wh)
        {
            return Err(EurekaError::ChainTamper(
                "invalid lowercase 64-hex weave_record_hash".into(),
            ));
        }
        let raw = serde_json::to_string(self).map_err(|err| {
            EurekaError::MalformedPayload(
                format!("serialize receipt failed: {err}").into_boxed_str(),
            )
        })?;
        let raw_json: Value = serde_json::from_str(&raw).map_err(|err| {
            EurekaError::MalformedPayload(format!("reparse receipt failed: {err}").into_boxed_str())
        })?;
        scan_decoded_json_firewall(&raw, &raw_json)?;
        let obj = raw_json.as_object().ok_or_else(|| {
            EurekaError::MalformedPayload("receipt JSON root must be an object".into())
        })?;
        let expected = compute_canonical_envelope_digest_hex(obj);
        if !constant_time_hex64_eq(&expected, &self.digest_sha256_hex) {
            return Err(EurekaError::ChainTamper(
                "EurekaSteppingStoneReceiptV1 SHA-256 digest mismatch".into(),
            ));
        }
        let kind = validate_tenet_envelope_guards(
            &self.schema,
            raw.len() as u64,
            self.auto_deploy,
            &raw,
            None,
        )
        .map_err(map_tenet_err)?;
        if kind != TenetPacketKind::InvertedSteppingStoneV1 {
            return Err(EurekaError::ChainTamper(
                "unexpected TenetPacketKind for EurekaSteppingStoneReceiptV1".into(),
            ));
        }
        Ok(())
    }
}

/// Exports `packet` into `<workspace_root>/memory/eureka_receipts/<file_name>` (`0444`, `flock`).
///
/// Honors `CS_EUREKA_RECEIPT_SPINE=off|0|false` as a clean zero-write `DisabledByEnv` no-op, and
/// returns `DryRun` without filesystem writes unless `live == true`.
pub fn export_eureka_receipt_dropbox(
    workspace_root: &Path,
    file_name_opt: Option<&str>,
    packet: &EurekaSteppingStoneReceiptV1,
    live: bool,
) -> Result<TenetExportOutcome, EurekaError> {
    export_eureka_receipt_dropbox_with_flag(
        workspace_root,
        file_name_opt,
        packet,
        live,
        tenet_spine_enabled_from_env(),
    )
}

/// Explicit-flag variant of [`export_eureka_receipt_dropbox`] for deterministic seam testing.
pub fn export_eureka_receipt_dropbox_with_flag(
    workspace_root: &Path,
    file_name_opt: Option<&str>,
    packet: &EurekaSteppingStoneReceiptV1,
    live: bool,
    spine_enabled: bool,
) -> Result<TenetExportOutcome, EurekaError> {
    export_eureka_receipt_dropbox_with_flag_and_lock_timeout(
        workspace_root,
        file_name_opt,
        packet,
        live,
        spine_enabled,
        DEFAULT_LOCK_TIMEOUT,
    )
}

fn serialize_and_guard_receipt(
    packet: &EurekaSteppingStoneReceiptV1,
    rel_path: &str,
) -> Result<Vec<u8>, EurekaError> {
    let mut payload = serde_json::to_vec_pretty(packet).map_err(|err| {
        EurekaError::MalformedPayload(format!("serialize receipt failed: {err}").into_boxed_str())
    })?;
    payload.push(b'\n');
    let payload_text = std::str::from_utf8(&payload).map_err(|err| {
        EurekaError::MalformedPayload(format!("non-UTF-8 JSON payload: {err}").into_boxed_str())
    })?;
    let payload_val: Value = serde_json::from_str(payload_text).map_err(|err| {
        EurekaError::MalformedPayload(format!("reparse payload failed: {err}").into_boxed_str())
    })?;
    scan_decoded_json_firewall(payload_text, &payload_val)?;

    let kind = validate_tenet_envelope_guards(
        &packet.schema,
        payload.len() as u64,
        packet.auto_deploy,
        payload_text,
        Some(rel_path),
    )
    .map_err(map_tenet_err)?;
    if kind != TenetPacketKind::InvertedSteppingStoneV1 {
        return Err(EurekaError::ChainTamper(
            "expected InvertedSteppingStoneV1 schema".into(),
        ));
    }
    Ok(payload)
}

/// Bounded-timeout variant of [`export_eureka_receipt_dropbox_with_flag`].
pub fn export_eureka_receipt_dropbox_with_flag_and_lock_timeout(
    workspace_root: &Path,
    file_name_opt: Option<&str>,
    packet: &EurekaSteppingStoneReceiptV1,
    live: bool,
    spine_enabled: bool,
    lock_timeout: Duration,
) -> Result<TenetExportOutcome, EurekaError> {
    if !spine_enabled {
        return Ok(TenetExportOutcome::DisabledByEnv);
    }

    validate_safe_path_boundary(workspace_root)?;
    packet.verify()?;

    let default_name = packet.default_filename();
    let file_name = file_name_opt.unwrap_or(&default_name);
    validate_safe_file_name(file_name)?;
    let rel_path = format!("{EUREKA_RECEIPT_DROPBOX_REL}/{file_name}");
    validate_safe_relative_path(&rel_path).map_err(map_tenet_err)?;

    let payload = serialize_and_guard_receipt(packet, &rel_path)?;
    let dropbox_dir = workspace_root.join(EUREKA_RECEIPT_DROPBOX_REL);
    let target_path = dropbox_dir.join(file_name);
    validate_safe_path_boundary(&target_path)?;
    ensure_target_not_nonregular_or_symlink(&target_path)?;

    if !live {
        return Ok(TenetExportOutcome::DryRun {
            target_path,
            rel_path: rel_path.into_boxed_str(),
            packet_id: packet.packet_id.clone(),
            digest_sha256_hex: packet.digest_sha256_hex.clone(),
            bytes_planned: payload.len(),
            packet: Box::new(packet.clone()),
        });
    }

    let root_fd = create_and_pin_parent_nofollow(workspace_root)?;
    let dir_fd = open_or_create_subdirs_from_pinned(
        root_fd,
        workspace_root,
        Path::new(EUREKA_RECEIPT_DROPBOX_REL),
    )?;
    let final_name = OsStr::new(file_name);
    let lock_name = companion_os_str(final_name, "lock");
    let lock_path = companion_path(&target_path, "lock");
    let _guard = acquire_exclusive_in_dir_bounded(&dir_fd, &lock_name, &lock_path, lock_timeout)?;

    validate_safe_path_boundary(&target_path)?;
    ensure_target_not_nonregular_or_symlink(&target_path)?;

    atomic_write_file_into_pinned_dir(
        &dir_fd,
        &dropbox_dir,
        final_name,
        &target_path,
        &payload,
        TENET_DROPBOX_FILE_MODE,
        &EUREKA_DROPBOX_TMP_NONCE,
    )?;

    Ok(TenetExportOutcome::Written {
        path: target_path,
        rel_path: rel_path.into_boxed_str(),
        packet_id: packet.packet_id.clone(),
        digest_sha256_hex: packet.digest_sha256_hex.clone(),
        bytes_written: payload.len(),
    })
}

fn open_verified_readonly_receipt_file(
    path: &Path,
    require_readonly_mode: bool,
) -> Result<fs::File, EurekaError> {
    let sym_meta = verify_path_hops(path)?;
    validate_safe_path_boundary(path)?;
    let canon = fs::canonicalize(path).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("canonicalize `{}` failed: {err}", path.display()).into_boxed_str(),
        )
    })?;
    if let Some(marker) = scan_firewall_markers(&canon.to_string_lossy()) {
        return Err(EurekaError::MalformedPayload(
            format!("Cross-Cortex privacy firewall blocked canonical marker `{marker}`")
                .into_boxed_str(),
        ));
    }
    let canon_meta = fs::symlink_metadata(&canon).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat canonical `{}` failed: {err}", canon.display()).into_boxed_str(),
        )
    })?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_file() {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "canonical receipt is symlink or non-regular: `{}`",
                path.display()
            )
            .into_boxed_str(),
        ));
    }
    #[cfg(unix)]
    {
        if pinned_fs::unix_dev_ino(&sym_meta) != pinned_fs::unix_dev_ino(&canon_meta) {
            return Err(EurekaError::ChainTamper(
                format!(
                    "TOCTOU inode mismatch before opening receipt `{}`",
                    path.display()
                )
                .into_boxed_str(),
            ));
        }
        if require_readonly_mode && (canon_meta.permissions().mode() & 0o222) != 0 {
            return Err(EurekaError::ChainTamper(
                format!(
                    "dropbox receipt `{}` must be read-only mode {:o}",
                    path.display(),
                    TENET_DROPBOX_FILE_MODE
                )
                .into_boxed_str(),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (&sym_meta, require_readonly_mode);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("open receipt `{}` failed: {err}", path.display()).into_boxed_str(),
        )
    })?;
    #[cfg(unix)]
    {
        let fd_meta = file.metadata().map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("fstat receipt `{}` failed: {err}", path.display()).into_boxed_str(),
            )
        })?;
        if pinned_fs::unix_dev_ino(&fd_meta) != pinned_fs::unix_dev_ino(&canon_meta) {
            return Err(EurekaError::ChainTamper(
                format!("TOCTOU inode mismatch opening receipt `{}`", path.display())
                    .into_boxed_str(),
            ));
        }
    }
    Ok(file)
}

fn parse_and_verify_receipt_str(raw: &str) -> Result<EurekaSteppingStoneReceiptV1, EurekaError> {
    let raw_json: Value = serde_json::from_str(raw).map_err(|err| {
        EurekaError::MalformedPayload(format!("invalid receipt JSON: {err}").into_boxed_str())
    })?;
    scan_decoded_json_firewall(raw, &raw_json)?;
    let obj = raw_json.as_object().ok_or_else(|| {
        EurekaError::MalformedPayload("receipt JSON root must be an object".into())
    })?;
    let schema = obj
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| EurekaError::MalformedPayload("receipt missing string `schema`".into()))?;
    let auto_deploy = obj
        .get("auto_deploy")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            EurekaError::MalformedPayload("receipt missing boolean `auto_deploy`".into())
        })?;
    let digest = obj
        .get("digest_sha256_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| EurekaError::ChainTamper("receipt missing `digest_sha256_hex`".into()))?;
    if raw.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(EurekaError::MalformedPayload(
            "receipt exceeds MAX_RECEIPT_BYTES".into(),
        ));
    }
    let kind = validate_tenet_envelope_guards(schema, raw.len() as u64, auto_deploy, raw, None)
        .map_err(map_tenet_err)?;
    if kind != TenetPacketKind::InvertedSteppingStoneV1 {
        return Err(EurekaError::ChainTamper(
            "unexpected schema kind in Eureka receipt".into(),
        ));
    }
    let expected = compute_canonical_envelope_digest_hex(obj);
    if !constant_time_hex64_eq(&expected, digest) {
        return Err(EurekaError::ChainTamper(
            "receipt digest_sha256_hex verification failed".into(),
        ));
    }
    let pkt: EurekaSteppingStoneReceiptV1 = serde_json::from_str(raw).map_err(|err| {
        EurekaError::MalformedPayload(format!("receipt schema mismatch: {err}").into_boxed_str())
    })?;
    pkt.verify()?;
    Ok(pkt)
}

/// Reads and cryptographically verifies an existing `0444` dropbox receipt (`O_NOFOLLOW | O_NONBLOCK`).
pub fn read_and_verify_eureka_receipt(
    path: &Path,
    require_readonly_mode: bool,
) -> Result<EurekaSteppingStoneReceiptV1, EurekaError> {
    let file = open_verified_readonly_receipt_file(path, require_readonly_mode)?;
    let raw_bytes = read_fd_bounded(file, MAX_INPUT_BYTES)?;
    let raw = validate_utf8_input(&raw_bytes)?;
    parse_and_verify_receipt_str(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_tenet_err_maps_turnstile_and_firewall_fail_closed() {
        let turnstile = map_tenet_err(TenetContractError::TurnstileThresholdViolated {
            reason: "excess delta",
        });
        assert!(matches!(turnstile, EurekaError::ChainTamper(_)));
        assert!(turnstile.to_string().contains("excess delta"));

        let firewall = map_tenet_err(TenetContractError::FirewallMarkerBlocked {
            marker: "secrets.db",
        });
        assert!(matches!(firewall, EurekaError::MalformedPayload(_)));
    }
}
