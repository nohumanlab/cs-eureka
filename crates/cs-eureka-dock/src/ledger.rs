//! Single-Writer `flock` Integration with `eureka.db` (`Gate 2` + `p4b` Calibration Lock).

use std::path::Path;

use cs_eureka_core::cli_helpers::{now_unix_nanos, now_utc_unix};
use cs_eureka_core::gate0_biosecurity::{evaluate_gate0_protocol_json, read_regular_file_bounded};
use cs_eureka_core::gate2_ledger::{
    EurekaLedgerReader, EurekaLedgerWriter, ProtocolRegistrationCheck,
};
use cs_eureka_core::schema::{
    DiscoveryTrack, EurekaError, MAX_INPUT_BYTES, MAX_SNAPSHOT_BYTES, ModalityScope,
    scan_firewall_markers, sha256_hex, validate_t_cut_prefix, validate_t_cut_with_year,
};
use cs_eureka_policy::run_contract::RUN_CONTRACT_SCHEMA;

use crate::gates::{Track2CalibrationCert, Track2ProtocolV1, validate_protocol_integrity};

/// Canonical Track 2 calibration protocol ID in `eureka.db`.
pub const DEFAULT_TRACK2_PROTOCOL_ID: &str = "p4_track2_cal_v1";
/// Canonical Track 2 discovery track in `eureka.db`.
pub const TRACK2_DISCOVERY_TRACK: DiscoveryTrack = DiscoveryTrack::DrugRepurposingRareDisease;
/// Canonical Track 2 modality scope in `eureka.db`.
pub const TRACK2_MODALITY_SCOPE: ModalityScope = ModalityScope::Track1BOffTargetDocking;

/// Parses a `--manifest` JSON file fail-closed and extracts `(sha256, entry_count)` (`> 0`).
pub fn parse_seal_manifest_metadata(raw: &[u8]) -> Result<(Box<str>, usize), EurekaError> {
    let val: serde_json::Value = serde_json::from_slice(raw).map_err(|err| {
        EurekaError::MalformedPayload(format!("manifest JSON invalid: {err}").into_boxed_str())
    })?;
    let count = if let Some(n_val) = val.get("entry_count") {
        let n = n_val.as_u64().ok_or_else(|| {
            EurekaError::MalformedPayload(
                "manifest `entry_count` must be a non-negative integer".into(),
            )
        })?;
        usize::try_from(n).map_err(|_| {
            EurekaError::MalformedPayload("manifest `entry_count` overflows usize".into())
        })?
    } else if let Some(jobs_val) = val.get("jobs") {
        let jobs = jobs_val.as_array().ok_or_else(|| {
            EurekaError::MalformedPayload("manifest `jobs` must be a JSON array".into())
        })?;
        jobs.len()
    } else {
        return Err(EurekaError::MalformedPayload(
            "manifest missing `entry_count` or `jobs` array".into(),
        ));
    };
    if count == 0 {
        return Err(EurekaError::MalformedPayload(
            "manifest entry count must be > 0".into(),
        ));
    }
    Ok((sha256_hex(raw), count))
}

/// Parses and Gate-0/Track-2 validates a pre-registered `Track2ProtocolV1` file.
pub fn load_verified_track2_protocol(
    proto_path: &Path,
    protocol_id: &str,
) -> Result<(Vec<u8>, Track2ProtocolV1, DiscoveryTrack), EurekaError> {
    let raw = read_regular_file_bounded(proto_path, MAX_INPUT_BYTES)?;
    let (proto_text, proto_val, track) = evaluate_gate0_protocol_json(None, protocol_id, &raw)?;
    let proto: Track2ProtocolV1 = serde_json::from_str(proto_text).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("invalid Track2ProtocolV1 JSON: {err}").into_boxed_str(),
        )
    })?;
    let _ = validate_t_cut_with_year(&proto.t_cut, proto.t_cut_year)?;
    let _ = proto_val;
    validate_protocol_integrity(&proto)?;
    Ok((raw, proto, track))
}

/// Pre-registers Track 2 PDB IDs, pH 7.4 protomers, and matched decoys in `eureka.db` (`flock`).
pub fn register_track2_protocol(
    db_path: &Path,
    protocol_id: &str,
    proto_path: &Path,
) -> Result<(Box<str>, Box<str>), EurekaError> {
    let (raw, proto, track) = load_verified_track2_protocol(proto_path, protocol_id)?;
    let proto_sha = sha256_hex(&raw);
    let rc_sha = sha256_hex(RUN_CONTRACT_SCHEMA.as_bytes());
    let spec_str = std::str::from_utf8(&raw).map_err(|err| {
        EurekaError::MalformedPayload(format!("protocol UTF-8 error: {err}").into_boxed_str())
    })?;
    let writer = EurekaLedgerWriter::open_exclusive(db_path)?;
    let rec_hash = writer.record_protocol_registration(
        protocol_id,
        track,
        &proto.t_cut,
        &proto_sha,
        &rc_sha,
        spec_str,
        &now_utc_unix(),
    )?;
    Ok((proto_sha, rec_hash))
}

/// Verifies pre-registration and seals `Track2CalibrationCert` into `eureka.db` (`single-writer` + `flock`).
pub fn seal_track2_calibration(
    db_path: &Path,
    protocol_id: &str,
    proto_path: &Path,
    manifest_sha256: &str,
    entry_count: usize,
    cert: &Track2CalibrationCert,
) -> Result<(Box<str>, Box<str>), EurekaError> {
    let (raw, proto, track) = load_verified_track2_protocol(proto_path, protocol_id)?;
    let proto_sha = sha256_hex(&raw);
    let cert_json = serde_json::to_string(cert).map_err(|err| {
        EurekaError::MalformedPayload(format!("cert serialize error: {err}").into_boxed_str())
    })?;
    let ts = now_utc_unix();
    let nonce = now_unix_nanos();
    let man_prefix = manifest_sha256.get(..12).unwrap_or(manifest_sha256);
    let manifest_id = format!("man_{man_prefix}_{nonce}");
    let eval_id = format!(
        "eval_{protocol_id}_{}_{nonce}",
        TRACK2_MODALITY_SCOPE.as_str()
    );
    let cert_id = format!(
        "cert_{protocol_id}_{}_{nonce}",
        TRACK2_MODALITY_SCOPE.as_str()
    );

    let writer = EurekaLedgerWriter::open_exclusive(db_path)?;
    writer.with_immediate_tx(|tx| {
        tx.verify_registered_protocol(protocol_id, track, &proto.t_cut, &proto_sha)?;
        let _ = tx.record_snapshot_manifest(
            &manifest_id,
            protocol_id,
            manifest_sha256,
            entry_count,
            &proto.autodock_gpu_commit,
            &ts,
        )?;
        let eval_hash = tx.record_evaluation(
            &eval_id,
            protocol_id,
            TRACK2_MODALITY_SCOPE,
            &cert.results_sha256,
            &cert_json,
            &ts,
        )?;
        let cert_hash = tx.record_calibration_cert(
            &cert_id,
            protocol_id,
            track,
            TRACK2_MODALITY_SCOPE,
            &proto.t_cut,
            &cert.verdict,
            &cert.cert_sha256,
            &cert.results_sha256,
            &cert_json,
            &ts,
        )?;
        Ok((eval_hash, cert_hash))
    })
}

/// Fail-closed `ExitCode 4` lock blocking exploratory `p4c` scoring until Track 2 calibration passes.
pub fn require_track2_calibration_pass(db_path: &Path) -> Result<Box<str>, EurekaError> {
    let db_str = db_path.to_string_lossy();
    let reader = EurekaLedgerReader::open_readonly(&db_str)?;
    reader.require_calibration_pass(TRACK2_DISCOVERY_TRACK, TRACK2_MODALITY_SCOPE)
}

/// Receipt returned by `record_p4c_evaluation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P4cLedgerReceipt {
    pub eval_id: Box<str>,
    pub manifest_record_hash: Box<str>,
    pub eval_record_hash: Box<str>,
    pub results_sha256: Box<str>,
    pub calibration_cert_id: Box<str>,
}

struct VerifiedP4cProtocol {
    track: DiscoveryTrack,
    t_cut: Box<str>,
    proto_sha: Box<str>,
    autodock_commit: Box<str>,
}

fn load_verified_p4c_protocol(
    protocol_id: &str,
    proto_path: &Path,
) -> Result<VerifiedP4cProtocol, EurekaError> {
    let proto_raw = read_regular_file_bounded(proto_path, MAX_INPUT_BYTES)?;
    let (_proto_text, proto_val, track) =
        evaluate_gate0_protocol_json(None, protocol_id, &proto_raw)?;
    let t_cut = proto_val
        .get("t_cut")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            EurekaError::MalformedPayload("p4c protocol missing string `t_cut`".into())
        })?;
    if let Some(year_val) = proto_val.get("t_cut_year") {
        let raw_year = year_val.as_i64().ok_or_else(|| {
            EurekaError::MalformedPayload("p4c protocol `t_cut_year` must be an integer".into())
        })?;
        let year_i32 = i32::try_from(raw_year).map_err(|_| {
            EurekaError::MalformedPayload("p4c protocol `t_cut_year` out of i32 bounds".into())
        })?;
        let _ = validate_t_cut_with_year(t_cut, year_i32)?;
    } else {
        let _ = validate_t_cut_prefix(t_cut)?;
    }
    let autodock_commit = proto_val
        .get("autodock_gpu_commit")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or_else(|| {
            EurekaError::MalformedPayload("p4c protocol missing valid `autodock_gpu_commit`".into())
        })?;
    Ok(VerifiedP4cProtocol {
        track,
        t_cut: t_cut.into(),
        proto_sha: sha256_hex(&proto_raw),
        autodock_commit: autodock_commit.into(),
    })
}

fn load_and_verify_p4c_summary(
    protocol_id: &str,
    summary_path: &Path,
) -> Result<(Box<str>, Box<str>), EurekaError> {
    let sum_raw = read_regular_file_bounded(summary_path, MAX_SNAPSHOT_BYTES)?;
    let sum_str = std::str::from_utf8(&sum_raw).map_err(|err| {
        EurekaError::MalformedPayload(format!("p4c summary UTF-8 error: {err}").into_boxed_str())
    })?;
    if let Some(marker) = scan_firewall_markers(sum_str) {
        return Err(EurekaError::MalformedPayload(
            format!("p4c summary DLP violation: {marker}").into_boxed_str(),
        ));
    }
    let sum_val: serde_json::Value = serde_json::from_str(sum_str).map_err(|err| {
        EurekaError::MalformedPayload(format!("p4c summary invalid JSON: {err}").into_boxed_str())
    })?;
    let sum_pid = sum_val
        .get("protocol_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            EurekaError::MalformedPayload("p4c summary missing string `protocol_id`".into())
        })?;
    if sum_pid != protocol_id {
        return Err(EurekaError::MalformedPayload(
            format!("p4c summary protocol_id `{sum_pid}` does not match `{protocol_id}`")
                .into_boxed_str(),
        ));
    }
    let results_val = sum_val
        .get("results")
        .ok_or_else(|| EurekaError::MalformedPayload("p4c summary missing `results`".into()))?;
    let declared_sha = sum_val
        .get("results_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            EurekaError::MalformedPayload("p4c summary missing string `results_sha256`".into())
        })?;
    let canonical_results = serde_json::to_vec(results_val).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("p4c summary results canonicalize failed: {err}").into_boxed_str(),
        )
    })?;
    let computed_sha = sha256_hex(&canonical_results);
    if declared_sha != computed_sha.as_ref() {
        return Err(EurekaError::ChainTamper(
            format!(
                "p4c summary results_sha256 mismatch: declared={declared_sha} computed={computed_sha}"
            )
            .into_boxed_str(),
        ));
    }
    let compact_summary = serde_json::to_string(&sum_val).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("p4c summary serialize failed: {err}").into_boxed_str(),
        )
    })?;
    Ok((computed_sha, compact_summary.into_boxed_str()))
}

/// Validates and records an exploratory `p4c` Track 2 refinement evaluation into `eureka.db`.
///
/// Enforces fail-closed `p4b` calibration lock, pre-registered protocol hash match, DLP screening,
/// and canonical `results_sha256` verification without modifying `calibration_certs`.
pub fn record_p4c_evaluation(
    db_path: &Path,
    protocol_id: &str,
    proto_path: &Path,
    manifest_sha256: &str,
    entry_count: usize,
    summary_path: &Path,
) -> Result<P4cLedgerReceipt, EurekaError> {
    if entry_count == 0 {
        return Err(EurekaError::MalformedPayload(
            "manifest entry count must be > 0".into(),
        ));
    }
    let verified_proto = load_verified_p4c_protocol(protocol_id, proto_path)?;
    let (computed_sha, compact_summary) = load_and_verify_p4c_summary(protocol_id, summary_path)?;

    let ts = now_utc_unix();
    let nonce = now_unix_nanos();
    let man_prefix = manifest_sha256.get(..12).unwrap_or(manifest_sha256);
    let manifest_id = format!("man_{man_prefix}_{nonce}");
    let eval_id = format!(
        "eval_{protocol_id}_{}_{nonce}",
        TRACK2_MODALITY_SCOPE.as_str()
    );

    let writer = EurekaLedgerWriter::open_exclusive(db_path)?;
    let (cert_id, man_hash, eval_hash) = writer.with_immediate_tx(|tx| {
        let cid = tx.verify_calibration_and_protocol(
            verified_proto.track,
            TRACK2_MODALITY_SCOPE,
            ProtocolRegistrationCheck {
                protocol_id,
                track: verified_proto.track,
                t_cut: &verified_proto.t_cut,
                protocol_sha256: &verified_proto.proto_sha,
            },
        )?;
        let mh = tx.record_snapshot_manifest(
            &manifest_id,
            protocol_id,
            manifest_sha256,
            entry_count,
            &verified_proto.autodock_commit,
            &ts,
        )?;
        let eh = tx.record_evaluation(
            &eval_id,
            protocol_id,
            TRACK2_MODALITY_SCOPE,
            &computed_sha,
            &compact_summary,
            &ts,
        )?;
        Ok((cid, mh, eh))
    })?;

    Ok(P4cLedgerReceipt {
        eval_id: eval_id.into_boxed_str(),
        manifest_record_hash: man_hash,
        eval_record_hash: eval_hash,
        results_sha256: computed_sha,
        calibration_cert_id: cert_id,
    })
}
