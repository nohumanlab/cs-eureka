//! Endpoint Policy SSOT Registry.
//!
//! Single table governing upstream biological/literature APIs, QPS rate caps,
//! credential transport policy, and `RedZoneUploadGate` enforcement (`foldseek`).

use serde::{Deserialize, Serialize};

use crate::schema::{
    BRIDGE_INNER_TIMEOUT_SECS, EurekaError, HTTP_REQUEST_TIMEOUT_SECS, UV_SUBPROCESS_TIMEOUT_SECS,
    scan_firewall_markers,
};

/// Transport mechanism used to reach a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportMode {
    RustNative,
    SandboxedUvBridge,
}

/// Upload and remote submission policy for an upstream endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UploadPolicy {
    ReadOnly,
    KeyGovernedReadOnly,
    RedZoneUploadGate,
}

/// Single authoritative policy entry for an external discovery endpoint.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EndpointPolicy {
    pub source_id: &'static str,
    pub base_url: &'static str,
    pub max_qps_keyless: f64,
    pub max_qps_keyed: f64,
    pub transport: TransportMode,
    pub upload_policy: UploadPolicy,
    pub requires_0600_key: bool,
    pub license_key: &'static str,
}

/// Canonical endpoint policy registry.
pub const ENDPOINT_POLICIES: &[EndpointPolicy] = &[
    EndpointPolicy {
        source_id: "opentargets",
        base_url: "https://api.platform.opentargets.org/api/v4/graphql",
        max_qps_keyless: 1.0,
        max_qps_keyed: 1.0,
        transport: TransportMode::RustNative,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "opentargets-database",
    },
    EndpointPolicy {
        source_id: "chembl",
        base_url: "https://www.ebi.ac.uk/chembl/api/data",
        max_qps_keyless: 5.0,
        max_qps_keyed: 5.0,
        transport: TransportMode::RustNative,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "chembl-database",
    },
    EndpointPolicy {
        source_id: "openalex",
        base_url: "https://api.openalex.org",
        max_qps_keyless: 10.0,
        max_qps_keyed: 10.0,
        transport: TransportMode::RustNative,
        upload_policy: UploadPolicy::KeyGovernedReadOnly,
        requires_0600_key: false,
        license_key: "literature-search-openalex",
    },
    EndpointPolicy {
        source_id: "pubmed",
        base_url: "https://eutils.ncbi.nlm.nih.gov",
        max_qps_keyless: 3.0,
        max_qps_keyed: 10.0,
        transport: TransportMode::RustNative,
        upload_policy: UploadPolicy::KeyGovernedReadOnly,
        requires_0600_key: false,
        license_key: "pubmed-database",
    },
    EndpointPolicy {
        source_id: "europepmc",
        base_url: "https://www.ebi.ac.uk/europepmc/webservices/rest",
        max_qps_keyless: 1.0,
        max_qps_keyed: 1.0,
        transport: TransportMode::RustNative,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "literature-search-europepmc",
    },
    EndpointPolicy {
        source_id: "clinicaltrials",
        base_url: "https://clinicaltrials.gov/api/v2/studies",
        max_qps_keyless: 2.0,
        max_qps_keyed: 2.0,
        transport: TransportMode::RustNative,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "clinical-trials-database",
    },
    EndpointPolicy {
        source_id: "openfda",
        base_url: "https://api.fda.gov",
        max_qps_keyless: 3.5,
        max_qps_keyed: 4.0,
        transport: TransportMode::SandboxedUvBridge,
        upload_policy: UploadPolicy::KeyGovernedReadOnly,
        requires_0600_key: false,
        license_key: "openfda-database",
    },
    EndpointPolicy {
        source_id: "reactome",
        base_url: "https://reactome.org",
        max_qps_keyless: 0.9,
        max_qps_keyed: 1.0,
        transport: TransportMode::SandboxedUvBridge,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "reactome-database",
    },
    EndpointPolicy {
        source_id: "biorxiv",
        base_url: "https://api.biorxiv.org",
        max_qps_keyless: 1.0,
        max_qps_keyed: 1.0,
        transport: TransportMode::SandboxedUvBridge,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "literature-search-biorxiv",
    },
    EndpointPolicy {
        source_id: "alphafold_db",
        base_url: "https://alphafold.ebi.ac.uk/api",
        max_qps_keyless: 2.0,
        max_qps_keyed: 2.0,
        transport: TransportMode::SandboxedUvBridge,
        upload_policy: UploadPolicy::ReadOnly,
        requires_0600_key: false,
        license_key: "alphafold-database",
    },
    EndpointPolicy {
        source_id: "foldseek",
        base_url: "https://search.foldseek.com",
        max_qps_keyless: 0.1,
        max_qps_keyed: 0.1,
        transport: TransportMode::SandboxedUvBridge,
        upload_policy: UploadPolicy::RedZoneUploadGate,
        requires_0600_key: false,
        license_key: "foldseek-structural-search",
    },
    EndpointPolicy {
        source_id: "alphagenome",
        base_url: "https://deepmind.google.com/science/alphagenome/",
        max_qps_keyless: 0.5,
        max_qps_keyed: 2.0,
        transport: TransportMode::SandboxedUvBridge,
        upload_policy: UploadPolicy::KeyGovernedReadOnly,
        requires_0600_key: true,
        license_key: "alphagenome",
    },
];

// Compile-time guard against timeout inversion (`UV > BRIDGE_INNER > HTTP`).
const _: () = assert!(
    UV_SUBPROCESS_TIMEOUT_SECS > BRIDGE_INNER_TIMEOUT_SECS
        && BRIDGE_INNER_TIMEOUT_SECS > HTTP_REQUEST_TIMEOUT_SECS
);

/// Strict allowlist of brokered API key environment variable names accepted by the `uv` bridge.
pub const ALLOWED_BRIDGE_ENV_KEYS: &[&str] = &[
    "NCBI_API_KEY",
    "OPENALEX_API_KEY",
    "FDA_API_KEY",
    "OPENFDA_API_KEY",
    "ALPHAGENOME_API_KEY",
    "SEMANTIC_SCHOLAR_API_KEY",
];

/// Validates `skill_args` against DLP markers, `argparse` output overrides, and local file uploads.
pub fn validate_bridge_skill_args(source_id: &str, skill_args: &[&str]) -> Result<(), EurekaError> {
    for &arg in skill_args {
        if arg.contains('\0') {
            return Err(EurekaError::MalformedPayload(
                "skill_args contains forbidden NUL byte".into(),
            ));
        }
        if let Some(marker) = scan_firewall_markers(arg) {
            return Err(EurekaError::MalformedPayload(
                format!("skill_args DLP violation: {marker}").into_boxed_str(),
            ));
        }
        let opt = arg.split_once('=').map_or(arg, |(k, _)| k);
        let is_output_override = arg == "--"
            || (opt.starts_with("-o") && !opt.starts_with("--"))
            || (opt.starts_with("--o")
                && ("--output".starts_with(opt) || "--output-dir".starts_with(opt)));
        let is_pdf_download = (source_id == "openalex" && arg == "download-pdf")
            || (source_id == "europepmc" && arg == "download_pdf");
        let is_reactome_upload = source_id == "reactome"
            && ((opt.starts_with("--f") && "--file".starts_with(opt))
                || (opt.starts_with("--u") && "--url".starts_with(opt))
                || arg.ends_with("-form")
                || arg.ends_with("-form-projection")
                || arg.ends_with("-url")
                || arg.ends_with("-url-projection"));
        if is_output_override || is_pdf_download || is_reactome_upload {
            return Err(EurekaError::GateBlocked(
                format!("forbidden read-only bridge argument `{arg}` for `{source_id}`")
                    .into_boxed_str(),
            ));
        }
    }
    Ok(())
}

/// Validates that an environment variable name for a `0600` broker key is explicitly allowlisted.
pub fn validate_bridge_env_key(env_key: &str) -> Result<&'static str, EurekaError> {
    let trimmed = env_key.trim();
    ALLOWED_BRIDGE_ENV_KEYS
        .iter()
        .copied()
        .find(|&allowed| allowed == trimmed)
        .ok_or_else(|| {
            EurekaError::ConfigOrReplica(
                format!("unallowlisted bridge credential env key `{trimmed}`").into_boxed_str(),
            )
        })
}

/// Looks up an endpoint policy by canonical `source_id` (`None` if unregistered).
#[must_use]
pub fn lookup_endpoint(source_id: &str) -> Option<&'static EndpointPolicy> {
    let norm = source_id.trim();
    ENDPOINT_POLICIES.iter().find(|p| p.source_id == norm)
}

/// Fail-closed Red-Zone Upload Gate.
/// Blocks remote structure/sequence uploads (`foldseek`) with `ExitCode 4` unless explicitly approved.
pub fn check_remote_upload_gate(
    source_id: &str,
    redzone_approved: bool,
) -> Result<&'static EndpointPolicy, EurekaError> {
    let policy = lookup_endpoint(source_id).ok_or_else(|| {
        EurekaError::GateBlocked(
            format!("unregistered endpoint `{source_id}` blocked fail-closed").into_boxed_str(),
        )
    })?;
    if policy.upload_policy == UploadPolicy::RedZoneUploadGate && !redzone_approved {
        return Err(EurekaError::GateBlocked(
            format!(
                "RedZoneUploadGate: remote upload to `{}` ({}) requires explicit human approval (prefer local Foldseek DB)",
                policy.source_id, policy.base_url
            )
            .into_boxed_str(),
        ));
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::EurekaExitCode;

    #[test]
    fn foldseek_blocked_without_approval_and_all_twelve_sources_present() {
        assert_eq!(ENDPOINT_POLICIES.len(), 12);
        let err = check_remote_upload_gate("foldseek", false);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.exit_code(), EurekaExitCode::GateBlocked);
        }
        assert!(check_remote_upload_gate("foldseek", true).is_ok());
        assert!(check_remote_upload_gate("opentargets", false).is_ok());
        assert!(check_remote_upload_gate("openfda", false).is_ok());
        assert!(check_remote_upload_gate("reactome", false).is_ok());
    }
}
