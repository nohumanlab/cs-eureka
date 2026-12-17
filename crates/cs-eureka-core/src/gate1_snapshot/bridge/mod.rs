//! `0600` credential broker isolation and sandboxed `uv` bridge transport.

mod sandbox;
mod uv_cache;

use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use sandbox::{
    ScratchDir, build_sandbox_path, csprng_u64_pair, ensure_path_outside_forbidden,
    parse_optional_safe_abs_home, resolve_base_tmp_dir, resolve_uv_dir, retry_on_etxtbsy,
};
use uv_cache::prepare_process_uv_cache;

use crate::endpoints::{
    check_remote_upload_gate, validate_bridge_env_key, validate_bridge_skill_args,
};
use crate::gate0_biosecurity::read_fd_bounded;
use crate::schema::{
    BRIDGE_INNER_TIMEOUT_SECS, EurekaError, MAX_SNAPSHOT_BYTES, UV_SUBPROCESS_TIMEOUT_SECS,
    redact_error_text, scan_firewall_markers, sha256_hex,
};

static SCRATCH_HOME_SEQ: AtomicU64 = AtomicU64::new(0);

/// Verified JSON transport envelope returned by `adapters/science_skills_bridge.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTransportEnvelope {
    pub source: Box<str>,
    pub script_sha256: Box<str>,
    pub returncode: i32,
    pub payload_sha256: Box<str>,
    pub payload: Box<str>,
}

/// Fix 7: Reads a `0600` regular non-symlink API key file outside `vault/`/`memory/` into `Zeroizing`.
pub fn load_0600_secret_key(path: &Path, key_name: &str) -> Result<Zeroizing<String>, EurekaError> {
    ensure_path_outside_forbidden(path, "0600 credential key file")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("unable to open 0600 key file `{key_name}`: {err}").into_boxed_str(),
            )
        })?;
    let canon = fs::canonicalize(path).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("unable to canonicalize 0600 key file `{key_name}`: {err}").into_boxed_str(),
        )
    })?;
    ensure_path_outside_forbidden(&canon, "0600 credential key canonical path")?;
    let meta = file.metadata().map_err(|err| {
        EurekaError::ConfigOrReplica(format!("fstat key file failed: {err}").into_boxed_str())
    })?;
    if !meta.is_file() {
        return Err(EurekaError::ConfigOrReplica(
            "credential key path must be a regular file".into(),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(EurekaError::ConfigOrReplica(
            format!("key file permissions {mode:04o} too permissive; require 0600")
                .into_boxed_str(),
        ));
    }
    let bytes = Zeroizing::new(read_fd_bounded(file, 4096)?);
    let raw = std::str::from_utf8(&bytes).map_err(|_| {
        EurekaError::ConfigOrReplica("credential key file must be valid UTF-8".into())
    })?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == key_name
        {
            let val = v.trim();
            if val.is_empty() {
                return Err(EurekaError::ConfigOrReplica(
                    format!("key `{key_name}` is empty in 0600 broker file").into_boxed_str(),
                ));
            }
            return Ok(Zeroizing::new(val.to_owned()));
        }
    }
    let fallback = raw.trim();
    if fallback.is_empty() || fallback.contains('=') {
        return Err(EurekaError::ConfigOrReplica(
            format!("key `{key_name}` not found in 0600 broker file").into_boxed_str(),
        ));
    }
    Ok(Zeroizing::new(fallback.to_owned()))
}

/// Runs `adapters/science_skills_bridge.py` under `Command::env_clear()` + empty `0700` `HOME`,
/// verifying `script_sha256`, `payload_sha256`, and DLP firewall cleanliness.
#[allow(clippy::too_many_arguments)]
pub fn invoke_sandboxed_uv_bridge(
    uv_bin: &Path,
    bridge_script: &Path,
    skills_root: &Path,
    source_id: &str,
    live: bool,
    skill_args: &[&str],
    redzone_approved: bool,
    scoped_key: Option<(&str, &Zeroizing<String>)>,
    expected_script_sha256: Option<&str>,
) -> Result<BridgeTransportEnvelope, EurekaError> {
    let policy = check_remote_upload_gate(source_id, redzone_approved)?;
    validate_bridge_skill_args(source_id, skill_args)?;
    if live && policy.requires_0600_key && scoped_key.is_none() {
        return Err(EurekaError::ConfigOrReplica(
            format!("source `{source_id}` requires 0600 broker key for live transport")
                .into_boxed_str(),
        ));
    }
    let validated_key = match scoped_key {
        Some((env_k, env_v)) => Some((validate_bridge_env_key(env_k)?, env_v)),
        None => None,
    };

    let pid = std::process::id();
    let seq = SCRATCH_HOME_SEQ.fetch_add(1, Ordering::Relaxed);
    let (scratch_nonce, jitter_nonce) = csprng_u64_pair()?;
    let base_tmp = resolve_base_tmp_dir()?;
    let scratch_dir = ScratchDir::create_randomized_in(&base_tmp, pid, seq, scratch_nonce)?;
    let scratch_home = scratch_dir.as_path();

    let raw_home = std::env::var_os("HOME");
    let host_home = parse_optional_safe_abs_home(raw_home.as_deref())?;
    let uv_cache_env = std::env::var_os("UV_CACHE_DIR");
    let (uv_cache, _cache_seed_stats) =
        prepare_process_uv_cache(&base_tmp, uv_cache_env.as_deref(), host_home.as_ref())?;
    let uv_python_env = std::env::var_os("UV_PYTHON_INSTALL_DIR");
    let uv_python = resolve_uv_dir(
        "UV_PYTHON_INSTALL_DIR",
        uv_python_env.as_deref(),
        host_home.as_ref(),
        scratch_home,
        ".local/share/uv/python",
        "uv-python",
    )?;
    let sandbox_path = build_sandbox_path(uv_bin, host_home.as_ref());

    let jitter_seed = jitter_nonce ^ seq ^ u64::from(pid);
    let mut child = spawn_bridge_with_retry(jitter_seed, &scratch_dir, |spawn_cwd| {
        let mut cmd = Command::new(uv_bin);
        cmd.current_dir(spawn_cwd)
            .process_group(0)
            .env_clear()
            .env("HOME", scratch_home)
            .env("TMPDIR", scratch_home)
            .env("PATH", &sandbox_path)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("UV_NO_CONFIG", "1")
            .env("UV_PYTHON_DOWNLOADS", "never")
            .env("UV_CACHE_DIR", uv_cache.as_path())
            .env("UV_PYTHON_INSTALL_DIR", uv_python.as_path())
            .args(["run", "--offline", "--no-project", "--quiet"])
            .arg(bridge_script)
            .arg("--uv-bin")
            .arg(uv_bin)
            .arg("--source")
            .arg(source_id)
            .arg("--skills-root")
            .arg(skills_root)
            .arg("--timeout-secs")
            .arg(BRIDGE_INNER_TIMEOUT_SECS.to_string())
            .arg(if live { "--live" } else { "--dry-run" })
            .arg("--")
            .args(skill_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some((env_k, env_v)) = validated_key {
            cmd.env(env_k, env_v.as_str());
        }
        cmd.spawn()
    })?;
    // Enforce outer Rust timeout + PGID cleanup directly on every spawned bridge child.
    let out_bytes =
        run_bridge_child_with_timeout(&mut child, Duration::from_secs(UV_SUBPROCESS_TIMEOUT_SECS))?;
    scratch_dir.finish_cleanup()?;
    verify_bridge_envelope(&out_bytes, source_id, expected_script_sha256)
}

/// Retries transient `ETXTBSY` spawns while enforcing `ScratchDir::verify_intact()` before each
/// attempt (`fstat` on pinned `O_DIRECTORY | O_NOFOLLOW` `dir_fd` + `lstat` `(dev, ino)` + `0700`)
/// and binding `current_dir` via `ScratchDir::current_dir_target()` (`/proc/self/fd/<dir_fd>` with
/// `O_CLOEXEC` when available). Any tamper aborts immediately with `ChainTamper` without retry.
fn spawn_bridge_with_retry<T, F>(
    jitter_seed: u64,
    scratch_dir: &ScratchDir,
    mut spawn_fn: F,
) -> Result<T, EurekaError>
where
    F: FnMut(&Path) -> std::io::Result<T>,
{
    match retry_on_etxtbsy(jitter_seed, || {
        if let Err(err) = scratch_dir.verify_intact() {
            Ok(Err(err.into_eureka()))
        } else {
            let spawn_cwd = scratch_dir.current_dir_target();
            spawn_fn(&spawn_cwd).map(Ok)
        }
    }) {
        Ok(res) => res,
        Err(io) => Err(EurekaError::ConfigOrReplica(
            format!(
                "failed spawning uv bridge (kind={:?}, errno={:?}): {io}",
                io.kind(),
                io.raw_os_error()
            )
            .into_boxed_str(),
        )),
    }
}

const MAX_BRIDGE_STDOUT_BYTES: usize = MAX_SNAPSHOT_BYTES * 2 + 65_536;
const MAX_BRIDGE_STDERR_BYTES: usize = 65_536;

fn send_kill_process_group(pgid: u32) {
    if pgid > 0 {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn kill_unreaped_child_group(child: &mut Child) {
    send_kill_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

/// Waits for a spawned bridge child up to `timeout` without deadlocking on orphan pipe FDs.
pub fn run_bridge_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> Result<Vec<u8>, EurekaError> {
    let pgid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx_out, rx_out) = mpsc::sync_channel::<Vec<u8>>(1);
    let (tx_err, rx_err) = mpsc::sync_channel::<Vec<u8>>(1);

    if let Some(r) = stdout_pipe {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r
                .take(MAX_BRIDGE_STDOUT_BYTES as u64 + 1)
                .read_to_end(&mut buf);
            let _ = tx_out.send(buf);
        });
    } else {
        let _ = tx_out.send(Vec::new());
    }
    if let Some(r) = stderr_pipe {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r.take(MAX_BRIDGE_STDERR_BYTES as u64).read_to_end(&mut buf);
            let _ = tx_err.send(buf);
        });
    } else {
        let _ = tx_err.send(Vec::new());
    }

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_unreaped_child_group(child);
                    return Err(EurekaError::GateBlocked(
                        format!("uv bridge exceeded {}s timeout", timeout.as_secs())
                            .into_boxed_str(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                kill_unreaped_child_group(child);
                return Err(EurekaError::ConfigOrReplica(
                    format!("uv bridge wait error: {err}").into_boxed_str(),
                ));
            }
        }
    };

    let mut pgid_killed = false;
    let err_bytes = if let Ok(bytes) = rx_err.recv_timeout(Duration::from_secs(1)) {
        bytes
    } else {
        send_kill_process_group(pgid);
        pgid_killed = true;
        Vec::new()
    };
    if !status.success() {
        if !pgid_killed {
            send_kill_process_group(pgid);
        }
        let redacted_err = redact_error_text(&String::from_utf8_lossy(&err_bytes));
        return Err(EurekaError::GateBlocked(
            format!("uv bridge exited {status}: {redacted_err}").into_boxed_str(),
        ));
    }
    let out_bytes = rx_out.recv_timeout(Duration::from_secs(5)).map_err(|_| {
        if !pgid_killed {
            send_kill_process_group(pgid);
        }
        EurekaError::GateBlocked(
            "uv bridge exited without closing stdout pipe (orphan process)".into(),
        )
    })?;
    if out_bytes.len() > MAX_BRIDGE_STDOUT_BYTES {
        if !pgid_killed {
            send_kill_process_group(pgid);
        }
        return Err(EurekaError::MalformedPayload(
            format!("bridge stdout exceeded MAX_BRIDGE_STDOUT_BYTES ({MAX_BRIDGE_STDOUT_BYTES})")
                .into_boxed_str(),
        ));
    }
    Ok(out_bytes)
}

fn verify_bridge_envelope(
    out_bytes: &[u8],
    source_id: &str,
    expected_script_sha256: Option<&str>,
) -> Result<BridgeTransportEnvelope, EurekaError> {
    let envelope: BridgeTransportEnvelope = serde_json::from_slice(out_bytes).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("invalid bridge envelope JSON: {err}").into_boxed_str(),
        )
    })?;
    if envelope.source.as_ref() != source_id {
        return Err(EurekaError::ChainTamper(
            format!(
                "bridge envelope source mismatch: `{}` != `{source_id}`",
                envelope.source
            )
            .into_boxed_str(),
        ));
    }
    if envelope.returncode != 0 {
        return Err(EurekaError::GateBlocked(
            format!(
                "upstream skill `{source_id}` exited with code {}",
                envelope.returncode
            )
            .into_boxed_str(),
        ));
    }
    if envelope.payload.len() > MAX_SNAPSHOT_BYTES {
        return Err(EurekaError::MalformedPayload(
            format!("bridge payload exceeds MAX_SNAPSHOT_BYTES ({MAX_SNAPSHOT_BYTES})")
                .into_boxed_str(),
        ));
    }
    let actual_payload_sha = sha256_hex(envelope.payload.as_bytes());
    if actual_payload_sha.as_ref() != envelope.payload_sha256.as_ref() {
        return Err(EurekaError::ChainTamper(
            format!(
                "bridge payload_sha256 mismatch: {actual_payload_sha} != {}",
                envelope.payload_sha256
            )
            .into_boxed_str(),
        ));
    }
    if envelope.script_sha256.len() != 64
        || !envelope
            .script_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(EurekaError::ChainTamper(
            "bridge envelope missing valid 64-hex script_sha256".into(),
        ));
    }
    if let Some(expected_sha) = expected_script_sha256
        && envelope.script_sha256.as_ref() != expected_sha
    {
        return Err(EurekaError::ChainTamper(
            format!(
                "bridge script_sha256 mismatch: {} != {expected_sha}",
                envelope.script_sha256
            )
            .into_boxed_str(),
        ));
    }
    if let Some(marker) = scan_firewall_markers(&envelope.payload) {
        return Err(EurekaError::MalformedPayload(
            format!("bridge payload DLP violation: {marker}").into_boxed_str(),
        ));
    }
    Ok(envelope)
}

#[cfg(test)]
mod sandbox_tests;
#[cfg(test)]
mod uv_cache_tests;
