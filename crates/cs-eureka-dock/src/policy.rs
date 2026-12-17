//! Track 2 Docking Policy, Disk Quota, Kill-Switch, `C491A` & Remote Upload Guards.

use std::env;
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::process::Command;

use cs_eureka_core::endpoints::check_remote_upload_gate;
use cs_eureka_core::gate0_biosecurity::{
    normalize_lexical_path, open_existing_leaf_nofollow_strict,
    validate_canonical_firewall_ancestors,
    validate_no_symlink_subpath as core_validate_no_symlink_subpath,
};
use cs_eureka_core::schema::{EurekaError, scan_firewall_markers};
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawDir, fstat, openat, statat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

/// Hard maximum Track 2 workspace quota (`10 GiB`).
pub const MAX_TRACK2_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Minimum required free space on the target filesystem (`50 GiB`).
pub const MIN_FREE_BYTES: u64 = 50 * 1024 * 1024 * 1024;
/// Maximum prep threads pinned per NUMA node.
pub const MAX_PREP_THREADS_PER_NUMA: usize = 8;
/// Maximum CUDA P100 GPU count (`CUDA_VISIBLE_DEVICES=0..7`).
pub const MAX_P100_GPUS: usize = 8;
/// Required CUDA compute capability for Tesla P100 (`sm_60`).
pub const REQUIRED_COMPUTE_CAP: &str = "6.0";
/// Minimum free HBM2 per P100 GPU to accept docking work (`1024 MiB`).
pub const MIN_GPU_FREE_MIB: u64 = 1024;
/// Maximum entries scanned in a single `dir_size_bytes` walk (`DoS` guard).
const MAX_DIR_SCAN_ENTRIES: usize = 250_000;

/// Engineered `FGFR2` `C491A` PDB structures hard-blocked from Track 2.
pub const BLOCKED_C491A_PDBS: &[&str] = &["2PVF", "3CLY", "4J95", "4J96", "4J99"];

/// Remote endpoints blocked fail-closed without explicit human approval.
pub const BLOCKED_REMOTE_UPLOAD_HOSTS: &[&str] = &["search.foldseek.com", "foldseek"];

/// Result of a pre-flight disk budget check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskBudgetReport {
    pub workspace_bytes: u64,
    pub free_bytes: u64,
    pub max_workspace_bytes: u64,
    pub min_free_bytes: u64,
    pub entries_scanned: usize,
}

/// Parsed GPU status from `nvidia-smi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuSlotInfo {
    pub index: usize,
    pub name: Box<str>,
    pub compute_cap: Box<str>,
    pub memory_free_mib: u64,
}

/// Checks the `< 1s` `CS_EUREKA_TRACK2` kill-switch (`ExitCode 4` when disabled).
pub fn check_kill_switch() -> Result<(), EurekaError> {
    if let Ok(val) = env::var("CS_EUREKA_TRACK2") {
        let norm = val.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "off" | "0" | "false" | "disabled") {
            return Err(EurekaError::GateBlocked(
                format!("CS_EUREKA_TRACK2={val}: Track 2 docking disarmed via kill-switch")
                    .into_boxed_str(),
            ));
        }
    }
    Ok(())
}

/// Validates a PDB ID (4 alphanumeric chars) and rejects `C491A` structures (`2PVF`/`3CLY`/etc.).
pub fn check_pdb_allowed(pdb_id: &str) -> Result<Box<str>, EurekaError> {
    let norm = pdb_id.trim().to_ascii_uppercase();
    if norm.len() != 4 || !norm.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(EurekaError::MalformedPayload(
            format!("invalid PDB ID `{pdb_id}`; expected 4 alphanumeric chars").into_boxed_str(),
        ));
    }
    if BLOCKED_C491A_PDBS.contains(&norm.as_str()) {
        return Err(EurekaError::GateBlocked(
            format!("C491A engineered FGFR2 PDB `{norm}` is hard-blocked (covalent Cys491 absent)")
                .into_boxed_str(),
        ));
    }
    Ok(norm.into_boxed_str())
}

/// Blocks remote structure/sequence uploads (`search.foldseek.com` / `foldseek`) fail-closed.
pub fn check_remote_upload_target(target: &str, redzone_approved: bool) -> Result<(), EurekaError> {
    if let Some(marker) = scan_firewall_markers(target) {
        return Err(EurekaError::MalformedPayload(
            format!("upload target DLP violation: {marker}").into_boxed_str(),
        ));
    }
    let lower = target.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Err(EurekaError::MalformedPayload("empty remote target".into()));
    }
    if BLOCKED_REMOTE_UPLOAD_HOSTS
        .iter()
        .any(|host| lower.contains(host))
    {
        let _ = check_remote_upload_gate("foldseek", redzone_approved)?;
        return Ok(());
    }
    let _ = check_remote_upload_gate(&lower, redzone_approved)?;
    Ok(())
}

/// Validates firewall markers, lexical normalization, and every existing component via
/// `open_existing_leaf_nofollow_strict` in one atomic FD walk.
pub(crate) fn open_verified_local_path_strict(
    path: &Path,
) -> Result<(PathBuf, Option<OwnedFd>), EurekaError> {
    let raw = path.to_string_lossy();
    if let Some(marker) = scan_firewall_markers(&raw) {
        return Err(EurekaError::ConfigOrReplica(
            format!("path contains forbidden firewall marker: {marker}").into_boxed_str(),
        ));
    }
    let norm = normalize_lexical_path(path)?;
    if let Some(marker) = scan_firewall_markers(&norm.to_string_lossy()) {
        return Err(EurekaError::ConfigOrReplica(
            format!("path contains forbidden firewall marker: {marker}").into_boxed_str(),
        ));
    }
    let opened = open_existing_leaf_nofollow_strict(&norm)?;
    validate_canonical_firewall_ancestors(&norm)?;
    Ok((norm, opened.map(|(_verified_path, fd)| fd)))
}

/// Validates that a path contains no `..`, NUL, firewall markers (including canonical ancestor),
/// or symlinks at any existing component (after stripping trailing `/` and `/.`).
pub fn validate_safe_local_path(path: &Path) -> Result<(), EurekaError> {
    let _ = open_verified_local_path_strict(path)?;
    Ok(())
}

/// Rejects symlinks across `base` and `target` via FD-based `openat(..., O_NOFOLLOW)`
/// (covering both subpaths under `base` and paths outside `base`, with trailing `/` / `/.` normalized).
pub fn validate_no_symlink_in_subpath(base: &Path, target: &Path) -> Result<(), EurekaError> {
    core_validate_no_symlink_subpath(base, target)
}

fn scan_dir_fd_entries(
    dir_fd: &OwnedFd,
    norm_root: &Path,
    dir_buf: &mut Vec<MaybeUninit<u8>>,
    total: &mut u64,
    entries_scanned: &mut usize,
    stack: &mut Vec<OwnedFd>,
) -> Result<(), EurekaError> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    loop {
        let mut need_resize = false;
        {
            let mut iter = RawDir::new(dir_fd, dir_buf);
            while let Some(item) = iter.next() {
                let entry = match item {
                    Ok(e) => e,
                    Err(Errno::INVAL) => {
                        need_resize = true;
                        break;
                    }
                    Err(err) => {
                        return Err(EurekaError::ConfigOrReplica(
                            format!("read_dir `{}` failed: {err}", norm_root.display())
                                .into_boxed_str(),
                        ));
                    }
                };
                let name_cstr = entry.file_name();
                let name_bytes = name_cstr.to_bytes();
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                *entries_scanned = entries_scanned.saturating_add(1);
                if *entries_scanned > MAX_DIR_SCAN_ENTRIES {
                    return Err(EurekaError::GateBlocked(
                        format!(
                            "workspace `{}` exceeds MAX_DIR_SCAN_ENTRIES ({MAX_DIR_SCAN_ENTRIES})",
                            norm_root.display()
                        )
                        .into_boxed_str(),
                    ));
                }
                let st = statat(dir_fd, name_cstr, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
                    EurekaError::ConfigOrReplica(
                        format!("lstat entry in `{}` failed: {err}", norm_root.display())
                            .into_boxed_str(),
                    )
                })?;
                let ftype = FileType::from_raw_mode(st.st_mode);
                if ftype == FileType::Directory {
                    let sub_fd =
                        openat(dir_fd, name_cstr, dir_flags, Mode::empty()).map_err(|err| {
                            EurekaError::ConfigOrReplica(
                                format!("open subdir in `{}` failed: {err}", norm_root.display())
                                    .into_boxed_str(),
                            )
                        })?;
                    stack.push(sub_fd);
                } else if ftype == FileType::RegularFile {
                    *total = total.saturating_add(u64::try_from(st.st_size).unwrap_or(0));
                }
            }
        }
        if !need_resize {
            return Ok(());
        }
        let next_len = dir_buf.len().saturating_mul(2);
        dir_buf.resize(next_len, MaybeUninit::uninit());
    }
}

/// Computes total regular-file bytes inside `root` without following symlinks (`0` if missing).
pub fn dir_size_bytes(root: &Path) -> Result<(u64, usize), EurekaError> {
    let (norm_root, Some(root_fd)) = open_verified_local_path_strict(root)? else {
        return Ok((0, 0));
    };
    let root_st = fstat(&root_fd).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat `{}` failed: {err}", norm_root.display()).into_boxed_str(),
        )
    })?;
    let root_ty = FileType::from_raw_mode(root_st.st_mode);
    if root_ty == FileType::Symlink {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "workspace root `{}` cannot be a symlink",
                norm_root.display()
            )
            .into_boxed_str(),
        ));
    }
    if root_ty == FileType::RegularFile {
        return Ok((u64::try_from(root_st.st_size).unwrap_or(0), 1));
    }
    if root_ty != FileType::Directory {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "workspace root `{}` must be a directory or regular file",
                norm_root.display()
            )
            .into_boxed_str(),
        ));
    }

    let mut total: u64 = 0;
    let mut entries_scanned: usize = 0;
    let mut stack: Vec<OwnedFd> = vec![root_fd];
    let mut dir_buf = vec![MaybeUninit::<u8>::uninit(); 8192];
    while let Some(dir_fd) = stack.pop() {
        scan_dir_fd_entries(
            &dir_fd,
            &norm_root,
            &mut dir_buf,
            &mut total,
            &mut entries_scanned,
            &mut stack,
        )?;
    }
    Ok((total, entries_scanned))
}

/// Queries filesystem free bytes via `rustix::fs::statvfs` (`0` unsafe).
pub fn filesystem_free_bytes(path: &Path) -> Result<u64, EurekaError> {
    let norm = normalize_lexical_path(path)?;
    let mut probe: &Path = &norm;
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            probe = Path::new(".");
            break;
        }
        probe = parent;
    }
    let st = rustix::fs::statvfs(probe.as_os_str().as_encoded_bytes()).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("statvfs `{}` failed: {err}", probe.display()).into_boxed_str(),
        )
    })?;
    Ok(st.f_bavail.saturating_mul(st.f_frsize))
}

/// Enforces `<= 10 GiB` Track 2 workspace quota and `>= 50 GiB` free disk space (`ExitCode 4`).
pub fn check_disk_budget(
    track2_root: &Path,
    min_free_bytes: u64,
    max_workspace_bytes: u64,
) -> Result<DiskBudgetReport, EurekaError> {
    let (workspace_bytes, entries_scanned) = dir_size_bytes(track2_root)?;
    let free_bytes = filesystem_free_bytes(track2_root)?;
    if workspace_bytes > max_workspace_bytes {
        return Err(EurekaError::GateBlocked(
            format!(
                "Track 2 workspace `{}` uses {} bytes > max {} bytes (10 GiB quota)",
                track2_root.display(),
                workspace_bytes,
                max_workspace_bytes
            )
            .into_boxed_str(),
        ));
    }
    if free_bytes < min_free_bytes {
        return Err(EurekaError::GateBlocked(
            format!(
                "Filesystem free space at `{}` is {} bytes < required {} bytes (50 GiB guard)",
                track2_root.display(),
                free_bytes,
                min_free_bytes
            )
            .into_boxed_str(),
        ));
    }
    Ok(DiskBudgetReport {
        workspace_bytes,
        free_bytes,
        max_workspace_bytes,
        min_free_bytes,
        entries_scanned,
    })
}

/// Parses `nvidia-smi --query-gpu=index,name,compute_cap,memory.free --format=csv,noheader,nounits`.
pub fn parse_nvidia_smi_csv(raw: &str) -> Result<Vec<GpuSlotInfo>, EurekaError> {
    let mut slots = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() != 4 {
            return Err(EurekaError::MalformedPayload(
                format!("unexpected nvidia-smi CSV row `{trimmed}`").into_boxed_str(),
            ));
        }
        let index: usize = parts[0].parse().map_err(|err| {
            EurekaError::MalformedPayload(format!("invalid GPU index: {err}").into_boxed_str())
        })?;
        let memory_free_mib: u64 = parts[3].parse().map_err(|err| {
            EurekaError::MalformedPayload(
                format!("invalid GPU memory.free MiB: {err}").into_boxed_str(),
            )
        })?;
        if parts[2] != REQUIRED_COMPUTE_CAP {
            return Err(EurekaError::GateBlocked(
                format!(
                    "GPU #{index} (`{}`) has compute_cap={} != required sm_60 ({REQUIRED_COMPUTE_CAP})",
                    parts[1], parts[2]
                )
                .into_boxed_str(),
            ));
        }
        if memory_free_mib < MIN_GPU_FREE_MIB {
            return Err(EurekaError::GateBlocked(
                format!(
                    "GPU #{index} has only {memory_free_mib} MiB free < {MIN_GPU_FREE_MIB} MiB"
                )
                .into_boxed_str(),
            ));
        }
        slots.push(GpuSlotInfo {
            index,
            name: parts[1].into(),
            compute_cap: parts[2].into(),
            memory_free_mib,
        });
    }
    if slots.is_empty() {
        return Err(EurekaError::GateBlocked(
            "no sm_60 P100 GPUs detected via nvidia-smi".into(),
        ));
    }
    Ok(slots)
}

/// Probes live GPUs on host using `nvidia-smi` and verifies `sm_60` compatibility.
pub fn probe_sm60_gpus() -> Result<Vec<GpuSlotInfo>, EurekaError> {
    let out = Command::new("nvidia-smi")
        .args([
            "--query-gpu=index,name,compute_cap,memory.free",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("nvidia-smi invocation failed: {err}").into_boxed_str(),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(EurekaError::ConfigOrReplica(
            format!("nvidia-smi failed: {stderr}").into_boxed_str(),
        ));
    }
    let stdout = std::str::from_utf8(&out.stdout).map_err(|err| {
        EurekaError::MalformedPayload(format!("nvidia-smi non-UTF8 output: {err}").into_boxed_str())
    })?;
    parse_nvidia_smi_csv(stdout)
}

/// Returns NUMA CPU affinity slice (`<= 8` cores per NUMA node) for `worker_idx`.
#[must_use]
pub const fn numa_cpu_list_for_worker(worker_idx: usize) -> &'static str {
    if worker_idx.is_multiple_of(2) {
        "0-7"
    } else {
        "22-29"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cs_eureka_core::schema::EurekaExitCode;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[test]
    fn c491a_pdbs_and_foldseek_upload_blocked_fail_closed() {
        for bad in ["2pvf", "3CLY", "4J95", "4j96", "4J99"] {
            let err = check_pdb_allowed(bad);
            assert!(err.is_err());
            if let Err(e) = err {
                assert_eq!(e.exit_code(), EurekaExitCode::GateBlocked);
            }
        }
        assert!(check_pdb_allowed("8W3B").is_ok());
        assert!(check_pdb_allowed("7M0U").is_ok());

        let up_err = check_remote_upload_target("https://search.foldseek.com/api/ticket", false);
        assert!(up_err.is_err());
        if let Err(e) = up_err {
            assert_eq!(e.exit_code(), EurekaExitCode::GateBlocked);
        }
    }

    #[test]
    fn disk_budget_rejects_oversized_workspace() {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        if let Some(d) = dir {
            let file_path = d.path().join("blob.bin");
            let write_ok = fs::write(&file_path, vec![0_u8; 2048]).is_ok();
            assert!(write_ok);
            let err = check_disk_budget(d.path(), 0, 1024);
            assert!(err.is_err());
            if let Err(e) = err {
                assert_eq!(e.exit_code(), EurekaExitCode::GateBlocked);
            }
            let ok = check_disk_budget(d.path(), 0, MAX_TRACK2_BYTES);
            assert!(ok.is_ok());
        }
    }

    #[test]
    fn nvidia_smi_csv_rejects_non_sm60() {
        let ok_csv = "0, Tesla P100-PCIE-16GB, 6.0, 16011\n1, Tesla P100-PCIE-16GB, 6.0, 16011\n";
        let slots = parse_nvidia_smi_csv(ok_csv);
        assert!(slots.is_ok());
        assert_eq!(slots.map_or(0, |v| v.len()), 2);

        let bad_csv = "0, NVIDIA H200, 9.0, 140000\n";
        let err = parse_nvidia_smi_csv(bad_csv);
        assert!(err.is_err());
    }

    #[test]
    fn trailing_slash_and_dot_symlink_paths_rejected_fail_closed() {
        let Some(tmp) = tempdir().ok() else {
            return;
        };
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link_dir");
        assert!(fs::create_dir_all(&real_dir).is_ok());
        assert!(fs::write(real_dir.join("data.bin"), vec![1_u8; 64]).is_ok());
        assert!(symlink(&real_dir, &link_dir).is_ok());

        let slash = PathBuf::from(format!("{}/", link_dir.display()));
        let dot = PathBuf::from(format!("{}/.", link_dir.display()));
        assert!(validate_safe_local_path(&slash).is_err());
        assert!(validate_safe_local_path(&dot).is_err());
        assert!(dir_size_bytes(&slash).is_err());
        assert!(dir_size_bytes(&dot).is_err());
        assert!(validate_no_symlink_in_subpath(&slash, &slash.join("nested")).is_err());
        assert!(validate_no_symlink_in_subpath(&dot, &dot.join("nested")).is_err());
        assert!(validate_no_symlink_in_subpath(&real_dir, &link_dir.join("outside")).is_err());
    }

    #[test]
    fn validate_safe_local_path_rejects_outside_symlink_ancestors() {
        let Some(tmp) = tempdir().ok() else {
            return;
        };
        let real_outside = tmp.path().join("real_outside");
        let link_outside = tmp.path().join("link_outside");
        assert!(fs::create_dir_all(&real_outside).is_ok());
        assert!(fs::write(real_outside.join("tool.bin"), b"#!/bin/sh\n").is_ok());
        assert!(symlink(&real_outside, &link_outside).is_ok());

        assert!(validate_safe_local_path(&real_outside.join("tool.bin")).is_ok());
        assert!(validate_safe_local_path(&link_outside.join("tool.bin")).is_err());
        assert!(validate_safe_local_path(&link_outside.join("missing.bin")).is_err());
    }
}
