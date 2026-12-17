//! Process-scoped dynamic `0700` `UV_CACHE_DIR` seeding without hardcoded layout magic.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use super::sandbox::{
    SafeAbsDir, ScratchCleanupError, ScratchDir, csprng_u64_pair, ensure_path_outside_forbidden,
    proc_fd_path_if_same_inode,
};
use crate::schema::EurekaError;

/// Bounded one-time per-process seed caps into isolated `0700` `TMPDIR` (`uv run` mutates
/// `.lock`/`environments-v2` and cross-device isolation rules out direct host mounts or hard links;
/// subsequent calls reuse the `OnceLock` pool entry with zero copies).
pub(super) const MAX_UV_CACHE_SEED_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_UV_CACHE_SEED_FILES: usize = 4096;
pub(super) const MAX_UV_CACHE_SEED_DEPTH: usize = 16;

static UV_CACHE_SEED_SEQ: AtomicU64 = AtomicU64::new(0);
static PROCESS_UV_CACHE_POOL: OnceLock<Mutex<IsolatedUvCachePool>> = OnceLock::new();

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CacheSeedStats {
    pub(super) files_copied: usize,
    pub(super) bytes_copied: u64,
    pub(super) cache_hit: bool,
}

pub(super) struct CacheSeedBudget {
    pub(super) bytes: u64,
    pub(super) files: usize,
    pub(super) max_bytes: u64,
    pub(super) max_files: usize,
}

#[derive(Default)]
pub(super) struct IsolatedUvCachePool {
    entries: BTreeMap<(PathBuf, Option<PathBuf>), ScratchDir>,
}

pub(super) fn remove_staged_file(
    stage_path: &Path,
    expected_inode: Option<(u64, u64)>,
) -> Result<(), String> {
    match fs::symlink_metadata(stage_path) {
        Ok(meta)
            if !meta.file_type().is_symlink()
                && meta.is_file()
                && expected_inode
                    .is_none_or(|(dev, ino)| meta.dev() == dev && meta.ino() == ino) =>
        {
            fs::remove_file(stage_path)
                .map_err(|err| format!("remove UV cache staging file failed: {err}"))
        }
        Ok(_) => Err("UV cache staging file identity changed before cleanup".to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("lstat UV cache staging file failed: {err}")),
    }
}

pub(super) fn attach_cleanup_err(err: EurekaError, cleanup: Result<(), String>) -> EurekaError {
    let Err(cleanup_err) = cleanup else {
        return err;
    };
    let append = |msg: Box<str>| format!("{msg}; {cleanup_err}").into_boxed_str();
    match err {
        EurekaError::MalformedPayload(msg) => EurekaError::MalformedPayload(append(msg)),
        EurekaError::ConfigOrReplica(msg) => EurekaError::ConfigOrReplica(append(msg)),
        EurekaError::GateBlocked(msg) => EurekaError::GateBlocked(append(msg)),
        EurekaError::ChainTamper(msg) => EurekaError::ChainTamper(append(msg)),
        EurekaError::BiosecurityPolicyRejected(msg) => {
            EurekaError::BiosecurityPolicyRejected(append(msg))
        }
        EurekaError::BiosecurityDenylistTamper(msg) => {
            EurekaError::BiosecurityDenylistTamper(append(msg))
        }
    }
}

fn stage_and_publish_file(
    src_file: &mut File,
    dst_path: &Path,
    stage_path: &Path,
    remaining: u64,
) -> Result<u64, EurekaError> {
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(stage_path)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("create scratch UV cache file failed: {err}").into_boxed_str(),
            )
        })?;
    let stage_meta = match dst_file.metadata() {
        Ok(meta) => meta,
        Err(err) => {
            drop(dst_file);
            return Err(attach_cleanup_err(
                EurekaError::ConfigOrReplica(
                    format!("fstat scratch UV cache file failed: {err}").into_boxed_str(),
                ),
                remove_staged_file(stage_path, None),
            ));
        }
    };
    let expected_inode = Some((stage_meta.dev(), stage_meta.ino()));
    let publish = (|| -> Result<u64, EurekaError> {
        let mut reader = src_file.take(remaining.saturating_add(1));
        let copied = std::io::copy(&mut reader, &mut dst_file).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("copy UV cache seed file failed: {err}").into_boxed_str(),
            )
        })?;
        if copied > remaining {
            return Err(EurekaError::ConfigOrReplica(
                "UV cache seed exceeded bounded scratch allocation during copy".into(),
            ));
        }
        dst_file.flush().map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("flush scratch UV cache file failed: {err}").into_boxed_str(),
            )
        })?;
        drop(dst_file);
        fs::rename(stage_path, dst_path).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("publish scratch UV cache file failed: {err}").into_boxed_str(),
            )
        })?;
        Ok(copied)
    })();
    publish.map_err(|err| attach_cleanup_err(err, remove_staged_file(stage_path, expected_inode)))
}

pub(super) fn copy_regular_file_nofollow(
    src_path: &Path,
    dst_path: &Path,
    budget: &mut CacheSeedBudget,
) -> Result<(), EurekaError> {
    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src_path)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("open UV cache seed file failed: {err}").into_boxed_str(),
            )
        })?;
    let meta = src_file.metadata().map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("fstat UV cache seed file failed: {err}").into_boxed_str(),
        )
    })?;
    if !meta.is_file() {
        return Err(EurekaError::ConfigOrReplica(
            "UV cache seed entry changed away from regular file".into(),
        ));
    }
    let remaining = budget.max_bytes.saturating_sub(budget.bytes);
    if budget.files >= budget.max_files || meta.len() > remaining {
        return Err(EurekaError::ConfigOrReplica(
            "UV cache seed exceeded bounded scratch allocation".into(),
        ));
    }
    let stage_path = dst_path.with_file_name(format!(".cs_seed_{}.part", budget.files));
    let copied = stage_and_publish_file(&mut src_file, dst_path, &stage_path, remaining)?;
    budget.files += 1;
    budget.bytes = budget.bytes.saturating_add(copied);
    Ok(())
}

struct DirAnchor<'a> {
    fd: &'a File,
    dev: u64,
    ino: u64,
    fallback: &'a Path,
    logical: &'a Path,
}

fn copy_cache_dir_entries_fd(
    src: &DirAnchor<'_>,
    dst: &DirAnchor<'_>,
    depth: usize,
    budget: &mut CacheSeedBudget,
) -> Result<(), EurekaError> {
    let src_anchor = proc_fd_path_if_same_inode(src.fd, src.dev, src.ino, src.fallback);
    let dst_anchor = proc_fd_path_if_same_inode(dst.fd, dst.dev, dst.ino, dst.fallback);
    let entries = fs::read_dir(src_anchor.as_ref()).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("read UV cache seed dir failed: {err}").into_boxed_str(),
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("iterate UV cache seed entry failed: {err}").into_boxed_str(),
            )
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == ".lock" || name_str.starts_with(".tmp") {
            continue;
        }
        let child_src = src_anchor.as_ref().join(&name);
        let child_dst = dst_anchor.as_ref().join(&name);
        let child_logical = src.logical.join(&name);
        let meta = match fs::symlink_metadata(&child_src) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("lstat UV cache seed entry failed: {err}").into_boxed_str(),
                ));
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_cache_tree_fd(&child_src, &child_dst, &child_logical, depth + 1, budget)?;
        } else if meta.is_file() {
            copy_regular_file_nofollow(&child_src, &child_dst, budget)?;
        } else {
            return Err(EurekaError::ConfigOrReplica(
                format!(
                    "unexpected non-regular entry in UV_CACHE_DIR: {}",
                    child_logical.display()
                )
                .into_boxed_str(),
            ));
        }
    }
    Ok(())
}

fn copy_cache_tree_fd(
    src_dir: &Path,
    dst_dir: &Path,
    logical_src: &Path,
    depth: usize,
    budget: &mut CacheSeedBudget,
) -> Result<(), EurekaError> {
    if depth > MAX_UV_CACHE_SEED_DEPTH {
        return Err(EurekaError::ConfigOrReplica(
            "UV cache seed tree exceeded maximum directory depth".into(),
        ));
    }
    ensure_path_outside_forbidden(logical_src, "UV_CACHE_DIR seed subtree")?;
    let src_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(src_dir)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("open UV cache seed dir failed: {err}").into_boxed_str(),
            )
        })?;
    let src_meta = src_fd.metadata().map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("fstat UV cache seed dir failed: {err}").into_boxed_str(),
        )
    })?;
    DirBuilder::new()
        .mode(0o700)
        .create(dst_dir)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("create scratch UV cache subdir failed: {err}").into_boxed_str(),
            )
        })?;
    let dst_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dst_dir)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("open scratch UV cache subdir O_NOFOLLOW failed: {err}").into_boxed_str(),
            )
        })?;
    let dst_meta = dst_fd.metadata().map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("fstat scratch UV cache subdir failed: {err}").into_boxed_str(),
        )
    })?;
    copy_cache_dir_entries_fd(
        &DirAnchor {
            fd: &src_fd,
            dev: src_meta.dev(),
            ino: src_meta.ino(),
            fallback: src_dir,
            logical: logical_src,
        },
        &DirAnchor {
            fd: &dst_fd,
            dev: dst_meta.dev(),
            ino: dst_meta.ino(),
            fallback: dst_dir,
            logical: dst_dir,
        },
        depth,
        budget,
    )
}

#[cfg(test)]
pub(super) fn copy_cache_tree_bounded(
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    budget: &mut CacheSeedBudget,
) -> Result<(), EurekaError> {
    copy_cache_tree_fd(src_dir, dst_dir, src_dir, depth, budget)
}

pub(super) fn resolve_uv_seed_source(
    override_val: Option<&OsStr>,
    host_home: Option<&SafeAbsDir>,
) -> Result<Option<SafeAbsDir>, EurekaError> {
    if let Some(val) = override_val.filter(|v| !v.is_empty()) {
        Ok(Some(SafeAbsDir::parse(Path::new(val), "UV_CACHE_DIR")?))
    } else if let Some(home) = host_home {
        Ok(Some(SafeAbsDir::parse(
            &home.as_path().join(".cache/uv"),
            "UV_CACHE_DIR",
        )?))
    } else {
        Ok(None)
    }
}

fn seed_cache_root_from_source(
    src_cache: &SafeAbsDir,
    cache_dir: &ScratchDir,
    budget: &mut CacheSeedBudget,
) -> Result<(), EurekaError> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(src_cache.as_path())
    {
        Ok(src_fd) => {
            let src_meta = src_fd.metadata().map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("fstat UV_CACHE_DIR seed root failed: {err}").into_boxed_str(),
                )
            })?;
            let (dst_dev, dst_ino) = cache_dir.dev_ino();
            copy_cache_dir_entries_fd(
                &DirAnchor {
                    fd: &src_fd,
                    dev: src_meta.dev(),
                    ino: src_meta.ino(),
                    fallback: src_cache.as_path(),
                    logical: src_cache.as_path(),
                },
                &DirAnchor {
                    fd: cache_dir.dir_fd(),
                    dev: dst_dev,
                    ino: dst_ino,
                    fallback: cache_dir.as_path(),
                    logical: cache_dir.as_path(),
                },
                0,
                budget,
            )
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(EurekaError::ConfigOrReplica(
            format!("open UV_CACHE_DIR seed root failed: {err}").into_boxed_str(),
        )),
    }
}

pub(super) fn prepare_isolated_uv_cache_in(
    pool: &mut IsolatedUvCachePool,
    base_tmp: &SafeAbsDir,
    seed_dir: Option<&SafeAbsDir>,
) -> Result<(SafeAbsDir, CacheSeedStats), EurekaError> {
    let key = (
        base_tmp.as_path().to_path_buf(),
        seed_dir.map(|d| d.as_path().to_path_buf()),
    );
    let mut remove_missing = false;
    if let Some(existing) = pool.entries.get(&key) {
        match existing.verify_intact() {
            Ok(()) => {
                return Ok((
                    SafeAbsDir(existing.as_path().to_path_buf()),
                    CacheSeedStats {
                        files_copied: 0,
                        bytes_copied: 0,
                        cache_hit: true,
                    },
                ));
            }
            Err(ScratchCleanupError::Tamper(msg)) => {
                return Err(EurekaError::ChainTamper(msg.into_boxed_str()));
            }
            Err(ScratchCleanupError::Io(msg)) => {
                if matches!(
                    fs::symlink_metadata(existing.as_path()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) {
                    remove_missing = true;
                } else {
                    return Err(EurekaError::ConfigOrReplica(msg.into_boxed_str()));
                }
            }
        }
    }
    if remove_missing {
        pool.entries.remove(&key);
    }

    let seq = UV_CACHE_SEED_SEQ.fetch_add(1, Ordering::Relaxed);
    let cache_dir = ScratchDir::create_in_with_prefix(
        base_tmp,
        "cs_eureka_uv_cache",
        std::process::id(),
        seq,
        || csprng_u64_pair().map(|(n, _)| n),
    )?;
    let mut budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: MAX_UV_CACHE_SEED_BYTES,
        max_files: MAX_UV_CACHE_SEED_FILES,
    };
    if let Some(src_cache) = seed_dir {
        seed_cache_root_from_source(src_cache, &cache_dir, &mut budget)?;
    }
    cache_dir
        .verify_intact()
        .map_err(ScratchCleanupError::into_eureka)?;
    let safe_cache = SafeAbsDir(cache_dir.as_path().to_path_buf());
    pool.entries.insert(key, cache_dir);
    Ok((
        safe_cache,
        CacheSeedStats {
            files_copied: budget.files,
            bytes_copied: budget.bytes,
            cache_hit: false,
        },
    ))
}

/// Returns a process-scoped `0700` isolated `UV_CACHE_DIR` seeded lazily once per `(TMPDIR, src)`.
/// Under `#![forbid(unsafe_code)]`, `std` has no `atexit` hook; process-wide pooling caps allocation
/// to one `0700` dir per source cache instead of copying the cache tree on every bridge call.
pub(super) fn prepare_process_uv_cache(
    base_tmp: &SafeAbsDir,
    override_val: Option<&OsStr>,
    host_home: Option<&SafeAbsDir>,
) -> Result<(SafeAbsDir, CacheSeedStats), EurekaError> {
    let seed_dir = resolve_uv_seed_source(override_val, host_home)?;
    let pool_lock =
        PROCESS_UV_CACHE_POOL.get_or_init(|| Mutex::new(IsolatedUvCachePool::default()));
    let mut pool = pool_lock
        .lock()
        .map_err(|_| EurekaError::ConfigOrReplica("isolated UV cache lock poisoned".into()))?;
    prepare_isolated_uv_cache_in(&mut pool, base_tmp, seed_dir.as_ref())
}
