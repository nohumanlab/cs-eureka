//! Bounded `flock` lock guard and atomic `0444` write into a `PinnedDir`.

use std::ffi::OsStr;
#[cfg(not(unix))]
use std::fs::{self, File, OpenOptions, TryLockError};
#[cfg(not(unix))]
use std::io::Write as _;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use crate::schema::EurekaError;

#[cfg(not(unix))]
use super::pinned_fs::ensure_target_not_nonregular_or_symlink;
#[cfg(unix)]
use super::pinned_fs::{
    MAX_EINTR_RETRIES, io_error_from_errno, retry_rustix_eintr, unix_dev_ino, unix_mode_from_u32,
    validate_unix_name_bytes,
};
use super::pinned_fs::{
    PinnedDir, ensure_no_symlink_hops, ensure_real_dir_meta, next_temp_suffix,
    resolve_anchor_and_rel, validate_safe_path_boundary,
};

/// RAII exclusive advisory OS file lock (`rustix::fs::flock` on Unix).
pub(crate) struct FlockGuard {
    #[cfg(unix)]
    fd: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    file: File,
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = retry_rustix_eintr("unlocking flock", Path::new("flock"), || {
                rustix::fs::flock(&self.fd, rustix::fs::FlockOperation::Unlock)
            });
        }
        #[cfg(not(unix))]
        let _ = self.file.unlock();
    }
}

pub(crate) fn verify_dir_fd_unchanged(
    dir: &Path,
    pinned_dir: &PinnedDir,
) -> Result<(), EurekaError> {
    validate_safe_path_boundary(dir)?;
    let (anchor, rel) = resolve_anchor_and_rel(dir)?;
    ensure_no_symlink_hops(&anchor, &rel)?;
    let cur_meta = std::fs::symlink_metadata(dir).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat directory `{}` failed: {err}", dir.display()).into_boxed_str(),
        )
    })?;
    ensure_real_dir_meta(
        &cur_meta,
        "parent directory replaced by symlink or non-directory",
        dir,
    )?;
    #[cfg(unix)]
    super::pinned_fs::verify_opened_dir_dev_ino(
        pinned_dir.as_raw_owned(),
        unix_dev_ino(&cur_meta),
        dir,
    )?;
    #[cfg(not(unix))]
    {
        let fd_meta = pinned_dir.std_dir().metadata().map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("pinned dir metadata `{}` failed: {err}", dir.display()).into_boxed_str(),
            )
        })?;
        if !fd_meta.is_dir() {
            return Err(EurekaError::ConfigOrReplica(
                format!(
                    "pinned parent FD is no longer a directory: {}",
                    dir.display()
                )
                .into_boxed_str(),
            ));
        }
        let canon = std::fs::canonicalize(dir).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("canonicalize `{}` failed: {err}", dir.display()).into_boxed_str(),
            )
        })?;
        if canon != pinned_dir.canon_path() {
            return Err(EurekaError::ChainTamper(
                format!(
                    "TOCTOU directory path mismatch before rename: {}",
                    dir.display()
                )
                .into_boxed_str(),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn try_acquire_exclusive_in_dir(
    dir: &PinnedDir,
    lock_name: &OsStr,
    display_path: &Path,
) -> Result<Option<FlockGuard>, EurekaError> {
    use rustix::fs::{FileType, Mode, OFlags};

    let lock_bytes = validate_unix_name_bytes(lock_name, display_path)?;
    let pre_stat = dir.statat_if_exists(lock_bytes, display_path)?;
    if let Some(ref st) = pre_stat
        && FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
    {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "lock path is not a regular file (symlink/FIFO/device/dir rejected): {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }

    let oflags =
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = retry_rustix_eintr("opening lock file", display_path, || {
        rustix::fs::openat(dir.as_fd(), lock_bytes, oflags, Mode::RUSR | Mode::WUSR)
    })?;
    let fd_stat = retry_rustix_eintr("statting lock file", display_path, || {
        rustix::fs::fstat(&fd)
    })?;
    if FileType::from_raw_mode(fd_stat.st_mode) != FileType::RegularFile {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "opened lock path is not a regular file: {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }
    if let Some(pre) = pre_stat
        && (fd_stat.st_dev, fd_stat.st_ino) != (pre.st_dev, pre.st_ino)
    {
        return Err(EurekaError::ChainTamper(
            format!(
                "TOCTOU inode mismatch opening lock file: {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }

    let mut eintr_count = 0usize;
    loop {
        match rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(Some(FlockGuard { fd })),
            Err(err) if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN => {
                return Ok(None);
            }
            Err(rustix::io::Errno::INTR) => {
                eintr_count += 1;
                if eintr_count > MAX_EINTR_RETRIES {
                    return Err(EurekaError::ConfigOrReplica(
                        format!(
                            "repeated EINTR trying exclusive flock `{}`",
                            display_path.display()
                        )
                        .into_boxed_str(),
                    ));
                }
            }
            Err(err) => return Err(io_error_from_errno(err)),
        }
    }
}

#[cfg(not(unix))]
fn try_acquire_exclusive_in_dir(
    dir: &PinnedDir,
    lock_name: &OsStr,
    display_path: &Path,
) -> Result<Option<FlockGuard>, EurekaError> {
    let lock_path = dir.canon_path().join(lock_name);
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && !meta.file_type().is_file()
    {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "lock path is not a regular file (symlink/FIFO/device/dir rejected): {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("open lock `{}` failed: {err}", display_path.display()).into_boxed_str(),
            )
        })?;
    match file.try_lock() {
        Ok(()) => Ok(Some(FlockGuard { file })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(err)) => Err(EurekaError::ConfigOrReplica(
            format!("flock `{}` failed: {err}", display_path.display()).into_boxed_str(),
        )),
    }
}

pub(crate) fn acquire_exclusive_in_dir_bounded(
    dir_fd: &PinnedDir,
    lock_name: &OsStr,
    lock_path: &Path,
    timeout: Duration,
) -> Result<FlockGuard, EurekaError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(guard) = try_acquire_exclusive_in_dir(dir_fd, lock_name, lock_path)? {
            return Ok(guard);
        }
        if Instant::now() >= deadline {
            return Err(EurekaError::ConfigOrReplica(
                format!(
                    "timed out waiting for exclusive dropbox lock `{}`",
                    lock_path.display()
                )
                .into_boxed_str(),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn write_all_fd_eintr(
    fd: &rustix::fd::OwnedFd,
    mut buf: &[u8],
    display_path: &Path,
) -> Result<(), EurekaError> {
    let mut eintr_count = 0usize;
    while !buf.is_empty() {
        match rustix::io::write(fd, buf) {
            Ok(0) => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("short write to temp file `{}`", display_path.display())
                        .into_boxed_str(),
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
                eintr_count = 0;
            }
            Err(rustix::io::Errno::INTR) => {
                eintr_count += 1;
                if eintr_count > MAX_EINTR_RETRIES {
                    return Err(EurekaError::ConfigOrReplica(
                        format!(
                            "repeated EINTR writing temp file `{}`",
                            display_path.display()
                        )
                        .into_boxed_str(),
                    ));
                }
            }
            Err(err) => return Err(io_error_from_errno(err)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unlink_temp_at_best_effort(dir: &PinnedDir, tmp_name: &[u8], display_path: &Path) {
    let _ = retry_rustix_eintr(
        "unlinking temp file",
        display_path,
        || match rustix::fs::unlinkat(dir.as_fd(), tmp_name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(err) => Err(err),
        },
    );
}

#[cfg(unix)]
fn open_exclusive_tmp_at_eintr(
    dir: &PinnedDir,
    tmp_name: &[u8],
    display_path: &Path,
) -> Result<Option<rustix::fd::OwnedFd>, EurekaError> {
    use rustix::fs::{Mode, OFlags};
    let oflags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    retry_rustix_eintr(
        "creating temp file",
        display_path,
        || match rustix::fs::openat(dir.as_fd(), tmp_name, oflags, Mode::RUSR | Mode::WUSR) {
            Ok(fd) => Ok(Some(fd)),
            Err(rustix::io::Errno::EXIST) => Ok(None),
            Err(err) => Err(err),
        },
    )
}

#[cfg(unix)]
fn atomic_write_unix(
    dir_fd: &PinnedDir,
    sync_dir: &Path,
    final_name: &OsStr,
    target_path: &Path,
    payload: &[u8],
    final_mode: u32,
    nonce: &AtomicU64,
) -> Result<(), EurekaError> {
    let final_name_bytes = validate_unix_name_bytes(final_name, target_path)?;
    let unix_mode = unix_mode_from_u32(final_mode, target_path)?;
    dir_fd.ensure_target_not_nonregular_or_symlink_at(final_name_bytes, target_path)?;
    for _ in 0..64 {
        let suffix = next_temp_suffix(nonce);
        let mut tmp_name_bytes = Vec::with_capacity(final_name_bytes.len() + suffix.len());
        tmp_name_bytes.extend_from_slice(final_name_bytes);
        tmp_name_bytes.extend_from_slice(suffix.as_bytes());
        let Some(tmp_fd) = open_exclusive_tmp_at_eintr(dir_fd, &tmp_name_bytes, target_path)?
        else {
            continue;
        };
        let mut renamed = false;
        let write_res = (|| -> Result<(), EurekaError> {
            write_all_fd_eintr(&tmp_fd, payload, target_path)?;
            let st = retry_rustix_eintr("statting temp file", target_path, || {
                rustix::fs::fstat(&tmp_fd)
            })?;
            if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile
            {
                return Err(EurekaError::ChainTamper(
                    format!(
                        "created temp file is not a regular file: {}",
                        target_path.display()
                    )
                    .into_boxed_str(),
                ));
            }
            retry_rustix_eintr("fchmod temp file", target_path, || {
                rustix::fs::fchmod(&tmp_fd, unix_mode)
            })?;
            retry_rustix_eintr("fsyncing temp file", target_path, || {
                rustix::fs::fsync(&tmp_fd)
            })?;
            drop(tmp_fd);
            verify_dir_fd_unchanged(sync_dir, dir_fd)?;
            dir_fd.ensure_target_not_nonregular_or_symlink_at(final_name_bytes, target_path)?;
            retry_rustix_eintr("renameat into pinned directory", target_path, || {
                rustix::fs::renameat(
                    dir_fd.as_fd(),
                    tmp_name_bytes.as_slice(),
                    dir_fd.as_fd(),
                    final_name_bytes,
                )
            })?;
            renamed = true;
            dir_fd.sync_all(sync_dir)
        })();
        if write_res.is_err() && !renamed {
            unlink_temp_at_best_effort(dir_fd, &tmp_name_bytes, target_path);
        }
        return write_res;
    }
    Err(EurekaError::ConfigOrReplica(
        format!(
            "exhausted unique atomic temp file attempts for {}",
            target_path.display()
        )
        .into_boxed_str(),
    ))
}

#[cfg(not(unix))]
fn atomic_write_non_unix(
    dir_fd: &PinnedDir,
    sync_dir: &Path,
    final_name: &OsStr,
    payload: &[u8],
    nonce: &AtomicU64,
) -> Result<(), EurekaError> {
    let pinned_target = dir_fd.canon_path().join(final_name);
    for _ in 0..64 {
        let mut os = pinned_target.as_os_str().to_os_string();
        os.push(next_temp_suffix(nonce));
        let tmp_path = PathBuf::from(os);
        let mut tmp_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("create temp `{}` failed: {err}", tmp_path.display()).into_boxed_str(),
                ));
            }
        };
        let mut renamed = false;
        let write_res = (|| -> Result<(), EurekaError> {
            tmp_file.write_all(payload).map_err(|err| {
                EurekaError::ConfigOrReplica(format!("write failed: {err}").into_boxed_str())
            })?;
            tmp_file.sync_all().map_err(|err| {
                EurekaError::ConfigOrReplica(format!("sync failed: {err}").into_boxed_str())
            })?;
            drop(tmp_file);
            verify_dir_fd_unchanged(sync_dir, dir_fd)?;
            ensure_target_not_nonregular_or_symlink(&pinned_target)?;
            fs::rename(&tmp_path, &pinned_target).map_err(|err| {
                EurekaError::ConfigOrReplica(format!("rename failed: {err}").into_boxed_str())
            })?;
            renamed = true;
            dir_fd.sync_all(sync_dir)?;
            Ok(())
        })();
        if write_res.is_err() && !renamed {
            let _ = fs::remove_file(&tmp_path);
        }
        return write_res;
    }
    Err(EurekaError::ConfigOrReplica(
        format!(
            "exhausted unique atomic temp file attempts for {}",
            pinned_target.display()
        )
        .into_boxed_str(),
    ))
}

/// Atomically writes `payload` into `final_name` inside an already-pinned `PinnedDir` with `0444`.
pub(crate) fn atomic_write_file_into_pinned_dir(
    dir_fd: &PinnedDir,
    sync_dir: &Path,
    final_name: &OsStr,
    target_path: &Path,
    payload: &[u8],
    final_mode: u32,
    nonce: &AtomicU64,
) -> Result<(), EurekaError> {
    verify_dir_fd_unchanged(sync_dir, dir_fd)?;
    #[cfg(unix)]
    {
        atomic_write_unix(
            dir_fd,
            sync_dir,
            final_name,
            target_path,
            payload,
            final_mode,
            nonce,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (final_mode, target_path);
        atomic_write_non_unix(dir_fd, sync_dir, final_name, payload, nonce)
    }
}
