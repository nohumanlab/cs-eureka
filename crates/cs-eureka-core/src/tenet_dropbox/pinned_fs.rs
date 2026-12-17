//! Pinned-directory atomic `0444` dropbox filesystem primitives.
//!
//! Pins directory inodes with `O_NOFOLLOW | O_DIRECTORY`, traverses/creates
//! subdirectories step-by-step via `mkdirat` + `openat`, acquires bounded
//! `flock` locks, and writes immutable `0444` files via `openat(O_CREAT|O_EXCL|O_NOFOLLOW)`,
//! `fstat`, `fchmod(0o444)`, `fsync`, `renameat`, and `dir_fd` sync, with
//! `unlinkat` cleanup on failure.

use std::ffi::{OsStr, OsString};
#[cfg(not(unix))]
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::schema::{EurekaError, scan_firewall_markers};

pub(crate) const MAX_EINTR_RETRIES: usize = 16;

/// Opaque handle to a verified, `O_NOFOLLOW`-pinned directory inode.
pub(crate) struct PinnedDir {
    #[cfg(unix)]
    fd: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    dir: File,
    #[cfg(not(unix))]
    canon_path: PathBuf,
}

impl PinnedDir {
    #[cfg(unix)]
    pub(crate) fn as_fd(&self) -> rustix::fd::BorrowedFd<'_> {
        rustix::fd::AsFd::as_fd(&self.fd)
    }

    #[cfg(unix)]
    pub(crate) fn as_raw_owned(&self) -> &rustix::fd::OwnedFd {
        &self.fd
    }

    #[cfg(not(unix))]
    pub(crate) fn std_dir(&self) -> &File {
        &self.dir
    }

    #[cfg(not(unix))]
    pub(crate) fn canon_path(&self) -> &Path {
        &self.canon_path
    }

    pub(crate) fn sync_all(&self, display_path: &Path) -> Result<(), EurekaError> {
        #[cfg(unix)]
        {
            retry_rustix_eintr("fsyncing pinned directory", display_path, || {
                rustix::fs::fsync(&self.fd)
            })
        }
        #[cfg(windows)]
        {
            let _ = display_path;
            // Windows rejects `FlushFileBuffers` (`File::sync_all`) on directory handles with
            // `ERROR_ACCESS_DENIED`; temp-file contents were already flushed before `fs::rename`.
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            self.dir.sync_all().map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!(
                        "fsyncing directory `{}` failed: {err}",
                        display_path.display()
                    )
                    .into_boxed_str(),
                )
            })
        }
    }

    #[cfg(unix)]
    pub(crate) fn statat_if_exists(
        &self,
        name: &[u8],
        display_path: &Path,
    ) -> Result<Option<rustix::fs::Stat>, EurekaError> {
        retry_rustix_eintr("inspecting", display_path, || {
            match rustix::fs::statat(&self.fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => Ok(Some(st)),
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    #[cfg(unix)]
    pub(crate) fn ensure_target_not_nonregular_or_symlink_at(
        &self,
        file_name: &[u8],
        display_path: &Path,
    ) -> Result<(), EurekaError> {
        if let Some(st) = self.statat_if_exists(file_name, display_path)?
            && rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile
        {
            return Err(EurekaError::ConfigOrReplica(
                format!(
                    "target path is not a regular file (symlink/FIFO/device/dir rejected): {}",
                    display_path.display()
                )
                .into_boxed_str(),
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn unix_dev_ino(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (meta.dev(), meta.ino())
}

pub(crate) fn companion_os_str(base: &OsStr, suffix: &str) -> OsString {
    let mut os = base.to_os_string();
    os.push(".");
    os.push(suffix);
    os
}

pub(crate) fn companion_path(base: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(companion_os_str(base.as_os_str(), suffix))
}

#[cfg(unix)]
pub(crate) fn validate_unix_name_bytes<'a>(
    name: &'a OsStr,
    display_path: &Path,
) -> Result<&'a [u8], EurekaError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(EurekaError::MalformedPayload(
            format!(
                "path component contains invalid byte: {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }
    Ok(bytes)
}

#[cfg(unix)]
pub(crate) fn io_error_from_errno(err: rustix::io::Errno) -> EurekaError {
    EurekaError::ConfigOrReplica(
        std::io::Error::from_raw_os_error(err.raw_os_error())
            .to_string()
            .into_boxed_str(),
    )
}

#[cfg(unix)]
pub(crate) fn retry_rustix_eintr<T, F>(
    op_desc: &str,
    display_path: &Path,
    mut f: F,
) -> Result<T, EurekaError>
where
    F: FnMut() -> rustix::io::Result<T>,
{
    let mut eintr_count = 0usize;
    loop {
        match f() {
            Ok(val) => return Ok(val),
            Err(rustix::io::Errno::INTR) => {
                eintr_count += 1;
                if eintr_count > MAX_EINTR_RETRIES {
                    return Err(EurekaError::ConfigOrReplica(
                        format!("repeated EINTR {op_desc} `{}`", display_path.display())
                            .into_boxed_str(),
                    ));
                }
            }
            Err(err) => return Err(io_error_from_errno(err)),
        }
    }
}

#[cfg(unix)]
pub(crate) fn unix_mode_from_u32(
    mode: u32,
    display_path: &Path,
) -> Result<rustix::fs::Mode, EurekaError> {
    use rustix::fs::Mode;
    const BITS: [(u32, Mode); 9] = [
        (0o400, Mode::RUSR),
        (0o200, Mode::WUSR),
        (0o100, Mode::XUSR),
        (0o040, Mode::RGRP),
        (0o020, Mode::WGRP),
        (0o010, Mode::XGRP),
        (0o004, Mode::ROTH),
        (0o002, Mode::WOTH),
        (0o001, Mode::XOTH),
    ];
    if mode & !0o777 != 0 {
        return Err(EurekaError::MalformedPayload(
            format!(
                "unsupported special mode bits {mode:#o} for `{}`",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }
    let mut out = Mode::empty();
    for (mask, flag) in BITS {
        if mode & mask != 0 {
            out |= flag;
        }
    }
    Ok(out)
}

pub(crate) fn next_temp_suffix(nonce: &AtomicU64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = nonce.fetch_add(1, Ordering::Relaxed);
    format!(".tmp.{}.{nanos}.{seq}", std::process::id())
}

pub(crate) fn ensure_real_dir_meta(
    meta: &std::fs::Metadata,
    context: &str,
    dir: &Path,
) -> Result<(), EurekaError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(EurekaError::ConfigOrReplica(
            format!("{context}: {}", dir.display()).into_boxed_str(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_safe_path_boundary(path: &Path) -> Result<(), EurekaError> {
    if path.as_os_str().is_empty() {
        return Err(EurekaError::MalformedPayload(
            "empty path rejected fail-closed".into(),
        ));
    }
    let raw = path.to_string_lossy();
    if raw.bytes().any(|b| b == 0) {
        return Err(EurekaError::MalformedPayload(
            "NUL byte in path rejected fail-closed".into(),
        ));
    }
    if let Some(marker) = scan_firewall_markers(&raw) {
        return Err(EurekaError::MalformedPayload(
            format!("Cross-Cortex privacy firewall blocked path marker `{marker}`")
                .into_boxed_str(),
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(EurekaError::ConfigOrReplica(
            format!("symlink path rejected fail-closed: {}", path.display()).into_boxed_str(),
        ));
    }
    let mut verified_ancestor = false;
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon) = std::fs::canonicalize(ancestor) {
            if let Some(marker) = scan_firewall_markers(&canon.to_string_lossy()) {
                return Err(EurekaError::MalformedPayload(
                    format!("Cross-Cortex privacy firewall blocked canonical marker `{marker}`")
                        .into_boxed_str(),
                ));
            }
            verified_ancestor = true;
            break;
        }
    }
    if !verified_ancestor && path.is_relative() {
        let cwd = std::env::current_dir().map_err(|err| {
            EurekaError::ConfigOrReplica(format!("current_dir failed: {err}").into_boxed_str())
        })?;
        let canon_cwd = std::fs::canonicalize(&cwd).map_err(|err| {
            EurekaError::ConfigOrReplica(format!("canonicalize cwd failed: {err}").into_boxed_str())
        })?;
        if let Some(marker) = scan_firewall_markers(&canon_cwd.to_string_lossy()) {
            return Err(EurekaError::MalformedPayload(
                format!("Cross-Cortex privacy firewall blocked cwd marker `{marker}`")
                    .into_boxed_str(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn ensure_target_not_nonregular_or_symlink(path: &Path) -> Result<(), EurekaError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(EurekaError::ConfigOrReplica(
                    format!(
                        "target path is not a regular file (symlink/FIFO/device/dir rejected): {}",
                        path.display()
                    )
                    .into_boxed_str(),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(EurekaError::ConfigOrReplica(
            format!("stat target `{}` failed: {err}", path.display()).into_boxed_str(),
        )),
    }
}

fn is_real_existing_dir(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir()
    )
}

fn sanitize_relative_subdirs(rel: &Path) -> Result<PathBuf, EurekaError> {
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => clean.push(seg),
            Component::CurDir => {}
            _ => {
                return Err(EurekaError::MalformedPayload(
                    format!("unsafe directory component in `{}`", rel.display()).into_boxed_str(),
                ));
            }
        }
    }
    Ok(clean)
}

pub(crate) fn resolve_anchor_and_rel(dir: &Path) -> Result<(PathBuf, PathBuf), EurekaError> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok((PathBuf::from("."), PathBuf::new()));
    }
    if dir.is_relative() {
        return Ok((PathBuf::from("."), sanitize_relative_subdirs(dir)?));
    }
    for anchor_root in [Some(std::env::temp_dir()), std::env::current_dir().ok()]
        .into_iter()
        .flatten()
    {
        if is_real_existing_dir(&anchor_root)
            && let Ok(rel) = dir.strip_prefix(&anchor_root)
        {
            return Ok((anchor_root, sanitize_relative_subdirs(rel)?));
        }
    }
    let (mut anchor, mut tail) = (PathBuf::new(), PathBuf::new());
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => anchor.push(p.as_os_str()),
            Component::RootDir => anchor.push(Component::RootDir.as_os_str()),
            Component::Normal(seg) if !seg.is_empty() => tail.push(seg),
            Component::CurDir | Component::Normal(_) => {}
            Component::ParentDir => {
                return Err(EurekaError::MalformedPayload(
                    format!(
                        "parent directory path must not contain `..`: {}",
                        dir.display()
                    )
                    .into_boxed_str(),
                ));
            }
        }
    }
    if anchor.as_os_str().is_empty() {
        anchor.push(".");
    }
    Ok((anchor, tail))
}

pub(crate) fn ensure_no_symlink_hops(anchor: &Path, rel: &Path) -> Result<(), EurekaError> {
    let mut cur = anchor.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => ensure_real_dir_meta(
                    &meta,
                    "intermediate directory is symlink or non-directory",
                    &cur,
                )?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(EurekaError::ConfigOrReplica(
                        format!("stat dir `{}` failed: {err}", cur.display()).into_boxed_str(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Walks every path hop from anchor to leaf checking `symlink_metadata`, rejecting any
/// intermediate or leaf symlink (and non-directory parent or non-regular file leaf).
pub(crate) fn verify_path_hops(path: &Path) -> Result<std::fs::Metadata, EurekaError> {
    let raw_s = path.to_string_lossy();
    if raw_s.ends_with('/') || raw_s.ends_with('\\') {
        return Err(EurekaError::MalformedPayload(
            format!(
                "dropbox packet path must not end with separator: `{}`",
                path.display()
            )
            .into_boxed_str(),
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (anchor, rel_parent) = resolve_anchor_and_rel(parent)?;
    let anchor_meta = std::fs::symlink_metadata(&anchor).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat anchor `{}` failed: {err}", anchor.display()).into_boxed_str(),
        )
    })?;
    ensure_real_dir_meta(
        &anchor_meta,
        "symlink or non-directory anchor forbidden",
        &anchor,
    )?;
    let mut cur = anchor;
    for comp in rel_parent.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = std::fs::symlink_metadata(&cur).map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("stat dir hop `{}` failed: {err}", cur.display()).into_boxed_str(),
                )
            })?;
            ensure_real_dir_meta(
                &meta,
                "intermediate directory is symlink or non-directory",
                &cur,
            )?;
        }
    }
    let leaf_meta = std::fs::symlink_metadata(path).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat leaf `{}` failed: {err}", path.display()).into_boxed_str(),
        )
    })?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "symlink or non-regular dropbox packet forbidden: `{}`",
                path.display()
            )
            .into_boxed_str(),
        ));
    }
    Ok(leaf_meta)
}

#[cfg(unix)]
pub(crate) fn verify_opened_dir_dev_ino(
    fd: &rustix::fd::OwnedFd,
    expected_dev_ino: (u64, u64),
    display_path: &Path,
) -> Result<(), EurekaError> {
    let fd_stat = retry_rustix_eintr("statting opened directory", display_path, || {
        rustix::fs::fstat(fd)
    })?;
    if rustix::fs::FileType::from_raw_mode(fd_stat.st_mode) != rustix::fs::FileType::Directory {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "opened parent is not a directory: {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }
    if (fd_stat.st_dev, fd_stat.st_ino) != expected_dev_ino {
        return Err(EurekaError::ChainTamper(
            format!(
                "TOCTOU inode mismatch opening directory: {}",
                display_path.display()
            )
            .into_boxed_str(),
        ));
    }
    Ok(())
}

/// Validates and opens a real directory (not a symlink) with `O_NOFOLLOW` + `(dev, ino)` check.
pub(crate) fn open_real_dir_nofollow(dir: &Path) -> Result<PinnedDir, EurekaError> {
    validate_safe_path_boundary(dir)?;
    let (anchor, rel) = resolve_anchor_and_rel(dir)?;
    ensure_no_symlink_hops(&anchor, &rel)?;
    let pre_meta = std::fs::symlink_metadata(dir).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat directory `{}` failed: {err}", dir.display()).into_boxed_str(),
        )
    })?;
    ensure_real_dir_meta(&pre_meta, "directory is symlink or non-directory", dir)?;
    let canon = std::fs::canonicalize(dir).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("canonicalize `{}` failed: {err}", dir.display()).into_boxed_str(),
        )
    })?;
    if let Some(marker) = scan_firewall_markers(&canon.to_string_lossy()) {
        return Err(EurekaError::MalformedPayload(
            format!("Cross-Cortex privacy firewall blocked canonical marker `{marker}`")
                .into_boxed_str(),
        ));
    }
    let canon_meta = std::fs::symlink_metadata(&canon).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("stat canonical `{}` failed: {err}", canon.display()).into_boxed_str(),
        )
    })?;
    ensure_real_dir_meta(
        &canon_meta,
        "canonical directory is symlink or non-directory",
        dir,
    )?;
    #[cfg(unix)]
    if unix_dev_ino(&pre_meta) != unix_dev_ino(&canon_meta) {
        return Err(EurekaError::ChainTamper(
            format!(
                "TOCTOU inode mismatch verifying directory: {}",
                dir.display()
            )
            .into_boxed_str(),
        ));
    }

    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        let canon_bytes = canon.as_os_str().as_bytes();
        let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = retry_rustix_eintr("opening directory", dir, || {
            rustix::fs::openat(rustix::fs::CWD, canon_bytes, oflags, Mode::empty())
        })?;
        verify_opened_dir_dev_ino(&fd, unix_dev_ino(&canon_meta), dir)?;
        Ok(PinnedDir { fd })
    }
    #[cfg(not(unix))]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        }
        let dir_fd = opts.open(&canon).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("open directory `{}` failed: {err}", dir.display()).into_boxed_str(),
            )
        })?;
        let dir_meta = dir_fd.metadata().map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("metadata `{}` failed: {err}", dir.display()).into_boxed_str(),
            )
        })?;
        if !dir_meta.is_dir() {
            return Err(EurekaError::ConfigOrReplica(
                format!("opened parent is not a directory: {}", dir.display()).into_boxed_str(),
            ));
        }
        Ok(PinnedDir {
            dir: dir_fd,
            canon_path: canon,
        })
    }
}

#[cfg(unix)]
fn try_open_subdir_at(
    parent: &PinnedDir,
    seg_bytes: &[u8],
    display_path: &Path,
) -> Result<Option<rustix::fd::OwnedFd>, EurekaError> {
    use rustix::fs::{Mode, OFlags};
    let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut eintr_count = 0usize;
    loop {
        match rustix::fs::openat(&parent.fd, seg_bytes, oflags, Mode::empty()) {
            Ok(fd) => return Ok(Some(fd)),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(err) if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::NOTDIR => {
                return Err(EurekaError::ConfigOrReplica(
                    format!(
                        "intermediate directory is symlink or non-directory: {}",
                        display_path.display()
                    )
                    .into_boxed_str(),
                ));
            }
            Err(rustix::io::Errno::INTR) => {
                eintr_count += 1;
                if eintr_count > MAX_EINTR_RETRIES {
                    return Err(EurekaError::ConfigOrReplica(
                        format!(
                            "repeated EINTR opening directory `{}`",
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

fn step_into_or_create_dir(
    parent: &PinnedDir,
    seg: &OsStr,
    display_path: &Path,
) -> Result<PinnedDir, EurekaError> {
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode};
        let seg_bytes = validate_unix_name_bytes(seg, display_path)?;
        let child_fd = if let Some(fd) = try_open_subdir_at(parent, seg_bytes, display_path)? {
            fd
        } else {
            retry_rustix_eintr(
                "creating directory",
                display_path,
                || match rustix::fs::mkdirat(&parent.fd, seg_bytes, Mode::RWXU) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
                    Err(err) => Err(err),
                },
            )?;
            try_open_subdir_at(parent, seg_bytes, display_path)?.ok_or_else(|| {
                EurekaError::ChainTamper(
                    format!(
                        "subdirectory missing right after mkdirat: {}",
                        display_path.display()
                    )
                    .into_boxed_str(),
                )
            })?
        };
        let lstat = parent
            .statat_if_exists(seg_bytes, display_path)?
            .ok_or_else(|| {
                EurekaError::ChainTamper(
                    format!(
                        "subdirectory vanished immediately after openat: {}",
                        display_path.display()
                    )
                    .into_boxed_str(),
                )
            })?;
        if FileType::from_raw_mode(lstat.st_mode) != FileType::Directory {
            return Err(EurekaError::ConfigOrReplica(
                format!(
                    "intermediate directory is symlink or non-directory: {}",
                    display_path.display()
                )
                .into_boxed_str(),
            ));
        }
        verify_opened_dir_dev_ino(&child_fd, (lstat.st_dev, lstat.st_ino), display_path)?;
        Ok(PinnedDir { fd: child_fd })
    }
    #[cfg(not(unix))]
    {
        let next_path = parent.canon_path.join(seg);
        match std::fs::symlink_metadata(&next_path) {
            Ok(meta) => ensure_real_dir_meta(
                &meta,
                "intermediate directory is symlink or non-directory",
                display_path,
            )?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&next_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(EurekaError::ConfigOrReplica(
                            format!("create dir `{}` failed: {e}", next_path.display())
                                .into_boxed_str(),
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(EurekaError::ConfigOrReplica(
                    format!("stat dir `{}` failed: {err}", next_path.display()).into_boxed_str(),
                ));
            }
        }
        open_real_dir_nofollow(&next_path)
    }
}

pub(crate) fn open_or_create_subdirs_from_pinned(
    mut cur: PinnedDir,
    base_display: &Path,
    rel_subdirs: &Path,
) -> Result<PinnedDir, EurekaError> {
    let mut step_display = base_display.to_path_buf();
    for comp in rel_subdirs.components() {
        let Component::Normal(seg) = comp else {
            return Err(EurekaError::MalformedPayload(
                format!(
                    "unsafe relative directory component in `{}`",
                    rel_subdirs.display()
                )
                .into_boxed_str(),
            ));
        };
        if seg.is_empty() {
            return Err(EurekaError::MalformedPayload(
                format!("empty directory segment in `{}`", rel_subdirs.display()).into_boxed_str(),
            ));
        }
        step_display.push(seg);
        if let Some(marker) = scan_firewall_markers(&step_display.to_string_lossy()) {
            return Err(EurekaError::MalformedPayload(
                format!("Cross-Cortex privacy firewall blocked dir marker `{marker}`")
                    .into_boxed_str(),
            ));
        }
        cur = step_into_or_create_dir(&cur, seg, &step_display)?;
    }
    Ok(cur)
}

pub(crate) fn create_and_pin_parent_nofollow(dir: &Path) -> Result<PinnedDir, EurekaError> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return open_real_dir_nofollow(Path::new("."));
    }
    validate_safe_path_boundary(dir)?;
    let (anchor, rel) = resolve_anchor_and_rel(dir)?;
    let anchor_fd = open_real_dir_nofollow(&anchor)?;
    open_or_create_subdirs_from_pinned(anchor_fd, &anchor, &rel)
}
