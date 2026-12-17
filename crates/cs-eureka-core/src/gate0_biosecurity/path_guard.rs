//! Lexical path normalization & FD-based `openat(..., O_NOFOLLOW)` guards.

use std::ffi::OsStr;
use std::fs;
#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use rustix::fd::{AsFd as _, OwnedFd};
#[cfg(unix)]
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
#[cfg(unix)]
use rustix::io::Errno;

use crate::schema::{EurekaError, scan_firewall_markers};

#[cfg(unix)]
const MAX_EINTR_RETRIES: usize = 16;

/// Normalizes `path` lexically (`components().collect()`) so trailing `/` and `/.`
/// cannot bypass `lstat` or `O_NOFOLLOW` symlink checks, while rejecting empty paths,
/// NUL bytes, and `..` parent traversal.
pub fn normalize_lexical_path(path: &Path) -> Result<PathBuf, EurekaError> {
    if path.as_os_str().is_empty() {
        return Err(EurekaError::MalformedPayload(
            "path must not be empty".into(),
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(EurekaError::MalformedPayload(
            "path contains forbidden NUL byte".into(),
        ));
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(EurekaError::MalformedPayload(
                format!(
                    "path `{}` must not contain `..` parent traversal",
                    path.display()
                )
                .into_boxed_str(),
            ));
        }
        normalized.push(comp);
    }
    if normalized.as_os_str().is_empty() {
        return Err(EurekaError::MalformedPayload(
            "normalized path must not be empty".into(),
        ));
    }
    Ok(normalized)
}

/// Rejects any canonicalized existing ancestor of `path` that triggers firewall markers.
pub fn validate_canonical_firewall_ancestors(path: &Path) -> Result<(), EurekaError> {
    for ancestor in path.ancestors() {
        let probe = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        if let Ok(canon) = fs::canonicalize(probe) {
            if let Some(marker) = scan_firewall_markers(&canon.to_string_lossy()) {
                return Err(EurekaError::ConfigOrReplica(
                    format!("canonical ancestor contains forbidden firewall marker: {marker}")
                        .into_boxed_str(),
                ));
            }
            break;
        }
        if ancestor.as_os_str().is_empty() {
            break;
        }
    }
    Ok(())
}

#[cfg(all(unix, target_os = "linux"))]
const fn intermediate_dir_oflags() -> OFlags {
    OFlags::PATH
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
}

#[cfg(all(unix, not(target_os = "linux")))]
const fn intermediate_dir_oflags() -> OFlags {
    OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
const fn strict_dir_oflags() -> OFlags {
    OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
const fn leaf_nofollow_oflags() -> OFlags {
    OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
fn validate_segment_bytes<'a>(
    seg: &'a OsStr,
    display_path: &Path,
) -> Result<&'a [u8], EurekaError> {
    let bytes = seg.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(EurekaError::MalformedPayload(
            format!("invalid path component in `{}`", display_path.display()).into_boxed_str(),
        ));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn retry_eintr<T, F>(mut f: F) -> rustix::io::Result<T>
where
    F: FnMut() -> rustix::io::Result<T>,
{
    for _ in 0..=MAX_EINTR_RETRIES {
        match f() {
            Ok(val) => return Ok(val),
            Err(Errno::INTR) => {}
            Err(err) => return Err(err),
        }
    }
    Err(Errno::INTR)
}

#[cfg(unix)]
fn statat_nofollow_opt(
    dir_fd: rustix::fd::BorrowedFd<'_>,
    seg_bytes: &[u8],
    display_path: &Path,
) -> Result<Option<rustix::fs::Stat>, EurekaError> {
    match retry_eintr(|| rustix::fs::statat(dir_fd, seg_bytes, AtFlags::SYMLINK_NOFOLLOW)) {
        Ok(st) => Ok(Some(st)),
        Err(Errno::NOENT) => Ok(None),
        Err(err) => {
            let io_err = std::io::Error::from_raw_os_error(err.raw_os_error());
            Err(EurekaError::ConfigOrReplica(
                format!("stat `{}` failed: {io_err}", display_path.display()).into_boxed_str(),
            ))
        }
    }
}

#[cfg(unix)]
fn try_open_step_nofollow(
    dir_fd: rustix::fd::BorrowedFd<'_>,
    seg_bytes: &[u8],
    flags: OFlags,
    display_path: &Path,
) -> Result<Option<OwnedFd>, EurekaError> {
    match retry_eintr(|| rustix::fs::openat(dir_fd, seg_bytes, flags, Mode::empty())) {
        Ok(fd) => {
            let st = rustix::fs::fstat(&fd).map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("fstat `{}` failed: {err}", display_path.display()).into_boxed_str(),
                )
            })?;
            if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                return Err(EurekaError::ConfigOrReplica(
                    format!("symlink rejected at `{}`", display_path.display()).into_boxed_str(),
                ));
            }
            Ok(Some(fd))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            if let Some(st) = statat_nofollow_opt(dir_fd, seg_bytes, display_path)?
                && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
            {
                return Err(EurekaError::ConfigOrReplica(
                    format!("symlink rejected at `{}`", display_path.display()).into_boxed_str(),
                ));
            }
            Err(EurekaError::ConfigOrReplica(
                format!(
                    "unsafe non-directory or symlink at `{}`",
                    display_path.display()
                )
                .into_boxed_str(),
            ))
        }
        Err(Errno::ACCESS) => {
            if !flags.contains(OFlags::DIRECTORY)
                && let Some(st) = statat_nofollow_opt(dir_fd, seg_bytes, display_path)?
                && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
            {
                return Err(EurekaError::ConfigOrReplica(
                    format!("symlink rejected at `{}`", display_path.display()).into_boxed_str(),
                ));
            }
            let io_err = std::io::Error::from_raw_os_error(Errno::ACCESS.raw_os_error());
            Err(EurekaError::ConfigOrReplica(
                format!("open `{}` failed: {io_err}", display_path.display()).into_boxed_str(),
            ))
        }
        Err(err) => {
            let io_err = std::io::Error::from_raw_os_error(err.raw_os_error());
            Err(EurekaError::ConfigOrReplica(
                format!("open `{}` failed: {io_err}", display_path.display()).into_boxed_str(),
            ))
        }
    }
}

#[cfg(unix)]
fn split_anchor_and_normals(norm: &Path) -> (PathBuf, Vec<&OsStr>) {
    let mut anchor = PathBuf::new();
    let mut normals = Vec::new();
    for comp in norm.components() {
        match comp {
            Component::Prefix(p) => anchor.push(p.as_os_str()),
            Component::RootDir => anchor.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if anchor.as_os_str().is_empty() {
                    anchor.push(".");
                }
            }
            Component::Normal(seg) => normals.push(seg),
            Component::ParentDir => {}
        }
    }
    if anchor.as_os_str().is_empty() {
        anchor.push(".");
    }
    (anchor, normals)
}

#[cfg(unix)]
fn initial_step_path(anchor: &Path, norm: &Path) -> PathBuf {
    if anchor == Path::new(".") && !norm.starts_with(".") {
        PathBuf::new()
    } else {
        anchor.to_path_buf()
    }
}

#[cfg(unix)]
fn anchor_bytes(anchor: &Path) -> &[u8] {
    if anchor == Path::new("/") {
        b"/".as_slice()
    } else {
        anchor.as_os_str().as_bytes()
    }
}

#[cfg(unix)]
fn open_anchor_fd(anchor: &Path) -> Result<OwnedFd, EurekaError> {
    try_open_step_nofollow(CWD, anchor_bytes(anchor), intermediate_dir_oflags(), anchor)?
        .ok_or_else(|| {
            EurekaError::ConfigOrReplica(
                format!("anchor directory missing: `{}`", anchor.display()).into_boxed_str(),
            )
        })
}

#[cfg(unix)]
fn walk_path_nofollow_strict(
    path: &Path,
    need_readable_anchor_leaf: bool,
) -> Result<(PathBuf, Option<OwnedFd>), EurekaError> {
    let norm = normalize_lexical_path(path)?;
    let (anchor, normals) = split_anchor_and_normals(&norm);
    if normals.is_empty() {
        let flags = if need_readable_anchor_leaf {
            leaf_nofollow_oflags()
        } else {
            intermediate_dir_oflags()
        };
        let fd = try_open_step_nofollow(CWD, anchor_bytes(&anchor), flags, &norm)?;
        return Ok((norm, fd));
    }
    let cur_fd = open_anchor_fd(&anchor)?;
    let step_path = initial_step_path(&anchor, &norm);
    let leaf_fd = walk_segments_nofollow(cur_fd, step_path, &normals, true)?;
    Ok((norm, leaf_fd))
}

#[cfg(unix)]
fn walk_segments_nofollow(
    mut cur_fd: OwnedFd,
    mut step_path: PathBuf,
    segments: &[&OsStr],
    allow_non_dir_leaf: bool,
) -> Result<Option<OwnedFd>, EurekaError> {
    let dir_flags = intermediate_dir_oflags();
    let leaf_flags = leaf_nofollow_oflags();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        step_path.push(seg);
        let seg_bytes = validate_segment_bytes(seg, &step_path)?;
        let flags = if is_last && allow_non_dir_leaf {
            leaf_flags
        } else {
            dir_flags
        };
        let Some(next_fd) = try_open_step_nofollow(cur_fd.as_fd(), seg_bytes, flags, &step_path)?
        else {
            return Ok(None);
        };
        cur_fd = next_fd;
    }
    Ok(Some(cur_fd))
}

/// Validates every existing component of `path` with `openat(..., O_NOFOLLOW)`, rejecting
/// symlinks (including trailing `/` and `/.` after lexical normalization) without TOCTOU.
pub fn validate_no_symlink_components(path: &Path) -> Result<PathBuf, EurekaError> {
    #[cfg(unix)]
    {
        let (norm, _fd) = walk_path_nofollow_strict(path, false)?;
        Ok(norm)
    }
    #[cfg(not(unix))]
    {
        let norm = normalize_lexical_path(path)?;
        let mut cur = PathBuf::new();
        for comp in norm.components() {
            cur.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(EurekaError::ConfigOrReplica(
                    format!("symlink rejected at `{}`", cur.display()).into_boxed_str(),
                ));
            }
        }
        Ok(norm)
    }
}

/// Opens `path` directly with `O_NOFOLLOW` if it exists (returns `Ok(None)` on `ENOENT`),
/// rejecting symlinks after lexical normalization of trailing `/` and `/.`.
#[cfg(unix)]
pub fn open_existing_leaf_nofollow(path: &Path) -> Result<Option<(PathBuf, OwnedFd)>, EurekaError> {
    let norm = normalize_lexical_path(path)?;
    let bytes = norm.as_os_str().as_bytes();
    match try_open_step_nofollow(CWD, bytes, leaf_nofollow_oflags(), &norm)? {
        Some(fd) => Ok(Some((norm, fd))),
        None => Ok(None),
    }
}

/// Walks every component of `path` from anchor to leaf using `openat(..., O_NOFOLLOW)`,
/// returning the verified leaf `OwnedFd` in one atomic FD chain (`Ok(None)` on `ENOENT`).
#[cfg(unix)]
pub fn open_existing_leaf_nofollow_strict(
    path: &Path,
) -> Result<Option<(PathBuf, OwnedFd)>, EurekaError> {
    let (norm, opt_fd) = walk_path_nofollow_strict(path, true)?;
    Ok(opt_fd.map(|fd| (norm, fd)))
}

/// Reads a verified regular-file `OwnedFd` bounded by `max_bytes` without re-opening by path.
#[cfg(unix)]
pub fn read_owned_fd_bounded(fd: &OwnedFd, max_bytes: usize) -> Result<Vec<u8>, EurekaError> {
    let st = rustix::fs::fstat(fd).map_err(|err| {
        EurekaError::MalformedPayload(format!("fstat failed: {err}").into_boxed_str())
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(EurekaError::MalformedPayload(
            "target must be a regular file (symlink/fifo/dir rejected)".into(),
        ));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(0);
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if file_len > cap {
        return Err(EurekaError::MalformedPayload(
            format!("file exceeds max bound of {max_bytes} bytes").into_boxed_str(),
        ));
    }
    let mut out = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    let mut buf = [0_u8; 8192];
    loop {
        let n = retry_eintr(|| rustix::io::read(fd.as_fd(), &mut buf[..])).map_err(|err| {
            let io_err = std::io::Error::from_raw_os_error(err.raw_os_error());
            EurekaError::MalformedPayload(format!("file read error: {io_err}").into_boxed_str())
        })?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > max_bytes {
            return Err(EurekaError::MalformedPayload(
                format!("streamed input exceeded {max_bytes} bytes").into_boxed_str(),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Validates `base` and `target` via FD-based `openat(..., O_NOFOLLOW)` across all existing
/// components (covering both subpaths under `base` and paths placed outside `base`).
pub fn validate_no_symlink_subpath(base: &Path, target: &Path) -> Result<(), EurekaError> {
    let norm_base = normalize_lexical_path(base)?;
    let norm_target = normalize_lexical_path(target)?;
    #[cfg(unix)]
    {
        if let Ok(rel) = norm_target.strip_prefix(&norm_base) {
            let (base_anchor, base_normals) = split_anchor_and_normals(&norm_base);
            let rel_normals: Vec<&OsStr> = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(seg) => Some(seg),
                    _ => None,
                })
                .collect();
            let base_fd_start = open_anchor_fd(&base_anchor)?;
            let base_step = initial_step_path(&base_anchor, &norm_base);
            let Some(base_fd) = walk_segments_nofollow(
                base_fd_start,
                base_step,
                &base_normals,
                rel_normals.is_empty(),
            )?
            else {
                return Ok(());
            };
            if !rel_normals.is_empty() {
                let _ = walk_segments_nofollow(base_fd, norm_base, &rel_normals, true)?;
            }
            return Ok(());
        }
        let _ = validate_no_symlink_components(&norm_base)?;
        let _ = validate_no_symlink_components(&norm_target)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = validate_no_symlink_components(&norm_base)?;
        let _ = validate_no_symlink_components(&norm_target)?;
        Ok(())
    }
}

#[cfg(unix)]
fn step_or_create_dir_fd(
    cur_fd: &OwnedFd,
    seg_bytes: &[u8],
    flags: OFlags,
    step_path: &Path,
) -> Result<OwnedFd, EurekaError> {
    if let Some(next_fd) = try_open_step_nofollow(cur_fd.as_fd(), seg_bytes, flags, step_path)? {
        return Ok(next_fd);
    }
    if let Err(err) =
        retry_eintr(
            || match rustix::fs::mkdirat(cur_fd.as_fd(), seg_bytes, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => Ok(()),
                Err(err) => Err(err),
            },
        )
    {
        let io_err = std::io::Error::from_raw_os_error(err.raw_os_error());
        return Err(EurekaError::ConfigOrReplica(
            format!("cannot create dir {}: {io_err}", step_path.display()).into_boxed_str(),
        ));
    }
    let child_fd = try_open_step_nofollow(cur_fd.as_fd(), seg_bytes, flags, step_path)?
        .ok_or_else(|| {
            EurekaError::ConfigOrReplica(
                format!("directory vanished after mkdirat: {}", step_path.display())
                    .into_boxed_str(),
            )
        })?;
    let lstat = statat_nofollow_opt(cur_fd.as_fd(), seg_bytes, step_path)?.ok_or_else(|| {
        EurekaError::ConfigOrReplica(
            format!("directory missing on statat: {}", step_path.display()).into_boxed_str(),
        )
    })?;
    let fstat = rustix::fs::fstat(&child_fd).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("fstat `{}` failed: {err}", step_path.display()).into_boxed_str(),
        )
    })?;
    if FileType::from_raw_mode(lstat.st_mode) != FileType::Directory
        || (lstat.st_dev, lstat.st_ino) != (fstat.st_dev, fstat.st_ino)
    {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "unsafe non-directory or symlink parent {}",
                step_path.display()
            )
            .into_boxed_str(),
        ));
    }
    Ok(child_fd)
}

#[cfg(unix)]
fn create_dir_chain_nofollow(norm: &Path) -> Result<(), EurekaError> {
    let (anchor, normals) = split_anchor_and_normals(norm);
    let mut cur_fd = open_anchor_fd(&anchor)?;
    let mut step_path = initial_step_path(&anchor, norm);
    let dir_flags = intermediate_dir_oflags();
    let final_flags = strict_dir_oflags();
    for (idx, seg) in normals.iter().enumerate() {
        let is_last = idx + 1 == normals.len();
        step_path.push(seg);
        let seg_bytes = validate_segment_bytes(seg, &step_path)?;
        let flags = if is_last { final_flags } else { dir_flags };
        cur_fd = step_or_create_dir_fd(&cur_fd, seg_bytes, flags, &step_path)?;
    }
    if normals.is_empty() {
        cur_fd = try_open_step_nofollow(CWD, norm.as_os_str().as_bytes(), final_flags, norm)?
            .ok_or_else(|| {
                EurekaError::ConfigOrReplica(
                    format!("unsafe non-directory or symlink parent {}", norm.display())
                        .into_boxed_str(),
                )
            })?;
    }
    drop(cur_fd);
    Ok(())
}

/// Rejects `..` traversal, canonical firewall escapes, and symlinked ancestors/targets before
/// step-by-step `openat(O_DIRECTORY | O_NOFOLLOW)` + `mkdirat` directory creation.
pub fn ensure_safe_dir_no_symlink(dir: &Path) -> Result<(), EurekaError> {
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(EurekaError::ConfigOrReplica(
            "refusing directory path containing `..` parent traversal".into(),
        ));
    }
    let norm = normalize_lexical_path(dir)?;
    if scan_firewall_markers(&dir.to_string_lossy()).is_some()
        || scan_firewall_markers(&norm.to_string_lossy()).is_some()
    {
        return Err(EurekaError::ConfigOrReplica(
            "refusing to create directory inside forbidden firewall path".into(),
        ));
    }
    validate_canonical_firewall_ancestors(&norm)?;

    #[cfg(unix)]
    create_dir_chain_nofollow(&norm)?;
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&norm).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("cannot create dir {}: {err}", norm.display()).into_boxed_str(),
            )
        })?;
        let _dir_fd = OpenOptions::new().read(true).open(&norm).map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!(
                    "unsafe non-directory or symlink parent {}: {err}",
                    norm.display()
                )
                .into_boxed_str(),
            )
        })?;
    }

    let canon_dir = fs::canonicalize(&norm).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("cannot canonicalize dir {}: {err}", norm.display()).into_boxed_str(),
        )
    })?;
    if scan_firewall_markers(&canon_dir.to_string_lossy()).is_some() {
        return Err(EurekaError::ConfigOrReplica(
            "refusing directory inside canonical forbidden firewall path".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn lexical_normalization_strips_trailing_slash_and_dot_safely() {
        assert_eq!(
            normalize_lexical_path(Path::new("/bin/")).ok(),
            Some(PathBuf::from("/bin"))
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/bin/.")).ok(),
            Some(PathBuf::from("/bin"))
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/")).ok(),
            Some(PathBuf::from("/"))
        );
        assert_eq!(
            normalize_lexical_path(Path::new(".")).ok(),
            Some(PathBuf::from("."))
        );
        assert_eq!(
            normalize_lexical_path(Path::new("./sub/./")).ok(),
            Some(PathBuf::from("./sub"))
        );
        assert!(normalize_lexical_path(Path::new("")).is_err());
        assert!(normalize_lexical_path(Path::new("/tmp/../etc")).is_err());
    }

    #[test]
    fn ensure_safe_dir_rejects_trailing_slash_dot_and_nested_symlink_without_touching_target() {
        let Some(tmp) = tempdir().ok() else {
            return;
        };
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link_dir");
        assert!(fs::create_dir_all(&real_dir).is_ok());
        assert!(symlink(&real_dir, &link_dir).is_ok());

        let slash = PathBuf::from(format!("{}/", link_dir.display()));
        let dot = PathBuf::from(format!("{}/.", link_dir.display()));
        let nested = link_dir.join("should_not_exist");
        assert!(ensure_safe_dir_no_symlink(&slash).is_err());
        assert!(ensure_safe_dir_no_symlink(&dot).is_err());
        assert!(ensure_safe_dir_no_symlink(&nested).is_err());
        assert!(!real_dir.join("should_not_exist").exists());
    }

    #[test]
    fn open_existing_leaf_nofollow_strict_rejects_ancestor_and_leaf_symlinks() {
        let Some(tmp) = tempdir().ok() else {
            return;
        };
        let real_sub = tmp.path().join("real_parent").join("bin");
        let real_bin = real_sub.join("autodock_gpu_128wi");
        let link_parent = tmp.path().join("link_parent");
        let leaf_link = tmp.path().join("leaf_link");
        let dangling_link = tmp.path().join("dangling_link");
        assert!(fs::create_dir_all(&real_sub).is_ok());
        assert!(fs::write(&real_bin, b"#!/bin/sh\n").is_ok());
        assert!(symlink(tmp.path().join("real_parent"), &link_parent).is_ok());
        assert!(symlink(&real_bin, &leaf_link).is_ok());
        assert!(symlink(real_sub.join("missing_target"), &dangling_link).is_ok());

        let ok_res = open_existing_leaf_nofollow_strict(&real_bin);
        assert!(ok_res.is_ok());
        if let Ok(Some((norm, fd))) = ok_res {
            assert_eq!(norm, real_bin);
            let st = rustix::fs::fstat(&fd);
            assert!(st.is_ok());
            if let Ok(meta) = st {
                assert_eq!(FileType::from_raw_mode(meta.st_mode), FileType::RegularFile);
            }
            assert!(read_owned_fd_bounded(&fd, 4).is_err());
            assert_eq!(
                read_owned_fd_bounded(&fd, 64).ok(),
                Some(b"#!/bin/sh\n".to_vec())
            );
        }
        if let Ok(Some((_p, dir_fd))) = open_existing_leaf_nofollow_strict(Path::new(".")) {
            assert!(read_owned_fd_bounded(&dir_fd, 64).is_err());
        }

        let missing = open_existing_leaf_nofollow_strict(&real_sub.join("nonexistent"));
        assert!(matches!(missing, Ok(None)));

        assert!(
            open_existing_leaf_nofollow_strict(&link_parent.join("bin/autodock_gpu_128wi"))
                .is_err()
        );
        assert!(open_existing_leaf_nofollow_strict(&link_parent.join("bin/missing")).is_err());
        assert!(open_existing_leaf_nofollow_strict(&leaf_link).is_err());
        assert!(
            open_existing_leaf_nofollow_strict(&PathBuf::from(format!("{}/", leaf_link.display())))
                .is_err()
        );
        assert!(
            open_existing_leaf_nofollow_strict(&PathBuf::from(format!(
                "{}/.",
                leaf_link.display()
            )))
            .is_err()
        );
        assert!(open_existing_leaf_nofollow_strict(&dangling_link).is_err());
        assert!(matches!(
            open_existing_leaf_nofollow_strict(Path::new(".")),
            Ok(Some(_))
        ));
    }
}
