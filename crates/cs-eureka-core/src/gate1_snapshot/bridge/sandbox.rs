//! Sandbox filesystem isolation, path validation, `ScratchDir`, and `ETXTBSY` retry primitives.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::schema::{EurekaError, redact_error_text, scan_firewall_markers};

pub(super) const ETXTBSY_MAX_ATTEMPTS: u32 = 5;
const ETXTBSY_BASE_BACKOFF_MS: u64 = 5;
pub(super) const ETXTBSY_JITTER_SPAN_MS: u64 = 5;

const FORBIDDEN_DIR_NAMES: [&str; 3] = ["vault", "memory", ".cs-secrets"];
const FORBIDDEN_ENV_PREFIX: &str = ".env";

const SANDBOX_SYS_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const SCRATCH_CREATE_MAX_ATTEMPTS: u64 = 4;

pub(super) fn etxtbsy_backoff_duration(attempt: u32, jitter_seed: u64) -> Duration {
    let exp_ms = ETXTBSY_BASE_BACKOFF_MS << attempt.saturating_sub(1).min(3);
    let mixed = jitter_seed ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let jitter_ms = (mixed ^ (mixed >> 17)) % ETXTBSY_JITTER_SPAN_MS;
    Duration::from_millis(exp_ms + jitter_ms)
}

pub(super) fn retry_on_etxtbsy<T, F>(jitter_seed: u64, mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match op() {
            Ok(val) => return Ok(val),
            Err(err)
                if err.raw_os_error() == Some(libc::ETXTBSY) && attempt < ETXTBSY_MAX_ATTEMPTS =>
            {
                std::thread::sleep(etxtbsy_backoff_duration(attempt, jitter_seed));
            }
            Err(err) => return Err(err),
        }
    }
}

fn has_forbidden_dir_component(path: &Path) -> bool {
    path.components().any(|comp| {
        matches!(
            comp,
            std::path::Component::Normal(seg)
                if seg.to_str().is_none_or(|name| {
                    let lo = name.to_ascii_lowercase();
                    FORBIDDEN_DIR_NAMES.contains(&lo.as_str())
                        || lo.starts_with(FORBIDDEN_ENV_PREFIX)
                })
        )
    })
}

pub(super) fn ensure_path_outside_forbidden(path: &Path, context: &str) -> Result<(), EurekaError> {
    let path_str = path.to_string_lossy();
    if scan_firewall_markers(&path_str).is_some() || has_forbidden_dir_component(path) {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "{context} must reside outside [{}] or {FORBIDDEN_ENV_PREFIX}*",
                FORBIDDEN_DIR_NAMES.join(", ")
            )
            .into_boxed_str(),
        ));
    }
    Ok(())
}

pub(super) fn csprng_u64_pair() -> Result<(u64, u64), EurekaError> {
    let mut f = OpenOptions::new()
        .read(true)
        .open("/dev/urandom")
        .map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("unable to open /dev/urandom for sandbox entropy: {err}").into_boxed_str(),
            )
        })?;
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("unable to read /dev/urandom for sandbox entropy: {err}").into_boxed_str(),
        )
    })?;
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&buf[..8]);
    hi.copy_from_slice(&buf[8..]);
    Ok((u64::from_le_bytes(lo), u64::from_le_bytes(hi)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SafeAbsDir(pub(super) PathBuf);

impl SafeAbsDir {
    pub(super) fn as_path(&self) -> &Path {
        &self.0
    }

    fn validate_lexical_with_root(
        path: &Path,
        label: &str,
        allow_root: bool,
    ) -> Result<(), EurekaError> {
        let Some(raw) = path.to_str() else {
            return Err(EurekaError::ConfigOrReplica(
                format!("{label} must be valid UTF-8").into_boxed_str(),
            ));
        };
        if raw.is_empty()
            || raw.contains('\0')
            || !path.is_absolute()
            || raw == "/."
            || raw.ends_with("/.")
            || raw.contains("/./")
            || raw.contains("//")
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(EurekaError::ConfigOrReplica(
                format!("{label} must be a normalized absolute path").into_boxed_str(),
            ));
        }
        if !allow_root
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(EurekaError::ConfigOrReplica(
                format!("{label} must not be filesystem root `/`").into_boxed_str(),
            ));
        }
        ensure_path_outside_forbidden(path, label)
    }

    pub(super) fn parse(path: &Path, label: &str) -> Result<Self, EurekaError> {
        Self::validate_lexical_with_root(path, label, false)?;
        for anc in path.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            match fs::canonicalize(anc) {
                Ok(canon) => {
                    let anc_is_root = !anc
                        .components()
                        .any(|c| matches!(c, std::path::Component::Normal(_)));
                    Self::validate_lexical_with_root(
                        &canon,
                        &format!("{label} canonical target"),
                        anc_is_root,
                    )?;
                    let resolved = match path.strip_prefix(anc) {
                        Ok(suffix) if !suffix.as_os_str().is_empty() => canon.join(suffix),
                        _ => canon,
                    };
                    Self::validate_lexical_with_root(
                        &resolved,
                        &format!("{label} resolved target"),
                        false,
                    )?;
                    return Ok(Self(resolved));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(EurekaError::ConfigOrReplica(
                        format!("unable to canonicalize {label} ancestor: {err}").into_boxed_str(),
                    ));
                }
            }
        }
        Err(EurekaError::ConfigOrReplica(
            format!("unable to resolve {label} root ancestor").into_boxed_str(),
        ))
    }
}

pub(super) struct ScratchDir {
    path: PathBuf,
    dir_fd: File,
    dev: u64,
    ino: u64,
    cleaned: bool,
}

pub(super) enum ScratchCleanupError {
    Tamper(String),
    Io(String),
}

impl ScratchCleanupError {
    pub(super) fn message(&self) -> &str {
        match self {
            Self::Tamper(msg) | Self::Io(msg) => msg,
        }
    }

    pub(super) fn into_eureka(self) -> EurekaError {
        match self {
            Self::Tamper(msg) => EurekaError::ChainTamper(msg.into_boxed_str()),
            Self::Io(msg) => EurekaError::ConfigOrReplica(msg.into_boxed_str()),
        }
    }
}

pub(super) fn resolve_base_tmp_dir() -> Result<SafeAbsDir, EurekaError> {
    SafeAbsDir::parse(&std::env::temp_dir(), "TMPDIR")
}

pub(super) fn verify_base_tmp_ownership(
    base_meta: &fs::Metadata,
    self_uid: u32,
) -> Result<(), EurekaError> {
    let base_sticky = (base_meta.permissions().mode() & 0o1000) != 0;
    if !base_meta.is_dir() || (base_meta.uid() != self_uid && !base_sticky) {
        return Err(EurekaError::ConfigOrReplica(
            "base TMPDIR must be an owned or sticky real directory".into(),
        ));
    }
    Ok(())
}

impl ScratchDir {
    pub(super) fn create_in_with_prefix<F>(
        base_tmp: &SafeAbsDir,
        prefix: &str,
        pid: u32,
        seq: u64,
        mut nonce_fn: F,
    ) -> Result<Self, EurekaError>
    where
        F: FnMut() -> Result<u64, EurekaError>,
    {
        let base_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(base_tmp.as_path())
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("open base TMPDIR O_NOFOLLOW failed: {err}").into_boxed_str(),
                )
            })?;
        let base_meta = base_fd.metadata().map_err(|err| {
            EurekaError::ConfigOrReplica(
                format!("fstat base TMPDIR failed: {err}").into_boxed_str(),
            )
        })?;
        let self_uid = fs::metadata("/proc/self")
            .map_err(|err| {
                EurekaError::ConfigOrReplica(
                    format!("unable to inspect /proc/self UID: {err}").into_boxed_str(),
                )
            })?
            .uid();
        verify_base_tmp_ownership(&base_meta, self_uid)?;
        for attempt in 0..SCRATCH_CREATE_MAX_ATTEMPTS {
            let nonce = nonce_fn()?;
            let candidate = base_tmp
                .as_path()
                .join(format!("{prefix}_{pid}_{seq}_{nonce:016x}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    return Self::open_verified(
                        &candidate,
                        base_tmp.as_path(),
                        &base_meta,
                        self_uid,
                    );
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::AlreadyExists
                        && attempt + 1 < SCRATCH_CREATE_MAX_ATTEMPTS => {}
                Err(err) => {
                    return Err(EurekaError::ConfigOrReplica(
                        format!("create scratch dir failed: {err}").into_boxed_str(),
                    ));
                }
            }
        }
        Err(EurekaError::ConfigOrReplica(
            "exhausted randomized scratch dir creation attempts".into(),
        ))
    }

    fn open_verified(
        candidate: &Path,
        base_path: &Path,
        base_meta: &fs::Metadata,
        self_uid: u32,
    ) -> Result<Self, EurekaError> {
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(candidate)
            .map_err(|err| {
                let _ = fs::remove_dir(candidate);
                EurekaError::ConfigOrReplica(
                    format!("open scratch dir O_NOFOLLOW failed: {err}").into_boxed_str(),
                )
            })?;
        let meta = dir_fd.metadata().map_err(|err| {
            let _ = fs::remove_dir(candidate);
            EurekaError::ConfigOrReplica(
                format!("fstat scratch dir failed: {err}").into_boxed_str(),
            )
        })?;
        if !meta.is_dir()
            || (meta.permissions().mode() & 0o077 != 0)
            || meta.nlink() != 2
            || meta.uid() != self_uid
        {
            let _ = fs::remove_dir(candidate);
            return Err(EurekaError::ChainTamper(
                "scratch dir failed 0700 empty-dir ownership verification".into(),
            ));
        }
        let base_lstat = fs::symlink_metadata(base_path).map_err(|err| {
            let _ = fs::remove_dir(candidate);
            EurekaError::ConfigOrReplica(
                format!("lstat base TMPDIR failed: {err}").into_boxed_str(),
            )
        })?;
        if base_lstat.file_type().is_symlink()
            || !base_lstat.is_dir()
            || base_lstat.dev() != base_meta.dev()
            || base_lstat.ino() != base_meta.ino()
        {
            let _ = fs::remove_dir(candidate);
            return Err(EurekaError::ChainTamper(
                "base TMPDIR inode changed during scratch dir creation".into(),
            ));
        }
        let path_lstat = fs::symlink_metadata(candidate).map_err(|err| {
            let _ = fs::remove_dir(candidate);
            EurekaError::ConfigOrReplica(
                format!("lstat scratch dir failed: {err}").into_boxed_str(),
            )
        })?;
        if path_lstat.file_type().is_symlink()
            || !path_lstat.is_dir()
            || path_lstat.dev() != meta.dev()
            || path_lstat.ino() != meta.ino()
            || (path_lstat.permissions().mode() & 0o077 != 0)
        {
            let _ = fs::remove_dir(candidate);
            return Err(EurekaError::ChainTamper(
                "scratch dir replaced between mkdir and O_NOFOLLOW open".into(),
            ));
        }
        Ok(Self {
            path: candidate.to_path_buf(),
            dir_fd,
            dev: meta.dev(),
            ino: meta.ino(),
            cleaned: false,
        })
    }

    #[cfg(test)]
    pub(super) fn create_in<F>(
        base_tmp: &SafeAbsDir,
        pid: u32,
        seq: u64,
        nonce_fn: F,
    ) -> Result<Self, EurekaError>
    where
        F: FnMut() -> Result<u64, EurekaError>,
    {
        Self::create_in_with_prefix(base_tmp, "cs_eureka_uv_home", pid, seq, nonce_fn)
    }

    pub(super) fn create_randomized_in(
        base_tmp: &SafeAbsDir,
        pid: u32,
        seq: u64,
        initial_nonce: u64,
    ) -> Result<Self, EurekaError> {
        let mut next_nonce = Some(initial_nonce);
        Self::create_in_with_prefix(base_tmp, "cs_eureka_uv_home", pid, seq, || match next_nonce
            .take()
        {
            Some(n) => Ok(n),
            None => csprng_u64_pair().map(|(n, _)| n),
        })
    }

    pub(super) fn as_path(&self) -> &Path {
        &self.path
    }

    pub(super) fn dir_fd(&self) -> &File {
        &self.dir_fd
    }

    pub(super) const fn dev_ino(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// Returns `/proc/self/fd/<dir_fd>` when `procfs` verifies the matching `(dev, ino)` so child
    /// `chdir` binds directly to the `O_DIRECTORY | O_NOFOLLOW` descriptor (`O_CLOEXEC` closes
    /// it at `execve`); falls back to `self.path` without cloning when `/proc/self/fd` is absent.
    pub(super) fn current_dir_target(&self) -> Cow<'_, Path> {
        proc_fd_path_if_same_inode(&self.dir_fd, self.dev, self.ino, &self.path)
    }

    /// Verifies both the pinned `O_DIRECTORY | O_NOFOLLOW` descriptor and `lstat(path)`
    /// retain the expected `(dev, ino)` and `0700` permissions.
    pub(super) fn verify_intact(&self) -> Result<(), ScratchCleanupError> {
        let fd_meta = self
            .dir_fd
            .metadata()
            .map_err(|err| ScratchCleanupError::Io(format!("fstat scratch dir failed: {err}")))?;
        if !fd_meta.is_dir()
            || fd_meta.dev() != self.dev
            || fd_meta.ino() != self.ino
            || (fd_meta.permissions().mode() & 0o077) != 0
        {
            return Err(ScratchCleanupError::Tamper(
                "scratch dir fd metadata or 0700 mode mismatch; preserving unexpected target"
                    .to_owned(),
            ));
        }
        let path_meta = fs::symlink_metadata(&self.path)
            .map_err(|err| ScratchCleanupError::Io(format!("lstat scratch dir failed: {err}")))?;
        if path_meta.file_type().is_symlink()
            || !path_meta.is_dir()
            || path_meta.dev() != self.dev
            || path_meta.ino() != self.ino
            || (path_meta.permissions().mode() & 0o077) != 0
        {
            return Err(ScratchCleanupError::Tamper(
                "scratch dir type, mode, or inode mismatch; preserving unexpected target"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn cleanup(&self) -> Result<(), ScratchCleanupError> {
        match self.verify_intact() {
            Ok(()) => {}
            Err(ScratchCleanupError::Io(_))
                if matches!(
                    fs::symlink_metadata(&self.path),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        fs::remove_dir_all(&self.path).map_err(|err| {
            ScratchCleanupError::Io(format!("remove_dir_all scratch dir failed: {err}"))
        })
    }

    pub(super) fn finish_cleanup(mut self) -> Result<(), EurekaError> {
        self.cleaned = true;
        self.cleanup().map_err(ScratchCleanupError::into_eureka)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if !self.cleaned
            && let Err(err) = self.cleanup()
        {
            eprintln!("cs-eureka warning: {}", redact_error_text(err.message()));
        }
    }
}

pub(super) fn parse_optional_safe_abs_home(
    raw_home: Option<&OsStr>,
) -> Result<Option<SafeAbsDir>, EurekaError> {
    match raw_home.filter(|v| !v.is_empty()) {
        Some(v) => Ok(Some(SafeAbsDir::parse(Path::new(v), "HOME")?)),
        None => Ok(None),
    }
}

pub(super) fn proc_fd_path_if_same_inode<'a>(
    dir_fd: &File,
    expected_dev: u64,
    expected_ino: u64,
    fallback: &'a Path,
) -> Cow<'a, Path> {
    let raw_fd = dir_fd.as_raw_fd();
    let proc_fd = PathBuf::from(format!("/proc/self/fd/{raw_fd}"));
    if let Ok(meta) = fs::metadata(&proc_fd)
        && meta.is_dir()
        && meta.dev() == expected_dev
        && meta.ino() == expected_ino
    {
        return Cow::Owned(proc_fd);
    }
    Cow::Borrowed(fallback)
}

pub(super) fn resolve_uv_dir(
    env_key: &str,
    override_val: Option<&OsStr>,
    host_home: Option<&SafeAbsDir>,
    scratch_home: &Path,
    rel_subpath: &str,
    scratch_fallback: &str,
) -> Result<SafeAbsDir, EurekaError> {
    if let Some(val) = override_val.filter(|v| !v.is_empty()) {
        return SafeAbsDir::parse(Path::new(val), env_key);
    }
    if let Some(home) = host_home {
        return SafeAbsDir::parse(&home.as_path().join(rel_subpath), env_key);
    }
    SafeAbsDir::parse(&scratch_home.join(scratch_fallback), env_key)
}

fn push_safe_dir_if_unique(dirs: &mut Vec<PathBuf>, candidate: &Path, label: &str) {
    if let Ok(safe_dir) = SafeAbsDir::parse(candidate, label)
        && !dirs.iter().any(|d| d == safe_dir.as_path())
    {
        dirs.push(safe_dir.as_path().to_path_buf());
    }
}

pub(super) fn build_sandbox_path(uv_bin: &Path, host_home: Option<&SafeAbsDir>) -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::with_capacity(5);
    if let Some(parent) = uv_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
        push_safe_dir_if_unique(&mut dirs, parent, "uv_bin parent");
    }
    if let Some(home) = host_home {
        push_safe_dir_if_unique(
            &mut dirs,
            &home.as_path().join(".local/bin"),
            "HOME .local/bin",
        );
    }
    for dir in std::env::split_paths(SANDBOX_SYS_PATH) {
        if !dirs.iter().any(|d| d == &dir) {
            dirs.push(dir);
        }
    }
    std::env::join_paths(&dirs).unwrap_or_else(|_| OsString::from(SANDBOX_SYS_PATH))
}
