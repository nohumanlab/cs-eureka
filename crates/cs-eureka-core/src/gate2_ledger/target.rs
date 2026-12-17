//! Ledger path validation, symlink guard, and RAII `BEGIN IMMEDIATE` transaction guard (`Gate 2`).

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::schema::{EUREKA_EXTRA_FORBIDDEN_DBS, EurekaError, scan_firewall_markers};

fn reject_forbidden_ledger_text(candidate: &str) -> Result<(), EurekaError> {
    let lower = candidate.to_ascii_lowercase();
    for forbidden in EUREKA_EXTRA_FORBIDDEN_DBS {
        if lower.contains(forbidden) {
            return Err(EurekaError::ConfigOrReplica(
                format!("refusing to touch restricted database `{forbidden}`").into_boxed_str(),
            ));
        }
    }
    if let Some(marker) = scan_firewall_markers(candidate) {
        return Err(EurekaError::ConfigOrReplica(
            format!("ledger URI references forbidden firewall path `{marker}`").into_boxed_str(),
        ));
    }
    Ok(())
}

fn check_canonical_ancestry(target: &Path) -> Result<(), EurekaError> {
    if let Ok(canon) = fs::canonicalize(target) {
        return reject_forbidden_ledger_text(&canon.to_string_lossy());
    }
    let mut cur = target.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            if let Ok(canon_cwd) = fs::canonicalize(".") {
                return reject_forbidden_ledger_text(&canon_cwd.to_string_lossy());
            }
            break;
        }
        if let Ok(canon_dir) = fs::canonicalize(dir) {
            return reject_forbidden_ledger_text(&canon_dir.to_string_lossy());
        }
        cur = dir.parent();
    }
    Ok(())
}

pub(crate) fn validate_ledger_target(raw: &str) -> Result<PathBuf, EurekaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(":memory:") {
        return Err(EurekaError::ConfigOrReplica(
            "ledger target must be a concrete non-empty file path (not :memory:)".into(),
        ));
    }
    reject_forbidden_ledger_text(trimmed)?;
    let lower = trimmed.to_ascii_lowercase();
    let path_buf = if lower.starts_with("file:") {
        let rest = &trimmed[5..];
        if rest.contains('#') {
            return Err(EurekaError::ConfigOrReplica(
                "file: ledger URI must not contain # fragments".into(),
            ));
        }
        if rest.contains('%') {
            return Err(EurekaError::ConfigOrReplica(
                "file: ledger URI must not contain %XX percent-encoding".into(),
            ));
        }
        let (path_part, query) = rest.split_once('?').unwrap_or((rest, ""));
        if path_part.trim().is_empty() || path_part.trim().eq_ignore_ascii_case(":memory:") {
            return Err(EurekaError::ConfigOrReplica(
                "file: ledger URI missing valid file path".into(),
            ));
        }
        if rest.contains('?') && (query.is_empty() || !query.split('&').all(|kv| kv == "mode=ro")) {
            return Err(EurekaError::ConfigOrReplica(
                "file: ledger URI must only specify ?mode=ro for read replicas".into(),
            ));
        }
        PathBuf::from(path_part)
    } else {
        PathBuf::from(trimmed)
    };
    if path_buf
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(EurekaError::ConfigOrReplica(
            "ledger path must not contain `..` parent traversal".into(),
        ));
    }
    check_canonical_ancestry(&path_buf)?;
    Ok(path_buf)
}

pub(crate) fn ensure_regular_non_symlink_or_missing(path: &Path) -> Result<(), EurekaError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(EurekaError::ConfigOrReplica(
                    format!(
                        "ledger path `{}` must be a regular non-symlink file",
                        path.display()
                    )
                    .into_boxed_str(),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(EurekaError::ConfigOrReplica(
            format!("stat ledger `{}` failed: {err}", path.display()).into_boxed_str(),
        )),
    }
}

pub(crate) struct ImmediateTxGuard<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTxGuard<'a> {
    pub(crate) fn begin(conn: &'a Connection) -> Result<Self, EurekaError> {
        conn.execute_batch("BEGIN IMMEDIATE;").map_err(|err| {
            EurekaError::ConfigOrReplica(format!("BEGIN IMMEDIATE failed: {err}").into_boxed_str())
        })?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    pub(crate) fn commit(mut self) -> Result<(), EurekaError> {
        self.conn.execute_batch("COMMIT;").map_err(|err| {
            EurekaError::ConfigOrReplica(format!("COMMIT failed: {err}").into_boxed_str())
        })?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}
