//! Shared CLI flag, DB path, and UTC timestamp helpers.

use std::env;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::schema::EurekaError;

/// Extracts `--flag value` or `--flag=value` from CLI arguments (`ExitCode 2` if value missing).
pub fn flag_value<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, EurekaError> {
    for (idx, arg) in args.iter().enumerate() {
        if arg == name {
            let val = args.get(idx + 1).ok_or_else(|| {
                EurekaError::MalformedPayload(format!("missing value for {name}").into_boxed_str())
            })?;
            return Ok(Some(val.as_str()));
        }
        if let Some(val) = arg.strip_prefix(&format!("{name}=")) {
            return Ok(Some(val));
        }
    }
    Ok(None)
}

/// Returns `true` when `name` appears verbatim in `args`.
#[must_use]
pub fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

/// Resolves the canonical `eureka.db` path (`CS_EUREKA_DB` override or `memory/eureka/eureka.db`).
#[must_use]
pub fn default_db_path() -> PathBuf {
    env::var_os("CS_EUREKA_DB")
        .map_or_else(|| PathBuf::from("memory/eureka/eureka.db"), PathBuf::from)
}

/// Returns elapsed Unix epoch nanoseconds (`0` if system clock precedes `UNIX_EPOCH`).
#[must_use]
pub fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_nanos())
}

/// Formats current Unix epoch seconds as `unix:<secs>`.
#[must_use]
pub fn now_utc_unix() -> Box<str> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs());
    format!("unix:{secs}").into_boxed_str()
}
