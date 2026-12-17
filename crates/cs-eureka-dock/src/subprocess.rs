//! Bounded non-blocking subprocess timeout & stdio diagnostic redactor for `AutoDock-GPU` workers.

use std::io::Read;
use std::os::fd::AsFd;
use std::process::Child;
use std::time::{Duration, Instant};

use cs_eureka_core::schema::{EurekaError, redact_error_text};

const DEFAULT_DOCK_JOB_TIMEOUT_SECS: u64 = 600;
const MAX_DOCK_STDIO_BYTES: usize = 256 * 1024;
const PIPE_READ_CHUNK_BYTES: usize = 4096;
const MAX_CHUNKS_PER_DRAIN_PASS: usize = 16;
const PIPE_POLL_INTERVAL_MS: u64 = 10;
const POST_EXIT_DRAIN_MS: u64 = 200;

/// Returns the configured per-job `AutoDock-GPU` execution timeout (`1..=600s`).
pub(crate) fn dock_job_timeout() -> Duration {
    let secs = std::env::var("CS_EUREKA_DOCK_JOB_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(DEFAULT_DOCK_JOB_TIMEOUT_SECS, |s| {
            s.clamp(1, DEFAULT_DOCK_JOB_TIMEOUT_SECS)
        });
    Duration::from_secs(secs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DockStdioStats {
    stdout_bytes: usize,
    stderr_bytes: usize,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

fn set_pipe_nonblocking<F: AsFd>(pipe: &F) -> Result<(), EurekaError> {
    let flags = rustix::fs::fcntl_getfl(pipe.as_fd()).map_err(|err| {
        EurekaError::ConfigOrReplica(format!("fcntl F_GETFL pipe failed: {err}").into_boxed_str())
    })?;
    rustix::fs::fcntl_setfl(pipe.as_fd(), flags | rustix::fs::OFlags::NONBLOCK).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!("fcntl F_SETFL O_NONBLOCK pipe failed: {err}").into_boxed_str(),
        )
    })?;
    Ok(())
}

struct BoundedPipeDrain<R> {
    reader: Option<R>,
    buf: Vec<u8>,
    total_bytes: usize,
}

impl<R> BoundedPipeDrain<R> {
    const fn is_eof(&self) -> bool {
        self.reader.is_none()
    }

    const fn is_truncated(&self) -> bool {
        self.total_bytes > MAX_DOCK_STDIO_BYTES
    }
}

impl<R: Read + AsFd> BoundedPipeDrain<R> {
    fn from_pipe(pipe: Option<R>) -> Result<Self, EurekaError> {
        if let Some(ref reader) = pipe {
            set_pipe_nonblocking(reader)?;
        }
        Ok(Self {
            reader: pipe,
            buf: Vec::new(),
            total_bytes: 0,
        })
    }

    /// Drains available bytes without closing the pipe early (`0` premature `SIGPIPE`),
    /// capping retained diagnostic memory at `MAX_DOCK_STDIO_BYTES`.
    fn drain_available(&mut self, deadline: Instant) -> bool {
        let mut made_progress = false;
        let mut chunks_read = 0_usize;
        let mut scratch = [0_u8; PIPE_READ_CHUNK_BYTES];
        while chunks_read < MAX_CHUNKS_PER_DRAIN_PASS && Instant::now() < deadline {
            let Some(reader) = self.reader.as_mut() else {
                break;
            };
            match reader.read(&mut scratch) {
                Ok(0) => {
                    self.reader = None;
                    break;
                }
                Ok(n) => {
                    made_progress = true;
                    chunks_read = chunks_read.saturating_add(1);
                    self.total_bytes = self.total_bytes.saturating_add(n);
                    if self.buf.len() < MAX_DOCK_STDIO_BYTES {
                        let avail = MAX_DOCK_STDIO_BYTES.saturating_sub(self.buf.len());
                        let keep = n.min(avail);
                        self.buf.extend_from_slice(&scratch[..keep]);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.reader = None;
                    break;
                }
            }
        }
        made_progress
    }
}

fn drain_pipes_post_exit<R1: Read + AsFd, R2: Read + AsFd>(
    out_drain: &mut BoundedPipeDrain<R1>,
    err_drain: &mut BoundedPipeDrain<R2>,
) {
    let drain_deadline = Instant::now() + Duration::from_millis(POST_EXIT_DRAIN_MS);
    while (!out_drain.is_eof() || !err_drain.is_eof()) && Instant::now() < drain_deadline {
        let out_prog = out_drain.drain_available(drain_deadline);
        let err_prog = err_drain.drain_available(drain_deadline);
        if !out_prog && !err_prog {
            break;
        }
    }
}

fn format_stdio_diagnostics<R1, R2>(
    out_drain: &BoundedPipeDrain<R1>,
    err_drain: &BoundedPipeDrain<R2>,
) -> Box<str> {
    let err_lossy = String::from_utf8_lossy(&err_drain.buf);
    let out_lossy = String::from_utf8_lossy(&out_drain.buf);
    let err_trimmed = err_lossy.trim();
    let out_trimmed = out_lossy.trim();
    let trunc_note = if out_drain.is_truncated() || err_drain.is_truncated() {
        format!(
            " [truncated stdout={}/{}B stderr={}/{}B]",
            out_drain.buf.len(),
            out_drain.total_bytes,
            err_drain.buf.len(),
            err_drain.total_bytes
        )
    } else {
        String::new()
    };
    let raw_diag = match (err_trimmed.is_empty(), out_trimmed.is_empty()) {
        (false, false) => format!("stderr={err_trimmed} | stdout={out_trimmed}{trunc_note}"),
        (false, true) => format!("{err_trimmed}{trunc_note}"),
        (true, false) => format!("stdout={out_trimmed}{trunc_note}"),
        (true, true) => format!(
            "no stdio (stdout_bytes={}, stderr_bytes={}){trunc_note}",
            out_drain.total_bytes, err_drain.total_bytes
        ),
    };
    redact_error_text(&raw_diag)
}

fn run_dock_child_with_timeout_capture(
    child: &mut Child,
    timeout: Duration,
    job_id: &str,
) -> Result<DockStdioStats, EurekaError> {
    let mut out_drain = BoundedPipeDrain::from_pipe(child.stdout.take())?;
    let mut err_drain = BoundedPipeDrain::from_pipe(child.stderr.take())?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        let out_prog = out_drain.drain_available(deadline);
        let err_prog = err_drain.drain_available(deadline);
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    drain_pipes_post_exit(&mut out_drain, &mut err_drain);
                    let diag = format_stdio_diagnostics(&out_drain, &err_drain);
                    return Err(EurekaError::GateBlocked(
                        format!(
                            "autodock_gpu_128wi exceeded {}s timeout on `{job_id}` ({diag})",
                            timeout.as_secs()
                        )
                        .into_boxed_str(),
                    ));
                }
                if !out_prog && !err_prog {
                    std::thread::sleep(Duration::from_millis(PIPE_POLL_INTERVAL_MS));
                }
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(EurekaError::ConfigOrReplica(
                    format!("autodock_gpu_128wi wait error on `{job_id}`: {err}").into_boxed_str(),
                ));
            }
        }
    };
    drain_pipes_post_exit(&mut out_drain, &mut err_drain);
    if !status.success() {
        let redacted = format_stdio_diagnostics(&out_drain, &err_drain);
        return Err(EurekaError::GateBlocked(
            format!("autodock_gpu_128wi failed on `{job_id}` ({status}): {redacted}")
                .into_boxed_str(),
        ));
    }
    Ok(DockStdioStats {
        stdout_bytes: out_drain.total_bytes,
        stderr_bytes: err_drain.total_bytes,
        stdout_truncated: out_drain.is_truncated(),
        stderr_truncated: err_drain.is_truncated(),
    })
}

/// Waits for `child` with non-blocking bounded stdio draining (`0` detached threads, `0` premature
/// pipe close) and maps runtime timeouts or nonzero exits to redacted `GateBlocked` (`ExitCode 4`).
pub(crate) fn run_dock_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
    job_id: &str,
) -> Result<(), EurekaError> {
    let _stats = run_dock_child_with_timeout_capture(child, timeout, job_id)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::{Command, Stdio};

    fn dock_sh_path() -> &'static str {
        if Path::new("/usr/bin/sh").is_file() {
            "/usr/bin/sh"
        } else {
            "/bin/sh"
        }
    }

    #[test]
    fn run_dock_child_with_timeout_kills_hung_subprocess_and_passes_fast_child() {
        let sh_path = dock_sh_path();
        let ok_child = Command::new(sh_path)
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        assert!(ok_child.is_ok());
        if let Ok(mut child) = ok_child {
            assert!(
                run_dock_child_with_timeout(&mut child, Duration::from_secs(5), "fast").is_ok()
            );
        }

        let hung_child = Command::new(sh_path)
            .args(["-c", "sleep 10"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        assert!(hung_child.is_ok());
        if let Ok(mut child) = hung_child {
            let err = run_dock_child_with_timeout(&mut child, Duration::from_millis(80), "hung");
            assert!(err.is_err());
            if let Err(e) = err {
                assert_eq!(
                    e.exit_code(),
                    cs_eureka_core::schema::EurekaExitCode::GateBlocked
                );
            }
        }
    }

    #[test]
    fn run_dock_child_with_timeout_drains_over_256kib_stdio_without_sigpipe() {
        let sh_path = dock_sh_path();
        // Verbose >256 KiB on BOTH stdout and stderr must drain completely to EOF (0 premature SIGPIPE).
        let verbose_script = concat!(
            "chunk='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';",
            "line=\"$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk$chunk\";",
            "i=0; while [ \"$i\" -lt 300 ]; do ",
            "printf '%s\\n' \"$line\"; ",
            "printf '%s\\n' \"$line\" >&2; ",
            "i=$((i + 1)); ",
            "done"
        );
        let verbose_child = Command::new(sh_path)
            .args(["-c", verbose_script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        assert!(verbose_child.is_ok());
        if let Ok(mut child) = verbose_child {
            let res =
                run_dock_child_with_timeout_capture(&mut child, Duration::from_secs(10), "verbose");
            assert!(res.is_ok());
            if let Ok(stats) = res {
                assert!(stats.stdout_bytes > MAX_DOCK_STDIO_BYTES);
                assert!(stats.stderr_bytes > MAX_DOCK_STDIO_BYTES);
                assert!(stats.stdout_truncated);
                assert!(stats.stderr_truncated);
            }
        }
    }

    #[test]
    fn run_dock_child_with_timeout_redacts_nonzero_stderr_and_stdout() {
        let sh_path = dock_sh_path();
        // Nonzero exit redacts firewall markers in BOTH stderr and stdout.
        let fail_both_child = Command::new(sh_path)
            .args([
                "-c",
                "printf 'stdout leaked credentials.sqlite\\n'; printf 'stderr leaked secrets.db\\n' >&2; exit 7",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        assert!(fail_both_child.is_ok());
        if let Ok(mut child) = fail_both_child {
            let err = run_dock_child_with_timeout(&mut child, Duration::from_secs(5), "fail_both");
            assert!(err.is_err());
            if let Err(e) = err {
                assert_eq!(
                    e.exit_code(),
                    cs_eureka_core::schema::EurekaExitCode::GateBlocked
                );
                let msg = e.to_string();
                assert!(!msg.contains("secrets.db"));
                assert!(!msg.contains("credentials.sqlite"));
                assert_eq!(
                    msg.matches(cs_eureka_core::schema::REDACTED_FIREWALL_MARKER)
                        .count(),
                    2
                );
            }
        }

        // Nonzero exit with empty stderr still surfaces redacted stdout diagnostics.
        let fail_stdout_child = Command::new(sh_path)
            .args(["-c", "printf 'cuda error touching keystore.db\\n'; exit 3"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        assert!(fail_stdout_child.is_ok());
        if let Ok(mut child) = fail_stdout_child {
            let err = run_dock_child_with_timeout(&mut child, Duration::from_secs(5), "fail_out");
            assert!(err.is_err());
            if let Err(e) = err {
                assert_eq!(
                    e.exit_code(),
                    cs_eureka_core::schema::EurekaExitCode::GateBlocked
                );
                let msg = e.to_string();
                assert!(!msg.contains("keystore.db"));
                assert!(msg.contains(cs_eureka_core::schema::REDACTED_FIREWALL_MARKER));
            }
        }
    }
}
