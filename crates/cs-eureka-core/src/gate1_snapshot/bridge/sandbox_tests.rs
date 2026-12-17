use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::load_0600_secret_key;
use super::sandbox::{
    ETXTBSY_JITTER_SPAN_MS, ETXTBSY_MAX_ATTEMPTS, SafeAbsDir, ScratchCleanupError, ScratchDir,
    build_sandbox_path, csprng_u64_pair, ensure_path_outside_forbidden, etxtbsy_backoff_duration,
    parse_optional_safe_abs_home, resolve_uv_dir, retry_on_etxtbsy, verify_base_tmp_ownership,
};
use super::spawn_bridge_with_retry;
use super::uv_cache::{CacheSeedBudget, MAX_UV_CACHE_SEED_DEPTH, copy_cache_tree_bounded};
use crate::schema::EurekaExitCode;

#[test]
fn etxtbsy_retry_succeeds_after_transient_busy_and_fails_closed_otherwise() {
    let d1 = etxtbsy_backoff_duration(1, 0);
    let d2 = etxtbsy_backoff_duration(2, 0);
    let d3 = etxtbsy_backoff_duration(3, 0);
    let d4 = etxtbsy_backoff_duration(4, 0);
    assert!((5..=9).contains(&d1.as_millis()));
    assert!((10..=14).contains(&d2.as_millis()));
    assert!((20..=24).contains(&d3.as_millis()));
    assert!((40..=44).contains(&d4.as_millis()));
    let unique_jitters: std::collections::BTreeSet<u128> = (0u64..32)
        .map(|seed| etxtbsy_backoff_duration(1, seed).as_millis())
        .collect();
    assert_eq!(
        u64::try_from(unique_jitters.len()).ok(),
        Some(ETXTBSY_JITTER_SPAN_MS),
        "backoff must span all jitter buckets across seeds"
    );

    let mut transient_attempts = 0u32;
    let ok_res = retry_on_etxtbsy(1, || {
        transient_attempts += 1;
        if transient_attempts < 3 {
            Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
        } else {
            Ok("spawned")
        }
    });
    assert_eq!(ok_res.ok(), Some("spawned"));
    assert_eq!(transient_attempts, 3);

    let mut exhaust_attempts = 0u32;
    let exhaust_err = retry_on_etxtbsy::<(), _>(2, || {
        exhaust_attempts += 1;
        Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
    })
    .err();
    assert_eq!(
        exhaust_err.and_then(|e| e.raw_os_error()),
        Some(libc::ETXTBSY)
    );
    assert_eq!(exhaust_attempts, ETXTBSY_MAX_ATTEMPTS);

    let mut immediate_attempts = 0u32;
    let non_busy_err = retry_on_etxtbsy::<(), _>(3, || {
        immediate_attempts += 1;
        Err(std::io::Error::from_raw_os_error(libc::ENOENT))
    })
    .err();
    assert_eq!(
        non_busy_err.and_then(|e| e.raw_os_error()),
        Some(libc::ENOENT)
    );
    assert_eq!(immediate_attempts, 1);

    let tmp = tempfile::tempdir().ok();
    if let Some(ref td) = tmp
        && let Ok(base_safe) = SafeAbsDir::parse(td.path(), "TMPDIR")
        && let Ok(dir) = ScratchDir::create_in(&base_safe, std::process::id(), 55, || Ok(0xAAu64))
    {
        let mut retry_ok_attempts = 0u32;
        let expected_cwd = dir.current_dir_target();
        let retry_res = spawn_bridge_with_retry(7, &dir, |spawn_cwd| {
            assert_eq!(spawn_cwd, expected_cwd.as_ref());
            retry_ok_attempts += 1;
            if retry_ok_attempts < 3 {
                Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
            } else {
                Ok("child_ok")
            }
        });
        assert_eq!(retry_res.ok(), Some("child_ok"));
        assert_eq!(retry_ok_attempts, 3);

        let eperm_err = spawn_bridge_with_retry::<&str, _>(9, &dir, |_spawn_cwd| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert!(
            eperm_err
                .err()
                .is_some_and(|e| e.to_string().contains("PermissionDenied"))
        );

        let mut tamper_attempts = 0u32;
        if fs::set_permissions(dir.as_path(), fs::Permissions::from_mode(0o777)).is_ok() {
            let tamper_err = spawn_bridge_with_retry::<&str, _>(8, &dir, |_spawn_cwd| {
                tamper_attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
            });
            assert_eq!(
                tamper_attempts, 0,
                "tampered ScratchDir must abort before spawn"
            );
            assert_eq!(
                tamper_err.err().map(|e| e.exit_code()),
                Some(EurekaExitCode::ChainTamper)
            );
            let _ = fs::set_permissions(dir.as_path(), fs::Permissions::from_mode(0o700));
        }
    }
}

#[test]
fn sandbox_env_helpers_resolve_home_and_uv_bin_without_hardcoded_user_paths() {
    let home = SafeAbsDir(PathBuf::from("/example/home"));
    let scratch = Path::new("/example/scratch");
    let path_val = build_sandbox_path(Path::new("/opt/custom-uv/bin/uv"), Some(&home));
    let path_parts: Vec<PathBuf> = std::env::split_paths(&path_val).collect();
    assert_eq!(
        path_parts,
        vec![
            PathBuf::from("/opt/custom-uv/bin"),
            PathBuf::from("/example/home/.local/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ]
    );
    let rel_home = SafeAbsDir::parse(Path::new("rel/home"), "HOME").ok();
    assert!(rel_home.is_none());
    let rel_path_val = build_sandbox_path(Path::new("relative/uv"), rel_home.as_ref());
    let rel_parts: Vec<PathBuf> = std::env::split_paths(&rel_path_val).collect();
    assert_eq!(
        rel_parts,
        vec![
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ]
    );

    let fallback_dir = resolve_uv_dir(
        "UV_PYTHON_INSTALL_DIR",
        None,
        None,
        scratch,
        ".local/share/uv/python",
        "uv-python",
    );
    assert_eq!(
        fallback_dir.ok().map(|d| d.0),
        Some(PathBuf::from("/example/scratch/uv-python"))
    );
    let home_dir = resolve_uv_dir(
        "UV_PYTHON_INSTALL_DIR",
        None,
        Some(&home),
        scratch,
        ".local/share/uv/python",
        "uv-python",
    );
    assert_eq!(
        home_dir.ok().map(|d| d.0),
        Some(PathBuf::from("/example/home/.local/share/uv/python"))
    );
    let abs_override = resolve_uv_dir(
        "UV_PYTHON_INSTALL_DIR",
        Some(OsStr::new("/example-opt/uv-clean")),
        Some(&home),
        scratch,
        ".local/share/uv/python",
        "uv-python",
    );
    assert_eq!(
        abs_override.ok().map(|d| d.0),
        Some(PathBuf::from("/example-opt/uv-clean"))
    );
    assert!(
        resolve_uv_dir(
            "UV_PYTHON_INSTALL_DIR",
            Some(OsStr::new("relative/uv-python")),
            Some(&home),
            scratch,
            ".local/share/uv/python",
            "uv-python",
        )
        .is_err()
    );
    assert!(
        resolve_uv_dir(
            "UV_PYTHON_INSTALL_DIR",
            Some(OsStr::new("/example/../escape")),
            Some(&home),
            scratch,
            ".local/share/uv/python",
            "uv-python",
        )
        .is_err()
    );
    assert!(
        resolve_uv_dir(
            "UV_PYTHON_INSTALL_DIR",
            Some(OsStr::new("/example/vault/python")),
            Some(&home),
            scratch,
            ".local/share/uv/python",
            "uv-python",
        )
        .is_err()
    );
}

#[test]
fn sandbox_dir_rejects_symlinks_to_forbidden_targets_and_handles_scratch_collisions()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let forbidden = tmp.path().join("vault");
    let link = tmp.path().join("innocent_alias");
    fs::create_dir_all(&forbidden)?;
    std::os::unix::fs::symlink(&forbidden, &link)?;
    assert!(
        SafeAbsDir::parse(&link, "UV_CACHE_DIR").is_err(),
        "symlink pointing into vault/ must fail closed"
    );
    assert!(
        SafeAbsDir::parse(&link.join("nested"), "UV_CACHE_DIR").is_err(),
        "nested path beneath symlink to vault/ must fail closed"
    );

    let real_parent = tmp.path().join("real_parent");
    let benign_alias = tmp.path().join("benign_alias");
    fs::create_dir_all(&real_parent)?;
    std::os::unix::fs::symlink(&real_parent, &benign_alias)?;
    let resolved_safe = SafeAbsDir::parse(&benign_alias.join("child"), "UV_PYTHON_INSTALL_DIR")?;
    assert_eq!(
        resolved_safe.as_path(),
        fs::canonicalize(&real_parent)?.join("child")
    );

    let base_safe = SafeAbsDir::parse(tmp.path(), "TMPDIR")?;
    let pid = std::process::id();
    let collided = tmp
        .path()
        .join(format!("cs_eureka_uv_home_{pid}_7_{:016x}", 0x11u64));
    fs::create_dir_all(&collided)?;

    let mut seq_iter = [0x11u64, 0x22u64].into_iter();
    let retried =
        ScratchDir::create_in(&base_safe, pid, 7, || Ok(seq_iter.next().unwrap_or(0x33)))?;
    let retried_path = retried.as_path().to_path_buf();
    assert!(retried_path.is_dir());
    assert_ne!(retried_path, collided);
    drop(retried);
    assert!(!retried_path.exists());

    let exhaust_res = ScratchDir::create_in(&base_safe, pid, 7, || Ok(0x11u64));
    assert!(
        exhaust_res.is_err(),
        "exhausted scratch collisions must fail closed"
    );
    assert_eq!(parse_optional_safe_abs_home(None).ok(), Some(None));
    assert_eq!(
        parse_optional_safe_abs_home(Some(OsStr::new(""))).ok(),
        Some(None)
    );
    assert!(parse_optional_safe_abs_home(Some(OsStr::new("relative/home"))).is_err());
    assert!(parse_optional_safe_abs_home(Some(OsStr::new("/example/vault"))).is_err());
    assert!(
        parse_optional_safe_abs_home(Some(OsStr::new("/example/home")))
            .ok()
            .flatten()
            .is_some()
    );
    Ok(())
}

#[test]
fn safe_abs_dir_rejects_malformed_components_and_tampered_scratch_skips_target()
-> Result<(), Box<dyn std::error::Error>> {
    for bad in [
        "",
        "/",
        "/.",
        "/example/.",
        "/example/./sub",
        "/example//sub",
        "/example/../escape",
        "relative/path",
    ] {
        assert!(
            SafeAbsDir::parse(Path::new(bad), "EDGE").is_err(),
            "expected malformed path `{bad}` to be rejected"
        );
    }
    let nul_os = OsStr::from_bytes(b"/tmp/bad\0path");
    let non_utf8_os = OsStr::from_bytes(b"/tmp/bad\xffpath");
    assert!(SafeAbsDir::parse(Path::new(nul_os), "NUL").is_err());
    assert!(SafeAbsDir::parse(Path::new(non_utf8_os), "UTF8").is_err());
    assert!(SafeAbsDir::parse(Path::new("/tmp/clean-trailing/"), "OK").is_ok());

    let tmp = tempfile::tempdir()?;
    let base_safe = SafeAbsDir::parse(tmp.path(), "TMPDIR")?;
    let pid = std::process::id();

    let protected = tmp.path().join("protected_target");
    fs::create_dir_all(&protected)?;
    let sentinel = protected.join("keep.txt");
    fs::write(&sentinel, b"do-not-delete")?;

    let swapped = ScratchDir::create_in(&base_safe, pid, 99, || Ok(0x55u64))?;
    let swapped_path = swapped.as_path().to_path_buf();
    let moved_orig = tmp.path().join("moved_orig_scratch");
    fs::rename(&swapped_path, &moved_orig)?;
    std::os::unix::fs::symlink(&protected, &swapped_path)?;
    assert!(matches!(
        swapped.cleanup(),
        Err(ScratchCleanupError::Tamper(_))
    ));
    drop(swapped);
    assert!(
        sentinel.is_file(),
        "external symlink target must remain untouched"
    );
    Ok(())
}

#[test]
fn forbidden_path_cases_and_cache_tree_limits_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    for bad_path in [
        "/tmp/Vault/secrets",
        "/tmp/MEMORY/notes",
        "/tmp/.cs-secrets/key",
        "/tmp/.env.production",
        "/tmp/.ENVrc",
    ] {
        assert!(
            ensure_path_outside_forbidden(Path::new(bad_path), "FORBIDDEN").is_err(),
            "expected forbidden component `{bad_path}` to be rejected"
        );
    }
    assert!(ensure_path_outside_forbidden(Path::new("/tmp/safe/cache"), "SAFE").is_ok());

    let (a1, a2) = csprng_u64_pair()?;
    let (b1, b2) = csprng_u64_pair()?;
    assert_ne!((a1, a2), (b1, b2), "CSPRNG pairs should not repeat");

    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("seed_src");
    let nested = src.join("sub");
    fs::create_dir_all(&nested)?;
    fs::write(src.join("ok.bin"), b"123")?;
    fs::write(src.join(".tmp_skip"), b"skip")?;
    fs::write(nested.join("deep.bin"), b"45")?;
    let ext_secret = tmp.path().join("external_secret.txt");
    fs::write(&ext_secret, b"secret")?;
    std::os::unix::fs::symlink(&ext_secret, src.join("link.txt"))?;

    let dst = tmp.path().join("seed_dst");
    let mut budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 1024,
        max_files: 10,
    };
    copy_cache_tree_bounded(&src, &dst, 0, &mut budget)?;
    assert!(dst.join("ok.bin").is_file());
    assert!(dst.join("sub/deep.bin").is_file());
    assert!(!dst.join(".tmp_skip").exists());
    assert!(
        !dst.join("link.txt").exists(),
        "symlinks must not be copied"
    );
    assert_eq!(budget.files, 2);
    assert_eq!(budget.bytes, 5);

    let depth_dst = tmp.path().join("depth_dst");
    let mut depth_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 1024,
        max_files: 10,
    };
    assert!(
        copy_cache_tree_bounded(
            &src,
            &depth_dst,
            MAX_UV_CACHE_SEED_DEPTH + 1,
            &mut depth_budget
        )
        .is_err()
    );

    let count_dst = tmp.path().join("count_dst");
    let mut count_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 1024,
        max_files: 1,
    };
    assert!(copy_cache_tree_bounded(&src, &count_dst, 0, &mut count_budget).is_err());

    let link_root = tmp.path().join("link_root");
    std::os::unix::fs::symlink(&src, &link_root)?;
    let link_dst = tmp.path().join("link_dst");
    let mut link_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 1024,
        max_files: 10,
    };
    assert!(
        copy_cache_tree_bounded(&link_root, &link_dst, 0, &mut link_budget).is_err(),
        "O_NOFOLLOW must reject symlinked seed root"
    );
    Ok(())
}

#[test]
fn scratch_verify_intact_and_finish_cleanup_enforce_ownership()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let base_safe = SafeAbsDir::parse(tmp.path(), "TMPDIR")?;
    let pid = std::process::id();

    let intact = ScratchDir::create_in(&base_safe, pid, 101, || Ok(0x77u64))?;
    let intact_path = intact.as_path().to_path_buf();
    assert!(intact.verify_intact().is_ok());
    let cwd_target = intact.current_dir_target();
    if Path::new("/proc/self/fd").is_dir() {
        assert!(cwd_target.starts_with("/proc/self/fd/"));
    }
    let pwd_out = std::process::Command::new("pwd")
        .current_dir(cwd_target.as_ref())
        .output()?;
    assert!(pwd_out.status.success());
    assert_eq!(
        Path::new(String::from_utf8_lossy(&pwd_out.stdout).trim()),
        fs::canonicalize(&intact_path)?
    );
    fs::set_permissions(&intact_path, fs::Permissions::from_mode(0o777))?;
    assert!(matches!(
        intact.verify_intact(),
        Err(ScratchCleanupError::Tamper(_))
    ));
    fs::set_permissions(&intact_path, fs::Permissions::from_mode(0o700))?;
    intact.finish_cleanup()?;
    assert!(!intact_path.exists());

    let replaced = ScratchDir::create_in(&base_safe, pid, 102, || Ok(0x88u64))?;
    let replaced_path = replaced.as_path().to_path_buf();
    let moved = tmp.path().join("moved_scratch_for_test");
    fs::rename(&replaced_path, &moved)?;
    assert!(matches!(
        replaced.verify_intact(),
        Err(ScratchCleanupError::Io(_))
    ));
    fs::create_dir_all(&replaced_path)?;
    assert!(matches!(
        replaced.verify_intact(),
        Err(ScratchCleanupError::Tamper(_))
    ));
    assert!(replaced.finish_cleanup().is_err());
    assert!(
        replaced_path.is_dir(),
        "foreign directory with wrong inode must not be removed"
    );

    let non_sticky = tmp.path().join("non_sticky_base");
    fs::create_dir_all(&non_sticky)?;
    fs::set_permissions(&non_sticky, fs::Permissions::from_mode(0o700))?;
    let non_sticky_meta = fs::metadata(&non_sticky)?;
    assert!(verify_base_tmp_ownership(&non_sticky_meta, u32::MAX).is_err());

    let sticky = tmp.path().join("sticky_base");
    fs::create_dir_all(&sticky)?;
    fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777))?;
    let sticky_meta = fs::metadata(&sticky)?;
    assert!(verify_base_tmp_ownership(&sticky_meta, u32::MAX).is_ok());
    Ok(())
}

#[test]
fn load_0600_secret_key_rejects_malformed_utf8_permissive_and_forbidden_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;

    let bad_utf8_key = tmp.path().join("bad_utf8.key");
    fs::write(&bad_utf8_key, b"API_KEY=\xff\xfe\n")?;
    fs::set_permissions(&bad_utf8_key, fs::Permissions::from_mode(0o600))?;
    let utf8_err = load_0600_secret_key(&bad_utf8_key, "API_KEY")
        .err()
        .ok_or("malformed UTF-8 key file must fail")?;
    assert_eq!(utf8_err.exit_code(), EurekaExitCode::ConfigOrReplica);
    assert!(utf8_err.to_string().contains("valid UTF-8"));

    let permissive_key = tmp.path().join("permissive.key");
    fs::write(&permissive_key, b"API_KEY=tok\n")?;
    fs::set_permissions(&permissive_key, fs::Permissions::from_mode(0o644))?;
    let mode_err = load_0600_secret_key(&permissive_key, "API_KEY")
        .err()
        .ok_or("permissive 0644 key file must fail")?;
    assert_eq!(mode_err.exit_code(), EurekaExitCode::ConfigOrReplica);
    assert!(mode_err.to_string().contains("0600"));

    let non_utf8_path = Path::new(OsStr::from_bytes(b"/tmp/safe\xff/key"));
    assert!(
        ensure_path_outside_forbidden(non_utf8_path, "NON_UTF8").is_err(),
        "non-UTF-8 path components must fail closed"
    );

    let good_key = tmp.path().join("good.key");
    fs::write(&good_key, b"API_KEY=clean-tok\n")?;
    fs::set_permissions(&good_key, fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        load_0600_secret_key(&good_key, "API_KEY")?.as_str(),
        "clean-tok"
    );
    Ok(())
}
