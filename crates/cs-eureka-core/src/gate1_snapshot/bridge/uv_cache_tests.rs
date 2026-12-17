use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use super::sandbox::{SafeAbsDir, ScratchDir, proc_fd_path_if_same_inode};
use super::uv_cache::{
    CacheSeedBudget, IsolatedUvCachePool, MAX_UV_CACHE_SEED_BYTES, attach_cleanup_err,
    copy_cache_tree_bounded, copy_regular_file_nofollow, prepare_isolated_uv_cache_in,
    remove_staged_file, resolve_uv_seed_source,
};
use crate::schema::{EurekaError, EurekaExitCode};

#[test]
fn isolated_uv_cache_pool_seeds_dynamically_reuses_and_fails_on_tamper()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let cache_tmp = tmp.path().join("sandbox_cache_tmp");
    fs::create_dir_all(&cache_tmp)?;
    fs::set_permissions(&cache_tmp, fs::Permissions::from_mode(0o700))?;
    let cache_tmp_safe = SafeAbsDir::parse(&cache_tmp, "TMPDIR")?;
    let host_home = tmp.path().join("host_home");
    let host_archive = host_home.join(".cache/uv/archive-v0");
    let host_dynamic = host_home.join(".cache/uv/dynamic-v99");
    let host_builds = host_home.join(".cache/uv/builds-v0/.tmp_host");
    fs::create_dir_all(&host_archive)?;
    fs::create_dir_all(&host_dynamic)?;
    fs::create_dir_all(&host_builds)?;
    fs::write(host_archive.join("wheel.txt"), b"offline-wheel")?;
    fs::write(host_dynamic.join("pkg.whl"), b"dynamic")?;
    fs::write(host_home.join(".cache/uv/.lock"), b"lock")?;
    fs::write(host_builds.join("stale.txt"), b"junk")?;
    let host_safe = SafeAbsDir::parse(&host_home, "HOME")?;

    let mut pool = IsolatedUvCachePool::default();
    let seed_src = resolve_uv_seed_source(None, Some(&host_safe))?;
    let (isolated_cache, stats1) =
        prepare_isolated_uv_cache_in(&mut pool, &cache_tmp_safe, seed_src.as_ref())?;
    assert!(
        isolated_cache
            .as_path()
            .starts_with(fs::canonicalize(&cache_tmp)?),
        "UV_CACHE_DIR must stay isolated inside TMPDIR"
    );
    assert!(
        isolated_cache
            .as_path()
            .join("archive-v0/wheel.txt")
            .is_file()
    );
    assert!(
        isolated_cache
            .as_path()
            .join("dynamic-v99/pkg.whl")
            .is_file()
    );
    assert_eq!(stats1.files_copied, 2);
    assert_eq!(stats1.bytes_copied, 20);
    assert!(!stats1.cache_hit);
    assert!(stats1.bytes_copied <= MAX_UV_CACHE_SEED_BYTES);
    assert!(!isolated_cache.as_path().join(".lock").exists());
    assert!(
        !isolated_cache
            .as_path()
            .join("builds-v0/.tmp_host")
            .exists()
    );

    let (reused_cache, stats2) =
        prepare_isolated_uv_cache_in(&mut pool, &cache_tmp_safe, seed_src.as_ref())?;
    assert_eq!(reused_cache, isolated_cache);
    assert!(stats2.cache_hit);
    assert_eq!(stats2.files_copied, 0);
    assert_eq!(stats2.bytes_copied, 0);

    fs::set_permissions(isolated_cache.as_path(), fs::Permissions::from_mode(0o777))?;
    assert_eq!(
        prepare_isolated_uv_cache_in(&mut pool, &cache_tmp_safe, seed_src.as_ref())
            .err()
            .map(|e| e.exit_code()),
        Some(EurekaExitCode::ChainTamper)
    );
    fs::set_permissions(isolated_cache.as_path(), fs::Permissions::from_mode(0o700))?;
    assert!(
        resolve_uv_seed_source(Some(OsStr::new("/example/vault/cache")), Some(&host_safe)).is_err()
    );

    let budget_dst = tmp.path().join("budget_dst");
    let mut tiny_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 4,
        max_files: 10,
    };
    assert!(copy_cache_tree_bounded(&host_archive, &budget_dst, 0, &mut tiny_budget).is_err());

    let non_file_dst = tmp.path().join("non_file_dst");
    let mut non_file_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 1024,
        max_files: 10,
    };
    assert!(
        copy_regular_file_nofollow(&host_archive, &non_file_dst, &mut non_file_budget).is_err(),
        "non-regular cache entry must fail closed instead of silent skip"
    );
    Ok(())
}

#[test]
fn uv_cache_seed_missing_root_exact_budget_and_proc_fd_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let tmp_safe = SafeAbsDir::parse(tmp.path(), "TMPDIR")?;
    let scratch = ScratchDir::create_in(&tmp_safe, std::process::id(), 201, || Ok(0x33u64))?;
    assert_eq!(
        proc_fd_path_if_same_inode(scratch.dir_fd(), 0, 0, scratch.as_path()).as_ref(),
        scratch.as_path()
    );

    let mut pool = IsolatedUvCachePool::default();
    let missing_home = SafeAbsDir::parse(&tmp.path().join("no_such_home"), "HOME")?;
    let missing_src = resolve_uv_seed_source(None, Some(&missing_home))?;
    let (empty_cache, s1) =
        prepare_isolated_uv_cache_in(&mut pool, &tmp_safe, missing_src.as_ref())?;
    assert!(!s1.cache_hit && s1.files_copied == 0);
    let (reused, s2) = prepare_isolated_uv_cache_in(&mut pool, &tmp_safe, missing_src.as_ref())?;
    assert!(s2.cache_hit && reused == empty_cache);

    let ok_src = tmp.path().join("ok.bin");
    fs::write(&ok_src, b"12345")?;
    let ok_dst = tmp.path().join("ok_dst.bin");
    let mut ok_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 5,
        max_files: 1,
    };
    copy_regular_file_nofollow(&ok_src, &ok_dst, &mut ok_budget)?;
    assert_eq!(ok_budget.bytes, 5);
    assert_eq!(ok_budget.files, 1);
    assert!(ok_dst.is_file());
    assert!(!tmp.path().join(".cs_seed_0.part").exists());

    let big = tmp.path().join("big.bin");
    fs::write(&big, b"123456")?;
    let partial = tmp.path().join("partial.bin");
    let mut over_budget = CacheSeedBudget {
        bytes: 0,
        files: 0,
        max_bytes: 5,
        max_files: 1,
    };
    assert!(copy_regular_file_nofollow(&big, &partial, &mut over_budget).is_err());
    assert!(!partial.exists());
    assert!(!tmp.path().join(".cs_seed_0.part").exists());

    let stage_ok = tmp.path().join("ok.part");
    fs::write(&stage_ok, b"tmp")?;
    let stage_meta = fs::symlink_metadata(&stage_ok)?;
    assert!(remove_staged_file(&stage_ok, Some((stage_meta.dev(), stage_meta.ino()))).is_ok());
    assert!(!stage_ok.exists());
    assert!(remove_staged_file(&stage_ok, Some((stage_meta.dev(), stage_meta.ino()))).is_ok());

    let mismatched = tmp.path().join("swapped.part");
    fs::write(&mismatched, b"keep")?;
    let wrong_ino_err = remove_staged_file(&mismatched, Some((0, 0)))
        .err()
        .ok_or("wrong inode must fail cleanup verification")?;
    assert!(mismatched.is_file());
    let combined = attach_cleanup_err(
        EurekaError::ConfigOrReplica("primary write failed".into()),
        Err(wrong_ino_err),
    );
    assert!(combined.to_string().contains("primary write failed"));
    assert!(combined.to_string().contains("identity changed"));

    let target = tmp.path().join("symlink_target.txt");
    fs::write(&target, b"preserve")?;
    let sym_stage = tmp.path().join("sym.part");
    std::os::unix::fs::symlink(&target, &sym_stage)?;
    assert!(remove_staged_file(&sym_stage, None).is_err());
    assert!(target.is_file());
    Ok(())
}
