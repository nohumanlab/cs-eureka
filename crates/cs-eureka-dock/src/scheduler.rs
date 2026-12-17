//! `8xP100` (`sm_60`) NUMA-Pinned Scheduler (`--dry-run` default, atomic job dirs).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use cs_eureka_core::gate0_biosecurity::{
    Gate0Request, ensure_safe_dir_no_symlink, evaluate_gate0, normalize_lexical_path,
    read_owned_fd_bounded,
};
use cs_eureka_core::gate4_novelty::dossier::write_atomic_regular_file;
use cs_eureka_core::schema::{
    DiscoveryTrack, EurekaError, MAX_INPUT_BYTES, scan_firewall_markers, sha256_hex,
};
use rustix::fd::OwnedFd;
use serde::{Deserialize, Serialize};

use crate::dlg_parser::{ParsedDlgResult, parse_dlg_file};
use crate::ledger::require_track2_calibration_pass;
use crate::policy::{
    MAX_P100_GPUS, MAX_PREP_THREADS_PER_NUMA, MAX_TRACK2_BYTES, MIN_FREE_BYTES, check_disk_budget,
    check_kill_switch, check_pdb_allowed, check_remote_upload_target, numa_cpu_list_for_worker,
    open_verified_local_path_strict, probe_sm60_gpus, validate_no_symlink_in_subpath,
    validate_safe_local_path,
};
use crate::subprocess::{dock_job_timeout, run_dock_child_with_timeout};

/// Single docking job specification inside a `DockBatchManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockJobSpec {
    pub job_id: Box<str>,
    pub pdb_id: Box<str>,
    pub ligand_id: Box<str>,
    pub receptor_fld_path: Box<str>,
    #[serde(default)]
    pub ligand_pdbqt_path: Option<Box<str>>,
    #[serde(default)]
    pub flexres_pdbqt_path: Option<Box<str>>,
    #[serde(default)]
    pub xraylfile_path: Option<Box<str>>,
    #[serde(default)]
    pub derivtype: Option<Box<str>>,
    #[serde(default)]
    pub modpair: Option<Box<str>>,
    #[serde(default = "default_nrun")]
    pub nrun: usize,
    #[serde(default)]
    pub seed: Option<Box<str>>,
    #[serde(default)]
    pub remote_upload_target: Option<Box<str>>,
}

const fn default_nrun() -> usize {
    20
}

/// Batch manifest consumed by `cs-eureka-dock schedule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockBatchManifest {
    pub schema: Box<str>,
    pub protocol_id: Box<str>,
    pub autodock_gpu_bin: Box<str>,
    pub track2_root: Box<str>,
    pub work_root: Box<str>,
    #[serde(default)]
    pub is_exploratory_p4c: bool,
    pub jobs: Vec<DockJobSpec>,
}

/// Execution summary for one job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduledJobResult {
    pub job_id: Box<str>,
    pub pdb_id: Box<str>,
    pub ligand_id: Box<str>,
    pub assigned_gpu: usize,
    pub numa_cpus: Box<str>,
    pub job_dir: Box<str>,
    pub dry_run: bool,
    pub best_binding_energy_kcal: Option<f64>,
    pub dlg_sha256: Option<Box<str>>,
}

/// Batch execution summary returned by `run_dock_batch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockBatchReport {
    pub schema: Box<str>,
    pub protocol_id: Box<str>,
    pub dry_run: bool,
    pub job_count: usize,
    pub gpu_count: usize,
    pub workspace_bytes: u64,
    pub free_bytes: u64,
    pub jobs: Vec<ScheduledJobResult>,
    pub report_sha256: Box<str>,
}

/// Loads and validates a `DockBatchManifest` JSON file in one atomic `O_NOFOLLOW` FD walk.
pub fn load_batch_manifest(path: &Path) -> Result<DockBatchManifest, EurekaError> {
    let (_norm, opt_fd) = open_verified_local_path_strict(path)?;
    let Some(fd) = opt_fd else {
        return Err(EurekaError::MalformedPayload(
            format!("unable to open manifest file `{}`: missing", path.display()).into_boxed_str(),
        ));
    };
    let raw = read_owned_fd_bounded(&fd, MAX_INPUT_BYTES)?;
    let manifest: DockBatchManifest = serde_json::from_slice(&raw).map_err(|err| {
        EurekaError::MalformedPayload(
            format!("invalid batch manifest JSON: {err}").into_boxed_str(),
        )
    })?;
    if manifest.jobs.is_empty() {
        return Err(EurekaError::MalformedPayload(
            "batch manifest has 0 jobs".into(),
        ));
    }
    Ok(manifest)
}

fn compute_job_dir(
    work_root: &Path,
    gpu_id: usize,
    job_id: &str,
    norm_pdb: &str,
    ligand_id: &str,
) -> (Box<str>, PathBuf) {
    let job_sha = sha256_hex(format!("{job_id}|{norm_pdb}|{ligand_id}").as_bytes());
    let short_sha = job_sha.get(..16).unwrap_or(job_sha.as_ref());
    let slot_key: Box<str> = format!("gpu_{gpu_id}/{short_sha}").into_boxed_str();
    let dir = work_root.join(format!("gpu_{gpu_id}")).join(short_sha);
    (slot_key, dir)
}

#[derive(Debug, Clone)]
struct VerifiedTrackRoots {
    track2_root: PathBuf,
    work_root: PathBuf,
}

impl VerifiedTrackRoots {
    fn parse_and_validate(raw_track2_root: &str, raw_work_root: &str) -> Result<Self, EurekaError> {
        let track2_root = normalize_lexical_path(Path::new(raw_track2_root))?;
        let work_root = normalize_lexical_path(Path::new(raw_work_root))?;
        validate_safe_local_path(&track2_root)?;
        validate_safe_local_path(&work_root)?;
        validate_no_symlink_in_subpath(&track2_root, &work_root)?;
        let roots = Self {
            track2_root,
            work_root,
        };
        for gpu_id in 0..MAX_P100_GPUS {
            let gpu_dir = roots.work_root.join(format!("gpu_{gpu_id}"));
            roots.validate_subpath(&gpu_dir)?;
        }
        Ok(roots)
    }

    fn track2_root(&self) -> &Path {
        &self.track2_root
    }

    fn work_root(&self) -> &Path {
        &self.work_root
    }

    fn validate_subpath(&self, target: &Path) -> Result<(), EurekaError> {
        validate_no_symlink_in_subpath(&self.track2_root, target)?;
        validate_no_symlink_in_subpath(&self.work_root, target)?;
        Ok(())
    }
}

/// Verified regular-file `AutoDock-GPU` executable at an absolute non-symlink path with pinned `OwnedFd`.
#[derive(Debug)]
struct OpenedAutodockBin {
    path: PathBuf,
    _fd: OwnedFd,
}

impl OpenedAutodockBin {
    fn as_path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug)]
enum VerifiedAutodockBin {
    Opened(OpenedAutodockBin),
    DryRunNotPresentOnHost(PathBuf),
}

impl VerifiedAutodockBin {
    fn into_opened(self) -> Result<OpenedAutodockBin, EurekaError> {
        match self {
            Self::Opened(opened) => Ok(opened),
            Self::DryRunNotPresentOnHost(path) => Err(EurekaError::ConfigOrReplica(
                format!("missing AutoDock-GPU binary at `{}`", path.display()).into_boxed_str(),
            )),
        }
    }
}

struct ValidatedDockJob<'a> {
    spec: &'a DockJobSpec,
    gpu_id: usize,
    numa_cpus: &'static str,
    norm_pdb: Box<str>,
    job_dir: PathBuf,
}

struct ValidatedDockBatch<'a> {
    protocol_id: &'a str,
    roots: VerifiedTrackRoots,
    autodock_bin: VerifiedAutodockBin,
    jobs: Vec<ValidatedDockJob<'a>>,
}

/// Validates and opens `raw_bin` in one atomic `openat(..., O_NOFOLLOW)` chain (`0` validate-then-open TOCTOU),
/// requiring an absolute path to eliminate CWD-vs-`$PATH` `execvp` ambiguity.
fn verify_and_open_autodock_bin(
    raw_bin: &str,
    require_existing_fd: bool,
) -> Result<VerifiedAutodockBin, EurekaError> {
    if let Some(marker) = scan_firewall_markers(raw_bin) {
        return Err(EurekaError::ConfigOrReplica(
            format!("AutoDock-GPU binary path contains forbidden firewall marker: {marker}")
                .into_boxed_str(),
        ));
    }
    let raw_path = Path::new(raw_bin);
    if !raw_path.is_absolute() {
        return Err(EurekaError::ConfigOrReplica(
            format!("AutoDock-GPU binary `{raw_bin}` must be an absolute path").into_boxed_str(),
        ));
    }
    // `open_verified_local_path_strict` walks every component from anchor to leaf with `O_NOFOLLOW`,
    // covering paths both inside `track2_root`/`work_root` and outside them.
    let (norm_bin, opt_fd) = open_verified_local_path_strict(raw_path)?;
    if !norm_bin.is_absolute() {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "AutoDock-GPU binary `{}` must be an absolute path",
                norm_bin.display()
            )
            .into_boxed_str(),
        ));
    }
    let Some(bin_fd) = opt_fd else {
        if require_existing_fd {
            return Err(EurekaError::ConfigOrReplica(
                format!("missing AutoDock-GPU binary at `{raw_bin}`").into_boxed_str(),
            ));
        }
        return Ok(VerifiedAutodockBin::DryRunNotPresentOnHost(norm_bin));
    };
    let bin_st = rustix::fs::fstat(&bin_fd).map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!(
                "stat AutoDock-GPU binary `{}` failed: {err}",
                norm_bin.display()
            )
            .into_boxed_str(),
        )
    })?;
    if rustix::fs::FileType::from_raw_mode(bin_st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "AutoDock-GPU binary `{}` must be a regular non-symlink file",
                norm_bin.display()
            )
            .into_boxed_str(),
        ));
    }
    Ok(VerifiedAutodockBin::Opened(OpenedAutodockBin {
        path: norm_bin,
        _fd: bin_fd,
    }))
}

fn validate_job_input_path(roots: &VerifiedTrackRoots, raw_path: &str) -> Result<(), EurekaError> {
    let p = Path::new(raw_path);
    validate_safe_local_path(p)?;
    roots.validate_subpath(p)?;
    Ok(())
}

fn validate_all_jobs_fail_closed(
    manifest: &DockBatchManifest,
    live: bool,
) -> Result<ValidatedDockBatch<'_>, EurekaError> {
    let roots = VerifiedTrackRoots::parse_and_validate(
        manifest.track2_root.as_ref(),
        manifest.work_root.as_ref(),
    )?;
    let autodock_bin = verify_and_open_autodock_bin(manifest.autodock_gpu_bin.as_ref(), live)?;
    let g0 = evaluate_gate0(&Gate0Request {
        track: DiscoveryTrack::DrugRepurposingRareDisease.as_str().into(),
        identifier: manifest.protocol_id.clone(),
        description: format!("Track 2 docking batch ({} jobs)", manifest.jobs.len()).into(),
        ncbi_taxids: Vec::new(),
    })?;
    if !g0.allowed {
        return Err(EurekaError::BiosecurityPolicyRejected(g0.reason));
    }
    let mut seen_job_ids: BTreeSet<&str> = BTreeSet::new();
    let mut seen_job_dirs: BTreeSet<Box<str>> = BTreeSet::new();
    let mut validated_jobs = Vec::with_capacity(manifest.jobs.len());
    for (idx, job) in manifest.jobs.iter().enumerate() {
        if !seen_job_ids.insert(job.job_id.as_ref()) {
            return Err(EurekaError::MalformedPayload(
                format!("duplicate job_id `{}` in batch manifest", job.job_id).into_boxed_str(),
            ));
        }
        let norm_pdb = check_pdb_allowed(&job.pdb_id)?;
        let gpu_id = idx % MAX_P100_GPUS;
        let numa_cpus = numa_cpu_list_for_worker(gpu_id);
        let (slot_key, job_dir) = compute_job_dir(
            roots.work_root(),
            gpu_id,
            &job.job_id,
            &norm_pdb,
            &job.ligand_id,
        );
        roots.validate_subpath(&job_dir)?;
        if !seen_job_dirs.insert(slot_key.clone()) {
            return Err(EurekaError::MalformedPayload(
                format!("job_dir slot collision `{slot_key}` for `{}`", job.job_id)
                    .into_boxed_str(),
            ));
        }
        validate_job_input_path(&roots, job.receptor_fld_path.as_ref())?;
        if job.ligand_pdbqt_path.is_none() && job.flexres_pdbqt_path.is_none() {
            return Err(EurekaError::MalformedPayload(
                format!(
                    "job `{}` must provide ligand_pdbqt_path or flexres_pdbqt_path",
                    job.job_id
                )
                .into_boxed_str(),
            ));
        }
        for opt_path in [
            &job.ligand_pdbqt_path,
            &job.flexres_pdbqt_path,
            &job.xraylfile_path,
        ]
        .into_iter()
        .flatten()
        {
            validate_job_input_path(&roots, opt_path.as_ref())?;
        }
        for val in [&job.derivtype, &job.modpair, &job.seed]
            .into_iter()
            .flatten()
        {
            if val.contains('\0') {
                return Err(EurekaError::MalformedPayload(
                    "AutoDock flag contains NUL byte".into(),
                ));
            }
            if let Some(marker) = scan_firewall_markers(val) {
                return Err(EurekaError::ConfigOrReplica(
                    format!("AutoDock flag contains forbidden marker: {marker}").into_boxed_str(),
                ));
            }
        }
        if let Some(remote) = &job.remote_upload_target {
            check_remote_upload_target(remote, false)?;
        }
        validated_jobs.push(ValidatedDockJob {
            spec: job,
            gpu_id,
            numa_cpus,
            norm_pdb,
            job_dir,
        });
    }
    Ok(ValidatedDockBatch {
        protocol_id: manifest.protocol_id.as_ref(),
        roots,
        autodock_bin,
        jobs: validated_jobs,
    })
}

fn build_dry_run_report(
    validated: &ValidatedDockBatch<'_>,
    workspace_bytes: u64,
    free_bytes: u64,
) -> Result<DockBatchReport, EurekaError> {
    let mut dry_jobs = Vec::with_capacity(validated.jobs.len());
    for job in &validated.jobs {
        dry_jobs.push(ScheduledJobResult {
            job_id: job.spec.job_id.clone(),
            pdb_id: job.norm_pdb.clone(),
            ligand_id: job.spec.ligand_id.clone(),
            assigned_gpu: job.gpu_id,
            numa_cpus: job.numa_cpus.into(),
            job_dir: job.job_dir.to_string_lossy().into_owned().into_boxed_str(),
            dry_run: true,
            best_binding_energy_kcal: None,
            dlg_sha256: None,
        });
    }
    let payload = serde_json::to_vec(&dry_jobs).map_err(|err| {
        EurekaError::MalformedPayload(format!("batch dry-run serialize: {err}").into_boxed_str())
    })?;
    Ok(DockBatchReport {
        schema: "cs-eureka-dock/batch-report/v1".into(),
        protocol_id: validated.protocol_id.into(),
        dry_run: true,
        job_count: dry_jobs.len(),
        gpu_count: MAX_P100_GPUS,
        workspace_bytes,
        free_bytes,
        jobs: dry_jobs,
        report_sha256: sha256_hex(&payload),
    })
}

fn execute_single_gpu_job(
    bin: &OpenedAutodockBin,
    job_dir: &Path,
    job: &DockJobSpec,
    norm_pdb: &str,
    gpu_id: usize,
    numa_cpus: &str,
) -> Result<ScheduledJobResult, EurekaError> {
    check_kill_switch()?;
    if !bin.as_path().is_absolute() {
        return Err(EurekaError::ConfigOrReplica(
            format!(
                "AutoDock-GPU binary `{}` must be an absolute path",
                bin.as_path().display()
            )
            .into_boxed_str(),
        ));
    }
    ensure_safe_dir_no_symlink(job_dir)?;
    let resnam = job_dir.join("dock");
    let seed = job.seed.as_deref().unwrap_or("42,1337,7");

    let mut cmd = if Path::new("/usr/bin/taskset").is_file() {
        let mut c = Command::new("/usr/bin/taskset");
        c.args(["-c", numa_cpus]).arg(bin.as_path());
        c
    } else {
        Command::new(bin.as_path())
    };
    cmd.args([
        "--ffile",
        job.receptor_fld_path.as_ref(),
        "--nrun",
        &job.nrun.max(1).to_string(),
        "--seed",
        seed,
        "--resnam",
        &resnam.to_string_lossy(),
    ]);
    if let Some(lig) = &job.ligand_pdbqt_path {
        cmd.args(["--lfile", lig.as_ref()]);
    }
    if let Some(flex) = &job.flexres_pdbqt_path {
        cmd.args(["--flexres", flex.as_ref()]);
    }
    if let Some(xray) = &job.xraylfile_path {
        cmd.args(["--xraylfile", xray.as_ref()]);
    }
    if let Some(dt) = &job.derivtype {
        cmd.args(["--derivtype", dt.as_ref()]);
    }
    if let Some(mp) = &job.modpair {
        cmd.args(["--modpair", mp.as_ref()]);
    }
    cmd.env("CUDA_VISIBLE_DEVICES", gpu_id.to_string())
        .env("OMP_NUM_THREADS", MAX_PREP_THREADS_PER_NUMA.to_string())
        .env(
            "OPENBLAS_NUM_THREADS",
            MAX_PREP_THREADS_PER_NUMA.to_string(),
        )
        .env("MKL_NUM_THREADS", MAX_PREP_THREADS_PER_NUMA.to_string())
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|err| {
        EurekaError::ConfigOrReplica(
            format!(
                "autodock_gpu_128wi launch failed for `{}`: {err}",
                job.job_id
            )
            .into_boxed_str(),
        )
    })?;
    run_dock_child_with_timeout(&mut child, dock_job_timeout(), &job.job_id)?;

    let dlg_path = PathBuf::from(format!("{}.dlg", resnam.display()));
    let parsed: ParsedDlgResult = parse_dlg_file(&dlg_path)?;
    let parsed_json = serde_json::to_string_pretty(&parsed).map_err(|err| {
        EurekaError::MalformedPayload(format!("parsed DLG serialize error: {err}").into_boxed_str())
    })?;
    let parsed_out = job_dir.join("parsed_dlg.json");
    write_atomic_regular_file(&parsed_out, format!("{parsed_json}\n").as_bytes())?;

    Ok(ScheduledJobResult {
        job_id: job.job_id.clone(),
        pdb_id: norm_pdb.into(),
        ligand_id: job.ligand_id.clone(),
        assigned_gpu: gpu_id,
        numa_cpus: numa_cpus.into(),
        job_dir: job_dir.to_string_lossy().into_owned().into_boxed_str(),
        dry_run: false,
        best_binding_energy_kcal: Some(parsed.best_binding_energy_kcal),
        dlg_sha256: Some(parsed.dlg_sha256),
    })
}

fn resolve_live_job_dir<'a>(
    roots: &VerifiedTrackRoots,
    job: &'a ValidatedDockJob<'a>,
    live_gpu_id: usize,
) -> Result<Cow<'a, Path>, EurekaError> {
    if live_gpu_id == job.gpu_id {
        return Ok(Cow::Borrowed(job.job_dir.as_path()));
    }
    let (_slot_key, job_dir) = compute_job_dir(
        roots.work_root(),
        live_gpu_id,
        &job.spec.job_id,
        &job.norm_pdb,
        &job.spec.ligand_id,
    );
    roots.validate_subpath(&job_dir)?;
    Ok(Cow::Owned(job_dir))
}

fn execute_live_dock_batch(
    validated: ValidatedDockBatch<'_>,
    workspace_bytes: u64,
    free_bytes: u64,
) -> Result<DockBatchReport, EurekaError> {
    let opened_bin = validated.autodock_bin.into_opened()?;
    let gpus = probe_sm60_gpus()?;
    let gpu_indices: Vec<usize> = gpus.iter().map(|g| g.index).take(MAX_P100_GPUS).collect();
    ensure_safe_dir_no_symlink(validated.roots.work_root())?;
    for &gpu_id in &gpu_indices {
        let gpu_dir = validated.roots.work_root().join(format!("gpu_{gpu_id}"));
        validated.roots.validate_subpath(&gpu_dir)?;
    }
    let mut shards: Vec<Vec<(&ValidatedDockJob<'_>, Cow<'_, Path>)>> =
        vec![Vec::new(); gpu_indices.len()];
    for (idx, job) in validated.jobs.iter().enumerate() {
        let slot_pos = idx % gpu_indices.len();
        let live_gpu_id = gpu_indices[slot_pos];
        let live_dir = resolve_live_job_dir(&validated.roots, job, live_gpu_id)?;
        shards[slot_pos].push((job, live_dir));
    }

    let results_mutex: Mutex<Vec<ScheduledJobResult>> =
        Mutex::new(Vec::with_capacity(validated.jobs.len()));
    let first_err: Mutex<Option<EurekaError>> = Mutex::new(None);
    let bin_ref = &opened_bin;
    std::thread::scope(|scope| {
        for (slot_pos, shard) in shards.iter().enumerate() {
            if shard.is_empty() {
                continue;
            }
            let gpu_id = gpu_indices[slot_pos];
            let numa_cpus = numa_cpu_list_for_worker(gpu_id);
            let results_ref = &results_mutex;
            let err_ref = &first_err;
            scope.spawn(move || {
                for (job, job_dir) in shard {
                    if let Ok(guard) = err_ref.lock()
                        && guard.is_some()
                    {
                        break;
                    }
                    match execute_single_gpu_job(
                        bin_ref,
                        job_dir.as_ref(),
                        job.spec,
                        &job.norm_pdb,
                        gpu_id,
                        numa_cpus,
                    ) {
                        Ok(res) => {
                            if let Ok(mut out) = results_ref.lock() {
                                out.push(res);
                            }
                        }
                        Err(err) => {
                            if let Ok(mut guard) = err_ref.lock()
                                && guard.is_none()
                            {
                                *guard = Some(err);
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    if let Ok(mut guard) = first_err.lock()
        && let Some(err) = guard.take()
    {
        return Err(err);
    }
    let mut jobs = results_mutex
        .into_inner()
        .map_err(|_| EurekaError::ConfigOrReplica("scheduler result mutex poisoned".into()))?;
    jobs.sort_by(|lhs, rhs| lhs.job_id.cmp(&rhs.job_id));
    let payload = serde_json::to_vec(&jobs).map_err(|err| {
        EurekaError::MalformedPayload(format!("batch serialize failed: {err}").into_boxed_str())
    })?;
    Ok(DockBatchReport {
        schema: "cs-eureka-dock/batch-report/v1".into(),
        protocol_id: validated.protocol_id.into(),
        dry_run: false,
        job_count: jobs.len(),
        gpu_count: gpu_indices.len(),
        workspace_bytes,
        free_bytes,
        jobs,
        report_sha256: sha256_hex(&payload),
    })
}

/// Schedules and optionally executes a Track 2 batch across `8xP100` (`--dry-run` default).
///
/// Rollback & abort boundary: `CS_EUREKA_TRACK2=off` halts both pre-flight and queued live GPU
/// jobs in `< 1s` before spawning; per-job DLG summaries write atomically (`temp + rename`) and
/// failed batches leave `eureka.db` completely untouched.
pub fn run_dock_batch(
    manifest: &DockBatchManifest,
    live: bool,
    db_path_for_p4c: Option<&Path>,
    min_free_override: Option<u64>,
) -> Result<DockBatchReport, EurekaError> {
    check_kill_switch()?;
    let validated = validate_all_jobs_fail_closed(manifest, live)?;
    if manifest.is_exploratory_p4c {
        let Some(db) = db_path_for_p4c else {
            return Err(EurekaError::GateBlocked(
                "exploratory p4c batch requires --db <eureka.db> proving p4b calibration PASS"
                    .into(),
            ));
        };
        let _ = require_track2_calibration_pass(db)?;
    }

    let min_free = min_free_override.unwrap_or(MIN_FREE_BYTES);
    let disk = check_disk_budget(validated.roots.track2_root(), min_free, MAX_TRACK2_BYTES)?;

    if !live {
        return build_dry_run_report(&validated, disk.workspace_bytes, disk.free_bytes);
    }
    execute_live_dock_batch(validated, disk.workspace_bytes, disk.free_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn sample_manifest(track2_root: &Path, work_root: &Path, bin: &str) -> DockBatchManifest {
        DockBatchManifest {
            schema: "cs-eureka-dock/batch/v1".into(),
            protocol_id: "p4b_unit_test".into(),
            autodock_gpu_bin: bin.into(),
            track2_root: track2_root.to_string_lossy().into_owned().into_boxed_str(),
            work_root: work_root.to_string_lossy().into_owned().into_boxed_str(),
            is_exploratory_p4c: false,
            jobs: vec![DockJobSpec {
                job_id: "j1".into(),
                pdb_id: "7M0U".into(),
                ligand_id: "binimetinib".into(),
                receptor_fld_path: "/tmp/rec.maps.fld".into(),
                ligand_pdbqt_path: Some("/tmp/lig.pdbqt".into()),
                flexres_pdbqt_path: None,
                xraylfile_path: None,
                derivtype: None,
                modpair: None,
                nrun: 20,
                seed: None,
                remote_upload_target: None,
            }],
        }
    }

    #[test]
    fn verify_and_open_autodock_bin_rejects_outside_root_symlink_ancestor_and_pins_fd() {
        let Some(tmp) = tempdir().ok() else {
            return;
        };
        let track2_dir = tmp.path().join("track2");
        let work_dir = track2_dir.join("work");
        let outside_real = tmp.path().join("outside_real");
        let outside_link = tmp.path().join("outside_link");
        let leaf_link = tmp.path().join("leaf_bin_link");
        assert!(fs::create_dir_all(&work_dir).is_ok());
        assert!(fs::create_dir_all(&outside_real).is_ok());
        let real_bin = outside_real.join("autodock_gpu_128wi");
        assert!(fs::write(&real_bin, b"#!/bin/sh\n").is_ok());
        assert!(symlink(&outside_real, &outside_link).is_ok());
        assert!(symlink(&real_bin, &leaf_link).is_ok());

        let roots_res = VerifiedTrackRoots::parse_and_validate(
            &track2_dir.to_string_lossy(),
            &work_dir.to_string_lossy(),
        );
        assert!(roots_res.is_ok());

        // Real regular binary outside roots opens in one atomic walk and pins `_fd`.
        let opened_res = verify_and_open_autodock_bin(&real_bin.to_string_lossy(), true);
        assert!(opened_res.is_ok());
        if let Ok(v) = opened_res {
            let opened = v.into_opened();
            assert!(opened.is_ok());
            if let Ok(bin) = opened {
                assert_eq!(bin.as_path(), real_bin.as_path());
            }
        }

        // Outside-root symlink ancestor rejected even for missing leaf and in dry-run.
        assert!(
            verify_and_open_autodock_bin(
                &outside_link.join("autodock_gpu_128wi").to_string_lossy(),
                false,
            )
            .is_err()
        );
        assert!(
            verify_and_open_autodock_bin(
                &outside_link.join("missing_bin").to_string_lossy(),
                false,
            )
            .is_err()
        );
        assert!(verify_and_open_autodock_bin(&leaf_link.to_string_lossy(), true).is_err());
        assert!(verify_and_open_autodock_bin(&outside_real.to_string_lossy(), false).is_err());

        let missing_path = outside_real
            .join("not_present_here")
            .to_string_lossy()
            .into_owned();
        assert!(verify_and_open_autodock_bin(&missing_path, true).is_err());
        assert!(matches!(
            verify_and_open_autodock_bin(&missing_path, false),
            Ok(VerifiedAutodockBin::DryRunNotPresentOnHost(_))
        ));

        // Bare and relative `autodock_gpu_bin` paths fail closed to prevent CWD/$PATH exec bypass.
        for bad_rel in [
            "",
            "autodock_gpu_128wi",
            "sh",
            "./autodock_gpu_128wi",
            "bin/autodock_gpu_128wi",
            "secrets.db",
        ] {
            for live in [false, true] {
                let rel_err = verify_and_open_autodock_bin(bad_rel, live);
                assert!(rel_err.is_err());
                if let Err(e) = rel_err {
                    assert_eq!(
                        e.exit_code(),
                        cs_eureka_core::schema::EurekaExitCode::ConfigOrReplica
                    );
                }
            }
        }
    }

    #[test]
    fn build_dry_run_report_normalizes_work_root_trailing_dot() {
        let Some(tmp) = tempdir().ok() else {
            return;
        };
        let track2_dir = tmp.path().join("track2");
        let work_dir = track2_dir.join("work");
        let real_bin = tmp.path().join("autodock_gpu_128wi");
        assert!(fs::create_dir_all(&work_dir).is_ok());
        assert!(fs::write(&real_bin, b"#!/bin/sh\n").is_ok());

        let m_clean = sample_manifest(&track2_dir, &work_dir, &real_bin.to_string_lossy());
        let dot_work = PathBuf::from(format!("{}/.", work_dir.display()));
        let m_dot = sample_manifest(&track2_dir, &dot_work, &real_bin.to_string_lossy());

        let v_clean = validate_all_jobs_fail_closed(&m_clean, false);
        let v_dot = validate_all_jobs_fail_closed(&m_dot, false);
        assert!(v_clean.is_ok());
        assert!(v_dot.is_ok());
        if let (Ok(vc), Ok(vd)) = (v_clean, v_dot) {
            let r_clean = build_dry_run_report(&vc, 0, 1024);
            let r_dot = build_dry_run_report(&vd, 0, 1024);
            assert!(r_clean.is_ok());
            assert!(r_dot.is_ok());
            if let (Ok(rc), Ok(rd)) = (r_clean, r_dot) {
                assert_eq!(rc.report_sha256, rd.report_sha256);
                assert_eq!(rc.jobs[0].job_dir, rd.jobs[0].job_dir);
                assert!(!rd.jobs[0].job_dir.contains("/./"));
            }
        }
    }
}
