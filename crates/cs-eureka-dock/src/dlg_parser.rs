//! Deterministic `AutoDock-GPU` `.dlg` / `.pdbqt` parser.

use std::path::Path;

use cs_eureka_core::gate0_biosecurity::{ensure_finite_f64, read_regular_file_bounded};
use cs_eureka_core::schema::{EurekaError, MAX_SNAPSHOT_BYTES, sha256_hex};
use serde::{Deserialize, Serialize};

/// Single ranked cluster row parsed from `AutoDock-GPU` `RMSD TABLE`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DlgPoseSummary {
    pub rank: usize,
    pub sub_rank: usize,
    pub run_id: usize,
    pub binding_energy_kcal: f64,
    pub cluster_rmsd: f64,
    pub reference_rmsd: f64,
}

/// Atom parsed from `DOCKED: ATOM` / `DOCKED: HETATM` in a `.dlg` pose block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdbqtAtom {
    pub serial: usize,
    pub atom_name: Box<str>,
    pub res_name: Box<str>,
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub ad_type: Box<str>,
}

/// Complete deterministic parse receipt for an `AutoDock-GPU` `.dlg` file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedDlgResult {
    pub schema: Box<str>,
    pub dlg_sha256: Box<str>,
    pub best_binding_energy_kcal: f64,
    pub best_run_id: usize,
    pub best_reference_rmsd: f64,
    pub total_runs_ranked: usize,
    pub top_cluster_size: usize,
    pub poses: Vec<DlgPoseSummary>,
    pub best_pose_atom_count: usize,
    pub best_pose_pdbqt: Box<str>,
}

/// Reads and parses a `.dlg` file safely (`O_NOFOLLOW`, bounded bytes, finite floats).
pub fn parse_dlg_file(path: &Path) -> Result<ParsedDlgResult, EurekaError> {
    let bytes = read_regular_file_bounded(path, MAX_SNAPSHOT_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        EurekaError::MalformedPayload(format!("DLG file invalid UTF-8: {err}").into_boxed_str())
    })?;
    parse_dlg_str(text)
}

fn parse_rmsd_table(raw: &str) -> Result<Vec<DlgPoseSummary>, EurekaError> {
    let mut poses = Vec::new();
    let mut in_table = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "RMSD TABLE" {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !trimmed.ends_with("RANKING") {
            if !poses.is_empty() && trimmed.is_empty() {
                break;
            }
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 7 {
            return Err(EurekaError::MalformedPayload(
                format!("malformed DLG RANKING row: `{trimmed}`").into_boxed_str(),
            ));
        }
        let rank: usize = cols[0].parse().map_err(|err| {
            EurekaError::MalformedPayload(format!("DLG rank parse error: {err}").into_boxed_str())
        })?;
        let sub_rank: usize = cols[1].parse().map_err(|err| {
            EurekaError::MalformedPayload(
                format!("DLG sub_rank parse error: {err}").into_boxed_str(),
            )
        })?;
        let run_id: usize = cols[2].parse().map_err(|err| {
            EurekaError::MalformedPayload(format!("DLG run parse error: {err}").into_boxed_str())
        })?;
        let binding_energy_kcal: f64 = cols[3].parse().map_err(|err| {
            EurekaError::MalformedPayload(format!("DLG energy parse error: {err}").into_boxed_str())
        })?;
        let cluster_rmsd: f64 = cols[4].parse().map_err(|err| {
            EurekaError::MalformedPayload(
                format!("DLG cluster_rmsd parse error: {err}").into_boxed_str(),
            )
        })?;
        let reference_rmsd: f64 = cols[5].parse().map_err(|err| {
            EurekaError::MalformedPayload(
                format!("DLG reference_rmsd parse error: {err}").into_boxed_str(),
            )
        })?;
        let _ = ensure_finite_f64(binding_energy_kcal, "binding_energy_kcal")?;
        let _ = ensure_finite_f64(cluster_rmsd, "cluster_rmsd")?;
        let _ = ensure_finite_f64(reference_rmsd, "reference_rmsd")?;
        poses.push(DlgPoseSummary {
            rank,
            sub_rank,
            run_id,
            binding_energy_kcal,
            cluster_rmsd,
            reference_rmsd,
        });
    }
    if poses.is_empty() {
        return Err(EurekaError::MalformedPayload(
            "DLG output missing RMSD TABLE RANKING rows".into(),
        ));
    }
    Ok(poses)
}

fn parse_pdbqt_atom_line(line: &str) -> Result<Option<PdbqtAtom>, EurekaError> {
    if !(line.starts_with("ATOM  ") || line.starts_with("HETATM")) {
        return Ok(None);
    }
    if line.len() < 54 {
        return Err(EurekaError::MalformedPayload(
            format!("short PDBQT ATOM line: `{line}`").into_boxed_str(),
        ));
    }
    let serial: usize = line.get(6..11).unwrap_or("").trim().parse().unwrap_or(0);
    let atom_name = line.get(12..16).unwrap_or("").trim();
    let res_name = line.get(17..20).unwrap_or("").trim();
    let x: f64 = line
        .get(30..38)
        .unwrap_or("")
        .trim()
        .parse()
        .map_err(|err| {
            EurekaError::MalformedPayload(format!("PDBQT x parse error: {err}").into_boxed_str())
        })?;
    let y: f64 = line
        .get(38..46)
        .unwrap_or("")
        .trim()
        .parse()
        .map_err(|err| {
            EurekaError::MalformedPayload(format!("PDBQT y parse error: {err}").into_boxed_str())
        })?;
    let z: f64 = line
        .get(46..54)
        .unwrap_or("")
        .trim()
        .parse()
        .map_err(|err| {
            EurekaError::MalformedPayload(format!("PDBQT z parse error: {err}").into_boxed_str())
        })?;
    let _ = ensure_finite_f64(x, "pdbqt.x")?;
    let _ = ensure_finite_f64(y, "pdbqt.y")?;
    let _ = ensure_finite_f64(z, "pdbqt.z")?;
    let ad_type = line.split_whitespace().last().unwrap_or("");
    Ok(Some(PdbqtAtom {
        serial,
        atom_name: atom_name.into(),
        res_name: res_name.into(),
        x,
        y,
        z,
        ad_type: ad_type.into(),
    }))
}

fn extract_best_run_pdbqt(raw: &str, best_run_id: usize) -> Result<(String, usize), EurekaError> {
    if best_run_id == 0 {
        return Err(EurekaError::MalformedPayload(
            "DLG best_run_id must be >= 1".into(),
        ));
    }
    let mut in_run = false;
    let mut pdbqt_lines = Vec::new();
    let mut atom_count: usize = 0;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("DOCKED: USER    Run = ") {
            let trimmed_run = rest.trim();
            let run_num: usize = trimmed_run.parse().map_err(|err| {
                EurekaError::MalformedPayload(
                    format!("DLG invalid Run header `{trimmed_run}`: {err}").into_boxed_str(),
                )
            })?;
            if run_num == 0 {
                return Err(EurekaError::MalformedPayload(
                    "DLG Run header must be >= 1".into(),
                ));
            }
            if run_num == best_run_id {
                in_run = true;
            } else if in_run {
                break;
            }
            continue;
        }
        if !in_run {
            continue;
        }
        if let Some(docked) = line.strip_prefix("DOCKED: ") {
            if let Some(_atom) = parse_pdbqt_atom_line(docked)? {
                atom_count = atom_count.saturating_add(1);
            }
            pdbqt_lines.push(docked);
            if docked.trim_start() == "ENDMDL" {
                break;
            }
        }
    }
    if pdbqt_lines.is_empty() || atom_count == 0 {
        return Err(EurekaError::MalformedPayload(
            format!("DLG missing DOCKED pose atoms for best run #{best_run_id}").into_boxed_str(),
        ));
    }
    let mut out = pdbqt_lines.join("\n");
    out.push('\n');
    Ok((out, atom_count))
}

/// Parses an `AutoDock-GPU` `.dlg` string deterministically into `ParsedDlgResult`.
pub fn parse_dlg_str(raw: &str) -> Result<ParsedDlgResult, EurekaError> {
    let dlg_sha256 = sha256_hex(raw.as_bytes());
    let poses = parse_rmsd_table(raw)?;
    let best = &poses[0];
    let top_cluster_size = poses.iter().filter(|p| p.rank == best.rank).count();
    let (best_pose_pdbqt, best_pose_atom_count) = extract_best_run_pdbqt(raw, best.run_id)?;
    Ok(ParsedDlgResult {
        schema: "cs-eureka-dock/dlg-parsed/v1".into(),
        dlg_sha256,
        best_binding_energy_kcal: best.binding_energy_kcal,
        best_run_id: best.run_id,
        best_reference_rmsd: best.reference_rmsd,
        total_runs_ranked: poses.len(),
        top_cluster_size,
        poses,
        best_pose_atom_count,
        best_pose_pdbqt: best_pose_pdbqt.into_boxed_str(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_DLG: &str = "\
DOCKED: MODEL        1
DOCKED: USER    Run = 4
DOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.100 C
DOCKED: ATOM      2  O1  LIG A   1       2.200   2.000   3.000  0.00  0.00    -0.300 OA
DOCKED: ENDMDL
    RMSD TABLE
    __________
   1      1      4     -11.52      0.00      0.96           RANKING
   1      2      3     -11.51      0.08      0.96           RANKING
   2      1      1      -9.80      0.00      2.40           RANKING

Run time 0.401 sec
";

    #[test]
    fn parses_deterministic_dlg_pose_and_ranking() {
        let parsed = parse_dlg_str(SAMPLE_DLG);
        assert!(parsed.is_ok());
        if let Ok(res) = parsed {
            assert_eq!(res.best_run_id, 4);
            assert!((res.best_binding_energy_kcal - (-11.52)).abs() < 1e-9);
            assert!((res.best_reference_rmsd - 0.96).abs() < 1e-9);
            assert_eq!(res.top_cluster_size, 2);
            assert_eq!(res.total_runs_ranked, 3);
            assert_eq!(res.best_pose_atom_count, 2);
            assert!(res.best_pose_pdbqt.contains("ATOM      1  C1"));
        }
    }

    #[test]
    fn rejects_zero_best_run_id_and_non_numeric_run_header() {
        let zero_run_dlg = "\
DOCKED: MODEL        1
DOCKED: USER    Run = 1
DOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.100 C
DOCKED: ENDMDL
    RMSD TABLE
    __________
   1      1      0     -11.52      0.00      0.96           RANKING
";
        assert!(parse_dlg_str(zero_run_dlg).is_err());

        let invalid_run_header_dlg = "\
DOCKED: MODEL        1
DOCKED: USER    Run = invalid
DOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.100 C
DOCKED: ENDMDL
DOCKED: MODEL        2
DOCKED: USER    Run = 1
DOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.100 C
DOCKED: ENDMDL
    RMSD TABLE
    __________
   1      1      1     -11.52      0.00      0.96           RANKING
";
        assert!(parse_dlg_str(invalid_run_header_dlg).is_err());

        let zero_run_header_dlg = "\
DOCKED: MODEL        1
DOCKED: USER    Run = 0
DOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.100 C
DOCKED: ENDMDL
DOCKED: MODEL        2
DOCKED: USER    Run = 1
DOCKED: ATOM      1  C1  LIG A   1       1.000   2.000   3.000  0.00  0.00    +0.100 C
DOCKED: ENDMDL
    RMSD TABLE
    __________
   1      1      1     -11.52      0.00      0.96           RANKING
";
        assert!(parse_dlg_str(zero_run_header_dlg).is_err());
    }
}
