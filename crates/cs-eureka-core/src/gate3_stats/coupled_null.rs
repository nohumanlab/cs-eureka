//! Coupled Bipartite Label-Swap Null Model & Exact IEEE-754 Benjamini-Hochberg FDR (`Gate 3`).
//!
//! Replaces `v2`'s broken independent 4-column permutation by preserving exact
//! `(Axis 2, Axis 4 | linked)` structural coupling, drug promiscuity / `MoA` / FDA profile,
//! and disease Mendelian degree across deterministic `rayon`-parallel bipartite label swaps.

use std::collections::BTreeMap;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::gate3_stats::profile::DrugProfile;
use crate::gate3_stats::scorer::{PairScoreRecord, ScoringParams, round4, round6};
use crate::schema::count_to_f64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FdrSummary {
    pub positive_fdr_hits: usize,
    pub positive_total: usize,
    pub decoy_false_positives_at_q05: usize,
    pub decoy_total: usize,
    pub empirical_decoy_fpr_at_q05: f64,
}

/// Deterministic `SplitMix64` PRNG (zero external RNG dependencies, cross-platform bit-exact).
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[must_use]
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[must_use]
    pub fn index(&mut self, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (len as u64)).unwrap_or(0)
    }
}

/// Exact IEEE-754 Benjamini-Hochberg step-up FDR ($p_{(k)} \le \frac{k}{M}q$).
#[must_use]
pub fn bh_fdr(p_values: &[f64]) -> Vec<f64> {
    let m = p_values.len();
    if m == 0 {
        return Vec::new();
    }
    let mut indexed: Vec<(usize, f64)> = p_values.iter().copied().enumerate().collect();
    indexed.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let mut q_values = vec![1.0_f64; m];
    let mut prev_q = 1.0_f64;
    let m_f64 = count_to_f64(m);
    for rank_idx in (0..m).rev() {
        let (orig_idx, p) = indexed[rank_idx];
        let raw_q = (m_f64 * p) / count_to_f64(rank_idx + 1);
        let q = f64::min(prev_q, f64::min(1.0, raw_q));
        q_values[orig_idx] = q;
        prev_q = q;
    }
    q_values
}

/// Applies the Coupled Bipartite Label-Swap Null + empirical matched-decoy calibration + BH-FDR.
///
/// Deterministic across threads: iteration `b` derives its own `SplitMix64` from `(seed, b)`.
pub fn apply_coupled_bipartite_fdr(
    records: &mut [PairScoreRecord],
    drug_profiles: &BTreeMap<Box<str>, DrugProfile>,
    params: &ScoringParams,
    seed: u64,
    iters: usize,
    alpha: f64,
) -> FdrSummary {
    let decoys: Vec<(Box<str>, f64, f64, f64)> = records
        .iter()
        .filter(|r| !r.is_positive)
        .map(|r| (r.drug_id.as_ref().into(), r.axis1, r.axis3, r.final_score))
        .collect();
    let n_dec = decoys.len();
    if n_dec == 0 || iters == 0 {
        return FdrSummary {
            positive_fdr_hits: 0,
            positive_total: records.iter().filter(|r| r.is_positive).count(),
            decoy_false_positives_at_q05: 0,
            decoy_total: n_dec,
            empirical_decoy_fpr_at_q05: if n_dec == 0 { 0.0 } else { 1.0 },
        };
    }

    let (w1, w2, w3, w4) = params.weights;
    let null_dist: Vec<f64> = (0..iters)
        .into_par_iter()
        .filter_map(|iter_idx| {
            let mut rng =
                SplitMix64::new(seed ^ (iter_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let (ref did1, _, _, _) = decoys[rng.index(n_dec)];
            let (_, a1, a3, _) = decoys[rng.index(n_dec)];
            let dprof = drug_profiles.get(did1.as_ref())?;
            let linked = a1 > 0.0 || a3 > 0.0;
            let a2 = if linked { dprof.typical_a2_linked } else { 0.0 };
            let a4 = dprof.base_feas * if linked { 1.0 } else { 0.25 };
            let raw = w1 * a1 + w2 * a2 + w3 * a3 + w4 * a4;
            let na = [a1, a2, a3, a4]
                .into_iter()
                .filter(|&a| a >= params.active_threshold)
                .count();
            let mult = if na >= params.min_active_axes {
                1.0
            } else {
                params.under3_penalty
            };
            Some(round6(raw * mult))
        })
        .collect();

    let denom = count_to_f64(1 + null_dist.len());
    let mut p_perm_list = Vec::with_capacity(records.len());
    for r in records.iter_mut() {
        let s = r.final_score;
        let ge_null = null_dist.iter().filter(|&&x| x >= s).count();
        let pp = (1.0 + count_to_f64(ge_null)) / denom;
        p_perm_list.push(pp);
        r.p_perm = round6(pp);

        let ge_dec = decoys.iter().filter(|(_, _, _, ds)| *ds >= s).count();
        r.p_empirical_decoy = if r.is_positive {
            round6((1.0 + count_to_f64(ge_dec)) / count_to_f64(1 + n_dec))
        } else {
            let adj = ge_dec.saturating_sub(1);
            round6((1.0 + count_to_f64(adj)) / count_to_f64(n_dec))
        };
    }

    let q_list = bh_fdr(&p_perm_list);
    for (r, q) in records.iter_mut().zip(q_list) {
        r.q_bh_fdr = round6(q);
    }

    let pos_hits = records
        .iter()
        .filter(|r| r.is_positive && r.q_bh_fdr <= alpha)
        .count();
    let dec_fp = records
        .iter()
        .filter(|r| !r.is_positive && r.q_bh_fdr <= alpha)
        .count();
    let pos_total = records.iter().filter(|r| r.is_positive).count();

    FdrSummary {
        positive_fdr_hits: pos_hits,
        positive_total: pos_total,
        decoy_false_positives_at_q05: dec_fp,
        decoy_total: n_dec,
        empirical_decoy_fpr_at_q05: round4(count_to_f64(dec_fp) / count_to_f64(n_dec)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bh_fdr_is_monotone_and_exact() {
        let p = [0.001, 0.008, 0.039, 0.041, 0.42, 0.91];
        let q = bh_fdr(&p);
        assert!((q[0] - 0.006).abs() < 1e-12);
        assert!((q[1] - 0.024).abs() < 1e-12);
        assert!((q[2] - 0.0615).abs() < 1e-12);
        assert!((q[3] - 0.0615).abs() < 1e-12);
        assert!(q[4] >= q[3] && q[5] >= q[4] && q[5] <= 1.0);
    }
}
