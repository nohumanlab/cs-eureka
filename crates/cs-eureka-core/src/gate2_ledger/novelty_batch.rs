//! Atomic batch persistence for `novelty_audits`, `verdicts`, and `causal_weave_links`.

use serde::{Deserialize, Serialize};

use crate::gate2_ledger::EurekaLedgerWriter;
use crate::schema::{EurekaError, ModalityScope};

pub struct NoveltyLedgerItem<'a> {
    pub audit_id: &'a str,
    pub verdict_id: &'a str,
    pub protocol_id: &'a str,
    pub pair_id: &'a str,
    pub scope: ModalityScope,
    pub audit_verdict: &'a str,
    pub stored_novelty_verdict: &'a str,
    pub q_bh_fdr: f64,
    pub sources_json: &'a str,
    pub dossier_sha256: &'a str,
    pub created_utc: &'a str,
    pub causal_parent_owner: &'a str,
    pub causal_parent_hash: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoveltyBatchReceipt {
    pub audit_hashes: Vec<Box<str>>,
    pub verdict_hashes: Vec<Box<str>>,
}

impl EurekaLedgerWriter {
    /// Atomically appends a batch of `novelty_audits`, `verdicts`, and `causal_weave_links` rows
    /// inside a single `BEGIN IMMEDIATE ... COMMIT` transaction.
    pub fn record_novelty_batch(
        &self,
        items: &[NoveltyLedgerItem<'_>],
    ) -> Result<NoveltyBatchReceipt, EurekaError> {
        self.with_immediate_tx(|tx| {
            let mut audit_hashes = Vec::with_capacity(items.len());
            let mut verdict_hashes = Vec::with_capacity(items.len());
            for item in items {
                let ah = tx.record_novelty_audit(
                    item.audit_id,
                    item.protocol_id,
                    item.pair_id,
                    item.audit_verdict,
                    item.sources_json,
                    item.created_utc,
                )?;
                let vh = tx.record_verdict_and_weave_in_tx(
                    item.verdict_id,
                    item.protocol_id,
                    item.pair_id,
                    item.scope,
                    item.stored_novelty_verdict,
                    item.q_bh_fdr,
                    item.dossier_sha256,
                    item.created_utc,
                    item.causal_parent_owner,
                    item.causal_parent_hash,
                )?;
                audit_hashes.push(ah);
                verdict_hashes.push(vh);
            }
            Ok(NoveltyBatchReceipt {
                audit_hashes,
                verdict_hashes,
            })
        })
    }
}
