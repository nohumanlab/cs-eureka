//! Run Contract (`nohumanlab-run-contract/v1`): wall-clock deadline, cumulative budget cap,
//! no-progress stall detector, and fail-closed static validation.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::fmt;

/// Schema tag every serialized contract must carry.
pub const RUN_CONTRACT_SCHEMA: &str = "nohumanlab-run-contract/v1";
/// Default number of consecutive non-improving iterations before [`ContractVerdict::HaltStall`].
pub const DEFAULT_STALL_WINDOW: u16 = 5;
/// Max samples accepted per evaluation batch.
pub const MAX_LEDGER_ENTRIES: usize = 256;
/// Upper bound on the stall window.
pub const MAX_STALL_WINDOW: u16 = 255;
/// Longest allowed contract horizon (14 days).
pub const MAX_DEADLINE_HORIZON_S: u64 = 14 * 86_400;

const _: () = assert!(
    DEFAULT_STALL_WINDOW >= 1
        && DEFAULT_STALL_WINDOW <= MAX_STALL_WINDOW
        && (MAX_STALL_WINDOW as usize) < MAX_LEDGER_ENTRIES
);

/// Optional cumulative caps; `None` means "not capped on this axis".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct BudgetCapV1 {
    pub usd_micros: Option<u64>,
    pub gpu_s: Option<u64>,
    pub tokens: Option<u64>,
}

/// Cumulative spend so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct SpendV1 {
    pub usd_micros: u64,
    pub gpu_s: u64,
    pub tokens: u64,
}

/// Optimization direction for metric improvement checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum MetricDirection {
    HigherIsBetter,
    LowerIsBetter,
}

/// An iteration "improves" when it beats the running best by at least `min_delta`.
#[derive(Clone, Copy, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct StallRuleV1 {
    pub window: u16,
    pub min_delta: f64,
    pub direction: MetricDirection,
}

impl Default for StallRuleV1 {
    fn default() -> Self {
        Self {
            window: DEFAULT_STALL_WINDOW,
            min_delta: 0.0,
            direction: MetricDirection::HigherIsBetter,
        }
    }
}

/// Action taken when the contract deadline is reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum DeadlineAction {
    /// Stop exploring, keep best-so-far result + receipt, then close.
    #[default]
    Harvest,
    /// Stop immediately and surface human review gate.
    Halt,
}

/// Verifiable finish criterion; the verifier digest is pinned at contract creation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct FinishCriterionV1 {
    pub command: Box<str>,
    pub verifier_sha256_hex: Box<str>,
}

/// Pre-registered execution contract sealed into `eureka.db`.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct RunContractV1 {
    /// Must equal [`RUN_CONTRACT_SCHEMA`].
    pub schema: Box<str>,
    pub created_unix_s: u64,
    pub deadline_unix_s: u64,
    pub budget: BudgetCapV1,
    pub stall: StallRuleV1,
    pub finish: FinishCriterionV1,
    pub on_deadline: DeadlineAction,
}

/// Budget axis identifier for halt verdicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetAxis {
    UsdMicros,
    GpuSeconds,
    Tokens,
}

/// Typed fail-closed reason why a `RunContractV1` failed static validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReason {
    SchemaMismatch,
    DeadlineNotAfterCreation,
    HorizonTooLong,
    StallWindowOutOfRange,
    MinDeltaInvalid,
    EmptyFinishCommand,
    VerifierDigestMalformed,
    ClockBeforeCreation,
    VerifierTampered,
    NonFiniteMetric,
    LedgerOverflow,
}

/// Contract evaluation verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractVerdict {
    Continue,
    Finished,
    Harvest,
    HaltDeadline,
    HaltBudget(BudgetAxis),
    HaltStall { since_best: u16 },
    HaltInvalid(InvalidReason),
}

impl ContractVerdict {
    /// Every verdict except `Continue` ends the loop.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Continue)
    }
}

impl fmt::Display for ContractVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue => f.write_str("continue"),
            Self::Finished => f.write_str("finished"),
            Self::Harvest => f.write_str("harvest"),
            Self::HaltDeadline => f.write_str("halt_deadline"),
            Self::HaltBudget(a) => write!(f, "halt_budget:{a:?}"),
            Self::HaltStall { since_best } => write!(f, "halt_stall:{since_best}"),
            Self::HaltInvalid(r) => write!(f, "halt_invalid:{r:?}"),
        }
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Static contract validation (independent of time and progress).
pub fn validate(c: &RunContractV1) -> Result<(), InvalidReason> {
    if &*c.schema != RUN_CONTRACT_SCHEMA {
        return Err(InvalidReason::SchemaMismatch);
    }
    if c.deadline_unix_s <= c.created_unix_s {
        return Err(InvalidReason::DeadlineNotAfterCreation);
    }
    if c.deadline_unix_s - c.created_unix_s > MAX_DEADLINE_HORIZON_S {
        return Err(InvalidReason::HorizonTooLong);
    }
    if c.stall.window == 0 || c.stall.window > MAX_STALL_WINDOW {
        return Err(InvalidReason::StallWindowOutOfRange);
    }
    if !c.stall.min_delta.is_finite() || c.stall.min_delta < 0.0 {
        return Err(InvalidReason::MinDeltaInvalid);
    }
    if c.finish.command.trim().is_empty() {
        return Err(InvalidReason::EmptyFinishCommand);
    }
    if !is_sha256_hex(&c.finish.verifier_sha256_hex) {
        return Err(InvalidReason::VerifierDigestMalformed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_contract_fail_closed() {
        let mut c = RunContractV1 {
            schema: RUN_CONTRACT_SCHEMA.into(),
            created_unix_s: 100,
            deadline_unix_s: 200,
            budget: BudgetCapV1::default(),
            stall: StallRuleV1::default(),
            finish: FinishCriterionV1 {
                command: "cargo test".into(),
                verifier_sha256_hex: "a".repeat(64).into_boxed_str(),
            },
            on_deadline: DeadlineAction::Harvest,
        };
        assert!(validate(&c).is_ok());
        c.deadline_unix_s = 100;
        assert_eq!(validate(&c), Err(InvalidReason::DeadlineNotAfterCreation));
    }
}
