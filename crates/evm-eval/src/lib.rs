//! Offline golden-corpus ABI scoring and regression gates for `evm-atlas`.

pub mod abi;
pub mod corpus;
pub mod flow;
pub mod gate;
pub mod known_errors;
mod parallel;
pub mod score;
pub mod skeleton;
pub mod types;

pub use abi::{
    AbiItem, AbiParam, abi_signature, canonical_abi_type, event_topic0, function_selector,
    keccak256_hex, normalize_abi_mutability,
};
pub use corpus::{
    ContractFile, GoldenContract, GoldenCorpus, Manifest, ManifestEntry, load_corpus,
};
pub use flow::{FlowCounts, FlowReport, Miss, MissKind, TracedCall, TracedContract, score_flow};
pub use gate::{
    Baseline, BaselineMetrics, GateOutcome, Regression, check_regressions, render_markdown_summary,
    run_gate,
};
pub use score::{
    ContractEvalResult, CorpusReport, MutabilityMetrics, Prediction, PrfMetrics, Scores,
    SetMetrics, aggregate_scores, evaluate_contract, evaluate_corpus, prf,
};
