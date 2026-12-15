//! Scoring of `evm-re` predictions against expected ABI ground truth.
//!
//! Formulas match `py/evm_atlas/eval_loop.py`: selector and event precision/recall/F1 over
//! set intersections, plus mutability accuracy over true-positive selectors only.
//! Empty ground truth and empty predictions score 1.0 for precision/recall; empty mutability
//! denominators score 0.0 accuracy.

use crate::abi::{AbiItem, abi_signature, keccak256_hex, normalize_abi_mutability};
use crate::corpus::GoldenCorpus;
use evm_re::ContractAnalysis;
use evm_re::selector::Mutability;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SCORE_DECIMALS: f64 = 10_000.0;

/// Round a metric to 4 decimal places, matching the display/baseline precision of the Python
/// evaluation loop.
pub fn round4(value: f64) -> f64 {
    (value * SCORE_DECIMALS).round() / SCORE_DECIMALS
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrfMetrics {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetMetrics {
    pub tp: usize,
    pub pred: usize,
    pub gt: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutabilityMetrics {
    pub exact: usize,
    pub checked: usize,
    pub accuracy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scores {
    pub contracts_evaluated: usize,
    pub selectors: SetMetrics,
    pub events: SetMetrics,
    pub mutability: MutabilityMetrics,
}

impl Scores {
    pub fn selector_f1(&self) -> f64 {
        self.selectors.f1
    }

    pub fn event_f1(&self) -> f64 {
        self.events.f1
    }

    pub fn mutability_accuracy(&self) -> f64 {
        self.mutability.accuracy
    }
}

/// Precision/recall/F1 formula from `eval_loop.py`.
pub fn prf(tp: usize, pred: usize, gt: usize) -> PrfMetrics {
    let precision = if pred > 0 {
        tp as f64 / pred as f64
    } else {
        1.0
    };
    let recall = if gt > 0 { tp as f64 / gt as f64 } else { 1.0 };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };
    PrfMetrics {
        precision: round4(precision),
        recall: round4(recall),
        f1: round4(f1),
    }
}

/// Predicted dispatch surface extracted from an `evm-re` analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prediction {
    pub functions: BTreeMap<String, String>,
    pub events: BTreeSet<String>,
}

impl Prediction {
    pub fn from_analysis(analysis: &ContractAnalysis) -> Self {
        let functions = analysis
            .dispatch
            .functions
            .iter()
            .map(|f| {
                (
                    f.selector.to_ascii_lowercase(),
                    mutability_label(f.mutability).to_string(),
                )
            })
            .collect();
        let events = analysis
            .dispatch
            .events
            .iter()
            .map(|e| e.topic0.to_ascii_lowercase())
            .collect();
        Self { functions, events }
    }
}

pub fn mutability_label(mutability: Mutability) -> &'static str {
    match mutability {
        Mutability::Pure => "pure",
        Mutability::View => "view",
        Mutability::Nonpayable => "nonpayable",
        Mutability::Payable => "payable",
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContractEvalResult {
    pub codehash: String,
    pub contract_name: String,
    pub compiler_version: String,
    pub gt_selectors: usize,
    pub pred_selectors: usize,
    pub tp_selectors: usize,
    pub missed_selectors: Vec<String>,
    pub extra_selectors: Vec<String>,
    pub gt_events: usize,
    pub pred_events: usize,
    pub tp_events: usize,
    pub missed_events: Vec<String>,
    pub extra_events: Vec<String>,
    pub mut_checked: usize,
    pub mut_exact: usize,
    pub mutability_mismatches: Vec<String>,
}

/// Score one contract's expected ABI against an `evm-re` analysis.
pub fn evaluate_contract(
    expected_abi: &[AbiItem],
    analysis: &ContractAnalysis,
    contract_name: &str,
    compiler_version: &str,
) -> ContractEvalResult {
    let mut gt_fn_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut gt_ev_map: BTreeMap<String, String> = BTreeMap::new();

    for item in expected_abi {
        match item.item_type.as_str() {
            "function" => {
                let sig = abi_signature(item);
                let selector = keccak256_hex(&sig)[..10].to_string();
                gt_fn_map.insert(selector, (sig, normalize_abi_mutability(item)));
            }
            "event" if item.anonymous != Some(true) => {
                let sig = abi_signature(item);
                let topic0 = keccak256_hex(&sig);
                gt_ev_map.insert(topic0, sig);
            }
            _ => {}
        }
    }

    let prediction = Prediction::from_analysis(analysis);
    let pred_fn_map = &prediction.functions;
    let pred_ev_set = &prediction.events;

    let gt_s_set: BTreeSet<String> = gt_fn_map.keys().cloned().collect();
    let pred_s_set: BTreeSet<String> = pred_fn_map.keys().cloned().collect();
    let tp_s: BTreeSet<&String> = gt_s_set.intersection(&pred_s_set).collect();

    let gt_e_set: BTreeSet<String> = gt_ev_map.keys().cloned().collect();
    let tp_e: BTreeSet<&String> = gt_e_set.intersection(pred_ev_set).collect();

    let mut mut_exact = 0usize;
    let mut mutability_mismatches = Vec::new();
    for sel in &tp_s {
        let Some((_, gt_mut)) = gt_fn_map.get(*sel) else {
            continue;
        };
        let pred_mut = pred_fn_map
            .get(*sel)
            .map(String::as_str)
            .unwrap_or("unknown");
        if pred_mut == gt_mut {
            mut_exact += 1;
        } else {
            mutability_mismatches.push(format!("{sel}: predicted {pred_mut}, expected {gt_mut}"));
        }
    }

    let missed_selectors = gt_s_set
        .difference(&pred_s_set)
        .map(|sel| match gt_fn_map.get(sel) {
            Some((sig, _)) => format!("{sel} ({sig})"),
            None => sel.clone(),
        })
        .collect();
    let extra_selectors = pred_s_set.difference(&gt_s_set).cloned().collect();
    let missed_events = gt_e_set
        .difference(pred_ev_set)
        .map(|topic| match gt_ev_map.get(topic) {
            Some(sig) => format!("{topic} ({sig})"),
            None => topic.clone(),
        })
        .collect();
    let extra_events = pred_ev_set.difference(&gt_e_set).cloned().collect();

    ContractEvalResult {
        codehash: analysis.codehash.to_ascii_lowercase(),
        contract_name: contract_name.to_string(),
        compiler_version: compiler_version.to_string(),
        gt_selectors: gt_s_set.len(),
        pred_selectors: pred_s_set.len(),
        tp_selectors: tp_s.len(),
        missed_selectors,
        extra_selectors,
        gt_events: gt_e_set.len(),
        pred_events: pred_ev_set.len(),
        tp_events: tp_e.len(),
        missed_events,
        extra_events,
        mut_checked: tp_s.len(),
        mut_exact,
        mutability_mismatches,
    }
}

/// Aggregate per-contract results into corpus-level scores.
pub fn aggregate_scores(results: &[ContractEvalResult]) -> Scores {
    let mut tp_selectors = 0usize;
    let mut pred_selectors = 0usize;
    let mut gt_selectors = 0usize;
    let mut tp_events = 0usize;
    let mut pred_events = 0usize;
    let mut gt_events = 0usize;
    let mut mut_exact = 0usize;
    let mut mut_checked = 0usize;

    for result in results {
        tp_selectors += result.tp_selectors;
        pred_selectors += result.pred_selectors;
        gt_selectors += result.gt_selectors;
        tp_events += result.tp_events;
        pred_events += result.pred_events;
        gt_events += result.gt_events;
        mut_exact += result.mut_exact;
        mut_checked += result.mut_checked;
    }

    let s = prf(tp_selectors, pred_selectors, gt_selectors);
    let e = prf(tp_events, pred_events, gt_events);
    let accuracy = if mut_checked > 0 {
        round4(mut_exact as f64 / mut_checked as f64)
    } else {
        0.0
    };

    Scores {
        contracts_evaluated: results.len(),
        selectors: SetMetrics {
            tp: tp_selectors,
            pred: pred_selectors,
            gt: gt_selectors,
            precision: s.precision,
            recall: s.recall,
            f1: s.f1,
        },
        events: SetMetrics {
            tp: tp_events,
            pred: pred_events,
            gt: gt_events,
            precision: e.precision,
            recall: e.recall,
            f1: e.f1,
        },
        mutability: MutabilityMetrics {
            exact: mut_exact,
            checked: mut_checked,
            accuracy,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusReport {
    pub scores: Scores,
    pub per_contract: Vec<ContractEvalResult>,
}

/// Analyze every contract in a loaded golden corpus with `evm-re` and score it against the
/// expected ABI ground truth.
pub fn evaluate_corpus(corpus: &GoldenCorpus) -> CorpusReport {
    let per_contract = corpus
        .contracts
        .iter()
        .map(|contract| {
            let (analysis, _, _) = evm_re::analyze_bytecode(&contract.bytecode);
            evaluate_contract(
                &contract.abi,
                &analysis,
                &contract.entry.name,
                &contract.entry.compiler_version,
            )
        })
        .collect::<Vec<_>>();
    let scores = aggregate_scores(&per_contract);
    CorpusReport {
        scores,
        per_contract,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{AbiItem, AbiParam};
    use evm_re::selector::{DispatchAnalysis, EventTopic, FunctionEntry};

    fn param(ty: &str) -> AbiParam {
        AbiParam {
            abi_type: ty.to_string(),
            components: Vec::new(),
        }
    }

    fn fn_item(name: &str, inputs: Vec<AbiParam>, mutability: &str) -> AbiItem {
        AbiItem {
            item_type: "function".to_string(),
            name: name.to_string(),
            inputs,
            state_mutability: Some(mutability.to_string()),
            ..AbiItem::default()
        }
    }

    fn ev_item(name: &str, inputs: Vec<AbiParam>) -> AbiItem {
        AbiItem {
            item_type: "event".to_string(),
            name: name.to_string(),
            inputs,
            ..AbiItem::default()
        }
    }

    fn analysis_with(functions: Vec<(&str, Mutability)>, events: Vec<&str>) -> ContractAnalysis {
        let dispatch = DispatchAnalysis {
            functions: functions
                .into_iter()
                .map(|(sel, mutability)| FunctionEntry {
                    selector: sel.to_string(),
                    entry_pc: 0,
                    mutability,
                    has_nonpayable_guard: true,
                    reachable_blocks: 1,
                    has_dynamic_jumps: false,
                })
                .collect(),
            events: events
                .into_iter()
                .map(|topic| EventTopic {
                    topic0: topic.to_string(),
                    log_arity: 1,
                    pc: 0,
                })
                .collect(),
            has_fallback_or_receive: false,
            dispatcher_blocks: Vec::new(),
            resolved_dynamic_jump_blocks: 0,
            cfa_states_explored: 0,
        };
        let json = serde_json::json!({
            "codehash": "0x0000000000000000000000000000000000000000000000000000000000000001",
            "raw_len": 1,
            "exec_len": 1,
            "instruction_count": 0,
            "block_count": 0,
            "valid_jumpdest_count": 0,
            "dynamic_jump_block_count": 0,
            "metadata": null,
            "proxy": {
                "kind": "none",
                "static_target": null,
                "slots_to_probe": [],
                "has_delegatecall": false
            },
            "dispatch": dispatch,
            "symbolic": {
                "storage_slots": [],
                "calldata_offsets": [],
                "external_call_count": 0,
                "staticcall_count": 0,
                "delegatecall_count": 0,
                "create_count": 0,
                "selfdestruct_count": 0
            }
        });
        serde_json::from_value(json).expect("construct ContractAnalysis")
    }

    #[test]
    fn empty_sets_score_one_and_empty_mutability_zero() {
        let metrics = prf(0, 0, 0);
        assert_eq!(metrics.precision, 1.0);
        assert_eq!(metrics.recall, 1.0);
        assert_eq!(metrics.f1, 1.0);

        let scores = aggregate_scores(&[]);
        assert_eq!(scores.selectors.f1, 1.0);
        assert_eq!(scores.events.f1, 1.0);
        assert_eq!(scores.mutability.accuracy, 0.0);
    }

    #[test]
    fn prf_matches_reference_formula() {
        let metrics = prf(3, 4, 6);
        assert_eq!(metrics.precision, 0.75);
        assert_eq!(metrics.recall, 0.5);
        assert_eq!(metrics.f1, 0.6);

        let zero = prf(0, 1, 1);
        assert_eq!(zero.precision, 0.0);
        assert_eq!(zero.recall, 0.0);
        assert_eq!(zero.f1, 0.0);
    }

    #[test]
    fn scores_intersections_and_mutability_mismatch() {
        let abi = vec![
            fn_item(
                "transfer",
                vec![param("address"), param("uint256")],
                "nonpayable",
            ),
            fn_item("totalSupply", vec![], "view"),
            ev_item(
                "Transfer",
                vec![param("address"), param("address"), param("uint256")],
            ),
            ev_item(
                "Approval",
                vec![param("address"), param("address"), param("uint256")],
            ),
        ];
        let transfer_sel = "0xa9059cbb";
        let total_supply_sel = "0x18160ddd";
        let transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
        let approval_topic = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
        let extra_sel = "0xdeadbeef";
        let extra_topic = "0x1111111111111111111111111111111111111111111111111111111111111111";

        let analysis = analysis_with(
            vec![
                (transfer_sel, Mutability::View), // wrong mutability
                (total_supply_sel, Mutability::View),
                (extra_sel, Mutability::Pure),
            ],
            vec![transfer_topic, extra_topic],
        );
        let result = evaluate_contract(&abi, &analysis, "Token", "0.8.24");
        assert_eq!(result.gt_selectors, 2);
        assert_eq!(result.pred_selectors, 3);
        assert_eq!(result.tp_selectors, 2);
        assert_eq!(result.mut_checked, 2);
        assert_eq!(result.mut_exact, 1);
        assert_eq!(result.missed_selectors.len(), 0);
        assert_eq!(result.extra_selectors, vec![extra_sel.to_string()]);
        assert_eq!(result.gt_events, 2);
        assert_eq!(result.pred_events, 2);
        assert_eq!(result.tp_events, 1);
        assert_eq!(result.missed_events.len(), 1);
        assert_eq!(result.extra_events, vec![extra_topic.to_string()]);
        assert_eq!(result.mutability_mismatches.len(), 1);

        let scores = aggregate_scores(&[result]);
        assert_eq!(scores.contracts_evaluated, 1);
        assert_eq!(scores.selectors.precision, round4(2.0 / 3.0));
        assert_eq!(scores.selectors.recall, 1.0);
        assert_eq!(scores.events.recall, 0.5);
        assert_eq!(scores.mutability.accuracy, 0.5);
        // Sanity: approval topic matches test constant.
        assert_eq!(
            keccak256_hex("Approval(address,address,uint256)"),
            approval_topic
        );
    }
}
