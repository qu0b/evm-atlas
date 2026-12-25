//! Scoring of `evm-re` predictions against expected ABI ground truth.
//!
//! Formulas match `py/evm_atlas/eval_loop.py`: selector and event precision/recall/F1 over
//! set intersections, custom errors likewise, plus mutability accuracy over true-positive selectors only.
//! Empty ground truth and empty predictions score 1.0 for precision/recall; empty mutability
//! denominators score 0.0 accuracy.

use crate::abi::{AbiItem, abi_signature, keccak256_hex, normalize_abi_mutability};
use crate::corpus::GoldenCorpus;
use evm_re::ContractAnalysis;
use evm_re::selector::Mutability;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SCORE_DECIMALS: f64 = 10_000.0;

/// `Error(string)` and `Panic(uint256)` are built in and never listed in an ABI.
const BUILTIN_ERRORS: [&str; 2] = ["0x08c379a0", "0x4e487b71"];

/// Round a metric to 4 decimal places, matching Python's round-half-to-even behavior and the
/// display/baseline precision of the Python evaluation loop.
pub fn round4(value: f64) -> f64 {
    if !value.is_finite() {
        return value;
    }
    let scaled = value * SCORE_DECIMALS;
    let floor = scaled.floor();
    let fraction = scaled - floor;
    let rounded = if fraction > 0.5 || (fraction == 0.5 && floor % 2.0 != 0.0) {
        floor + 1.0
    } else {
        floor
    };
    rounded / SCORE_DECIMALS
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
    pub errors: SetMetrics,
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
    /// Custom-error selectors, without the built-in `Error(string)` and `Panic(uint256)`.
    pub errors: BTreeSet<String>,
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
        let errors = analysis
            .symbolic
            .revert_selectors
            .iter()
            .map(|selector| selector.to_ascii_lowercase())
            .filter(|selector| !BUILTIN_ERRORS.contains(&selector.as_str()))
            .collect();
        Self {
            functions,
            events,
            errors,
        }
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
    pub gt_errors: usize,
    pub pred_errors: usize,
    pub tp_errors: usize,
    pub missed_errors: Vec<String>,
    pub extra_errors: Vec<String>,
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
    let mut gt_err_map: BTreeMap<String, String> = BTreeMap::new();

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
            "error" => {
                let sig = abi_signature(item);
                gt_err_map.insert(keccak256_hex(&sig)[..10].to_string(), sig);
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
    let gt_err_set: BTreeSet<String> = gt_err_map.keys().cloned().collect();
    let pred_err_set = &prediction.errors;
    let missed_errors = gt_err_map
        .iter()
        .filter(|(selector, _)| !pred_err_set.contains(*selector))
        .map(|(selector, sig)| format!("{selector} ({sig})"))
        .collect();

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
        gt_errors: gt_err_set.len(),
        pred_errors: pred_err_set.len(),
        tp_errors: gt_err_set.intersection(pred_err_set).count(),
        missed_errors,
        extra_errors: pred_err_set.difference(&gt_err_set).cloned().collect(),
        mut_checked: tp_s.len(),
        mut_exact,
        mutability_mismatches,
    }
}

fn set_metrics(tp: usize, pred: usize, gt: usize) -> SetMetrics {
    let PrfMetrics {
        precision,
        recall,
        f1,
    } = prf(tp, pred, gt);
    SetMetrics {
        tp,
        pred,
        gt,
        precision,
        recall,
        f1,
    }
}

/// Aggregate per-contract results into corpus-level scores.
pub fn aggregate_scores(results: &[ContractEvalResult]) -> Scores {
    let sum = |count: fn(&ContractEvalResult) -> usize| results.iter().map(count).sum::<usize>();
    let exact = sum(|r| r.mut_exact);
    let checked = sum(|r| r.mut_checked);
    let accuracy = if checked > 0 {
        round4(exact as f64 / checked as f64)
    } else {
        0.0
    };

    Scores {
        contracts_evaluated: results.len(),
        selectors: set_metrics(
            sum(|r| r.tp_selectors),
            sum(|r| r.pred_selectors),
            sum(|r| r.gt_selectors),
        ),
        events: set_metrics(
            sum(|r| r.tp_events),
            sum(|r| r.pred_events),
            sum(|r| r.gt_events),
        ),
        errors: set_metrics(
            sum(|r| r.tp_errors),
            sum(|r| r.pred_errors),
            sum(|r| r.gt_errors),
        ),
        mutability: MutabilityMetrics {
            exact,
            checked,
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
    fn round4_matches_python_half_even_ties() {
        assert_eq!(round4(1.0 / 32.0), 0.0312);
        assert_eq!(round4(3.0 / 32.0), 0.0938);
        assert_eq!(round4(52.0 / 69.0), 0.7536);
        assert!(round4(f64::NAN).is_nan());
        assert!(round4(f64::INFINITY).is_infinite());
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

    #[test]
    fn anonymous_events_are_excluded_from_ground_truth() {
        let mut anonymous = ev_item("Shh", vec![param("uint256")]);
        anonymous.anonymous = Some(true);
        let visible = ev_item("Visible", vec![param("uint256")]);
        let mut explicit_non_anonymous = ev_item("NotAnon", vec![param("address")]);
        explicit_non_anonymous.anonymous = Some(false);

        let anonymous_topic = keccak256_hex("Shh(uint256)");
        let visible_topic = keccak256_hex("Visible(uint256)");
        let non_anon_topic = keccak256_hex("NotAnon(address)");
        let analysis = analysis_with(
            vec![],
            vec![
                anonymous_topic.as_str(),
                visible_topic.as_str(),
                non_anon_topic.as_str(),
                "0x1111111111111111111111111111111111111111111111111111111111111111",
            ],
        );
        let result = evaluate_contract(
            &[anonymous, visible, explicit_non_anonymous],
            &analysis,
            "Events",
            "0.8.24",
        );
        assert_eq!(result.gt_events, 2);
        assert_eq!(result.pred_events, 4);
        assert_eq!(result.tp_events, 2);
        assert_eq!(result.missed_events.len(), 0);
        assert_eq!(result.extra_events.len(), 2);
        assert!(result.extra_events.contains(&anonymous_topic.to_string()));

        let scores = aggregate_scores(&[result]);
        assert_eq!(scores.events.precision, 0.5);
        assert_eq!(scores.events.recall, 1.0);
    }

    #[test]
    fn custom_errors_are_scored_without_builtins() {
        let error = |name: &str, inputs: Vec<AbiParam>| AbiItem {
            item_type: "error".to_string(),
            name: name.to_string(),
            inputs,
            ..AbiItem::default()
        };
        let abi = [
            error("Paused", vec![]),
            error("NotOwner", vec![param("address")]),
        ];
        let mut analysis = analysis_with(vec![], vec![]);
        analysis.symbolic.revert_selectors =
            ["0x9E87FAC8", "0x08c379a0", "0x4e487b71", "0xdeadbeef"]
                .map(String::from)
                .to_vec();

        let result = evaluate_contract(&abi, &analysis, "Errors", "0.8.28");
        assert_eq!(result.missed_errors, ["0x245aecd3 (NotOwner(address))"]);
        assert_eq!(result.extra_errors, ["0xdeadbeef"]);
        let errors = aggregate_scores(&[result]).errors;
        assert_eq!((errors.tp, errors.pred, errors.gt), (1, 2, 2));
        assert_eq!(
            (errors.precision, errors.recall, errors.f1),
            (0.5, 0.5, 0.5)
        );
    }

    #[test]
    fn empty_ground_truth_and_empty_predictions_are_finite() {
        let empty_abi: Vec<AbiItem> = vec![];
        let empty_analysis = analysis_with(vec![], vec![]);
        let result = evaluate_contract(&empty_abi, &empty_analysis, "Empty", "0.8.24");
        assert_eq!(result.gt_selectors, 0);
        assert_eq!(result.pred_selectors, 0);
        assert_eq!(result.gt_events, 0);
        assert_eq!(result.mut_checked, 0);
        let scores = aggregate_scores(&[result]);
        assert_eq!(scores.selectors.f1, 1.0);
        assert_eq!(scores.events.f1, 1.0);
        assert_eq!(scores.mutability.accuracy, 0.0);

        let nonzero_analysis = analysis_with(
            vec![("0xdeadbeef", Mutability::Payable)],
            vec!["0x2222222222222222222222222222222222222222222222222222222222222222"],
        );
        let scores = aggregate_scores(&[evaluate_contract(
            &empty_abi,
            &nonzero_analysis,
            "Empty",
            "0.8.24",
        )]);
        assert_eq!(scores.selectors.precision, 0.0);
        assert_eq!(scores.selectors.recall, 1.0);
        assert_eq!(scores.selectors.f1, 0.0);
        assert_eq!(scores.events.precision, 0.0);
        assert_eq!(scores.events.recall, 1.0);
        assert_eq!(scores.mutability.accuracy, 0.0);
        for metric in [
            scores.selectors.precision,
            scores.selectors.recall,
            scores.selectors.f1,
            scores.events.precision,
            scores.events.recall,
            scores.events.f1,
            scores.mutability.accuracy,
        ] {
            assert!(metric.is_finite());
        }

        let abi = vec![fn_item("alpha", vec![], "view")];
        let scores =
            aggregate_scores(&[evaluate_contract(&abi, &empty_analysis, "Missed", "0.8.24")]);
        assert_eq!(scores.selectors.precision, 1.0);
        assert_eq!(scores.selectors.recall, 0.0);
        assert_eq!(scores.selectors.f1, 0.0);
        assert_eq!(scores.mutability.accuracy, 0.0);
    }

    #[test]
    fn prf_is_finite_at_all_zero_boundaries() {
        for (tp, pred, gt) in [
            (0, 0, 0),
            (0, 0, 5),
            (0, 5, 0),
            (0, 5, 5),
            (5, 5, 5),
            (1, 3, 3),
        ] {
            let metrics = prf(tp, pred, gt);
            assert!(metrics.precision.is_finite(), "{tp},{pred},{gt}");
            assert!(metrics.recall.is_finite(), "{tp},{pred},{gt}");
            assert!(metrics.f1.is_finite(), "{tp},{pred},{gt}");
        }
        assert_eq!(prf(0, 0, 5).precision, 1.0);
        assert_eq!(prf(0, 0, 5).recall, 0.0);
        assert_eq!(prf(0, 0, 5).f1, 0.0);
        assert_eq!(prf(0, 5, 0).precision, 0.0);
        assert_eq!(prf(0, 5, 0).recall, 1.0);
        assert_eq!(prf(0, 5, 0).f1, 0.0);
    }

    #[test]
    fn per_contract_findings_are_sorted_deterministically() {
        let abi = vec![
            fn_item("zeta", vec![], "view"),
            fn_item("alpha", vec![], "view"),
            fn_item("mid", vec![param("uint256")], "nonpayable"),
            ev_item("ZEvent", vec![param("uint256")]),
            ev_item("AEvent", vec![param("uint256")]),
        ];
        let analysis = analysis_with(
            vec![
                ("0xffffffff", Mutability::Pure),
                ("0x00000001", Mutability::Payable),
                ("0x00000002", Mutability::View),
            ],
            vec![
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
        );
        let first = evaluate_contract(&abi, &analysis, "Sorted", "0.8.24");
        let second = evaluate_contract(&abi, &analysis, "Sorted", "0.8.24");
        assert_eq!(first, second);

        let sorted = |values: &[String]| {
            let mut copy = values.to_vec();
            copy.sort();
            copy == values
        };
        assert!(sorted(&first.missed_selectors));
        assert!(sorted(&first.extra_selectors));
        assert!(sorted(&first.missed_events));
        assert!(sorted(&first.extra_events));
        assert!(sorted(&first.mutability_mismatches));
    }
}
