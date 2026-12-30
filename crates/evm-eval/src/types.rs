//! Judges the types that `evm-re` infers for the parameters and the results of functions.
//!
//! The gate over generated contracts lists each error. Real contracts have forms that no generator
//! writes, but too many errors for a list, so `evm-eval types` counts them for a whole catalog.

use crate::abi::{AbiItem, AbiParam, members, words_of};
use evm_re::emit::return_types;
use evm_re::ir::{UNKNOWN_TYPE, parameter_types};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Words of a function whose types an engine infers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Words {
    Parameters,
    Results,
}

impl Words {
    pub const ALL: [Self; 2] = [Self::Parameters, Self::Results];

    fn declared(self, function: &AbiItem) -> &[AbiParam] {
        match self {
            Self::Parameters => &function.inputs,
            Self::Results => &function.outputs,
        }
    }
}

/// How the type that an engine names for a word compares with the declared one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Right,
    /// Nothing about it is wrong, but the engine does not know all of it.
    Unknown,
    Wrong,
}

/// The words of one function, written as [`words_of`] does. Types that no code tells apart are equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionWords {
    pub declared: Vec<String>,
    /// `None` if the engine says nothing about the function.
    pub inferred: Option<Vec<String>>,
}

impl FunctionWords {
    pub fn new(words: Words, function: &AbiItem, inferred: Option<&Vec<String>>) -> Self {
        let inferred = inferred.map(|types| {
            let params = types.iter().map(|name| AbiParam::from_name(name));
            words_of(&params.collect::<Vec<_>>())
        });
        Self {
            declared: words_of(words.declared(function)),
            inferred,
        }
    }

    /// The verdict on each word, or `None` if the engine reports another number of them: then nothing
    /// says which ones belong together.
    pub fn verdicts(&self) -> Option<Vec<Verdict>> {
        // Alone, the unknown type stands for a list of which nothing is known. The emitter takes it like that, too.
        let known = self
            .inferred
            .as_ref()
            .filter(|types| types.as_slice() != [UNKNOWN_TYPE]);
        let Some(inferred) = known else {
            return Some(vec![Verdict::Unknown; self.declared.len()]);
        };
        let judge = |(found, expected): (&String, &String)| match found {
            _ if found == expected => Verdict::Right,
            _ if is_open(found, expected) => Verdict::Unknown,
            _ => Verdict::Wrong,
        };
        let pairs = inferred.iter().zip(&self.declared);
        (inferred.len() == self.declared.len()).then(|| pairs.map(judge).collect())
    }
}

/// The members of a struct as [`words_of`] writes it, and how often each is repeated.
fn runs_of(word: &str) -> Option<Vec<(&str, usize)>> {
    let list = word.strip_prefix('(')?.strip_suffix(')')?;
    let run = |member| {
        let repeated = str::rsplit_once(member, '*');
        let counted = repeated.and_then(|(one, count)| Some((one, count.parse().ok()?)));
        counted.unwrap_or((member, 1))
    };
    Some(members(list).map(run).collect())
}

/// Whether a word is `expected` except for the parts of it that are not known.
fn is_open(found: &str, expected: &str) -> bool {
    if found == UNKNOWN_TYPE || found == expected {
        return true;
    }
    if let (Some(found), Some(expected)) = (found.strip_suffix("[]"), expected.strip_suffix("[]")) {
        return is_open(found, expected);
    }
    let (Some(mut found), Some(mut expected)) = (runs_of(found), runs_of(expected)) else {
        return false;
    };
    loop {
        match (found.pop(), expected.pop()) {
            (None, None) => return true,
            (Some((one, times)), Some((other, others))) if is_open(one, other) => {
                let both = times.min(others);
                found.extend((times > both).then_some((one, times - both)));
                expected.extend((others > both).then_some((other, others - both)));
            }
            _ => return false,
        }
    }
}

/// A contract of a catalog and what its ABI declares.
#[derive(Debug, Clone, Deserialize)]
pub struct DeclaredContract {
    pub codehash: String,
    pub bytecode: String,
    /// `inputs` and `outputs` by selector. A selector does not always follow from the types: libraries
    /// hash the names of structs.
    pub functions: BTreeMap<String, AbiItem>,
}

/// Functions, and words of those with the right number of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TypeCounts {
    /// Functions that have such words in the ABI.
    pub declared: usize,
    /// Those whose words are all known and right.
    pub right: usize,
    /// Functions with a wrong word or a wrong number of words. Of the remaining ones, something is not known.
    pub wrong: usize,
    pub words_right: usize,
    pub words_unknown: usize,
    pub words_wrong: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    UnknownType,
    WrongType,
    /// The words in front are right.
    MissingAtTheEnd,
    WrongNumber,
}

/// A word whose type is not known or wrong, or all words of a function if their number is wrong.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Difference {
    pub selector: String,
    pub words: Words,
    pub problem: Problem,
    pub declared: String,
    pub inferred: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeReport {
    pub codehash: String,
    /// The fingerprint of the engine in this program. The analyses that it makes have the same one.
    pub engine: Option<String>,
    pub parameters: TypeCounts,
    pub results: TypeCounts,
    pub differences: Vec<Difference>,
}

/// Count the types that the engine knows, for the functions that it finds: `selectors` are scored
/// elsewhere. A function without such words counts only if the engine claims some. Fails only on
/// malformed input.
pub fn score_types(contract: &DeclaredContract) -> Result<TypeReport, String> {
    let code = evm_re::decode_hex_bytecode(&contract.bytecode)
        .map_err(|err| format!("{}: {err}", contract.codehash))?;
    let (analysis, _, _) = evm_re::analyze_bytecode(&code);
    let mut report = TypeReport {
        codehash: contract.codehash.clone(),
        engine: analysis.engine.as_ref().map(|e| e.fingerprint.clone()),
        parameters: TypeCounts::default(),
        results: TypeCounts::default(),
        differences: Vec::new(),
    };
    for words in Words::ALL {
        let (inferred, counts) = match words {
            Words::Parameters => (parameter_types(&code, &analysis), &mut report.parameters),
            Words::Results => (return_types(&code, &analysis), &mut report.results),
        };
        for function in &analysis.dispatch.functions {
            let selector = &function.selector;
            if let Some(declared) = contract.functions.get(selector) {
                let found = FunctionWords::new(words, declared, inferred.get(selector));
                let problems = count(&found, counts);
                let differences = problems.into_iter().map(|(problem, declared, inferred)| {
                    let selector = selector.clone();
                    Difference {
                        selector,
                        words,
                        problem,
                        declared,
                        inferred,
                    }
                });
                report.differences.extend(differences);
            }
        }
    }
    Ok(report)
}

/// Add one function to `counts`, and list its problems with what is declared and inferred.
fn count(found: &FunctionWords, counts: &mut TypeCounts) -> Vec<(Problem, String, String)> {
    let declared = &found.declared;
    let inferred = found.inferred.as_deref().unwrap_or_default();
    counts.declared += usize::from(!declared.is_empty());
    let Some(verdicts) = found.verdicts() else {
        counts.wrong += 1;
        let problem = match declared.starts_with(inferred) {
            true => Problem::MissingAtTheEnd,
            false => Problem::WrongNumber,
        };
        return vec![(problem, declared.join(","), inferred.join(","))];
    };
    let of = |verdict| verdicts.iter().filter(|v| **v == verdict).count();
    let (right, wrong) = (of(Verdict::Right), of(Verdict::Wrong));
    counts.words_right += right;
    counts.words_unknown += of(Verdict::Unknown);
    counts.words_wrong += wrong;
    counts.right += usize::from(!declared.is_empty() && right == declared.len());
    counts.wrong += usize::from(wrong > 0);
    let problem = |(place, verdict): (usize, &Verdict)| {
        let problem = match verdict {
            Verdict::Right => return None,
            Verdict::Unknown => Problem::UnknownType,
            Verdict::Wrong => Problem::WrongType,
        };
        let name = inferred.get(place).map_or(UNKNOWN_TYPE, |name| name);
        Some((problem, declared[place].clone(), name.to_string()))
    };
    verdicts.iter().enumerate().filter_map(problem).collect()
}

/// Score one JSON-encoded [`DeclaredContract`] per line on `jobs` threads, ordered by codehash.
pub fn score_lines(input: &str, jobs: usize) -> Result<Vec<TypeReport>, String> {
    crate::parallel::score_lines(input, jobs, score_types, |report| &report.codehash)
}
