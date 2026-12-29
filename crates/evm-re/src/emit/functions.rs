use super::abicoder::{AbiCoder, V2_MAX_SLOTS};
use super::bodies::{ARGUMENT, Bodies, RESULT};
use super::returns::UNKNOWN;
use super::standards;
use super::structs::StructRegistry;
use super::types::AbiType;
use super::{
    ParsedSig, Shown, SigKind, parse_signature, sanitize_block_comment, selector_identifier,
};
use crate::ContractAnalysis;
use crate::ir::UNKNOWN_TYPE;
use crate::selector::dispatcher::UnmatchedCalls;
use crate::selector::{FunctionEntry, Mutability};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::ops::Deref;

fn mutability_keyword(mutability: Mutability) -> &'static str {
    match mutability {
        Mutability::Pure => " pure",
        Mutability::View => " view",
        Mutability::Payable => " payable",
        Mutability::Nonpayable => "",
    }
}

fn mutability_label(mutability: Mutability) -> &'static str {
    match mutability {
        Mutability::Pure => "pure",
        Mutability::View => "view",
        Mutability::Payable => "payable",
        Mutability::Nonpayable => "nonpayable",
    }
}

fn mutability_rank(mutability: Mutability) -> u8 {
    match mutability {
        Mutability::Pure => 0,
        Mutability::View => 1,
        Mutability::Nonpayable => 2,
        Mutability::Payable => 3,
    }
}

pub(crate) struct FunctionDecl<'a> {
    func: &'a FunctionEntry,
    /// Resolved name or `unresolved_<selector>`.
    pub(crate) name: String,
    /// The resolved signature, or the name with the parameters that the code shows.
    pub(crate) sig: Option<ParsedSig>,
    /// Other candidate signatures, for the trailing comment.
    alts: Vec<String>,
    /// Whether the signature is a known one, whose hash is the selector.
    is_named: bool,
    /// The parameter types that the code shows, if no signature is known. Then `sig` has them, unless one of them
    /// is unknown or they cannot be declared.
    inferred: Vec<String>,
}

impl FunctionDecl<'_> {
    /// Whether the code shows something about the parameters. A single unknown type is also what
    /// [`parameter_types`](crate::ir::parameter_types) says if it could not find out anything.
    fn shows_parameters(&self) -> bool {
        !self.inferred.is_empty() && self.inferred != [UNKNOWN_TYPE]
    }
}

/// The declaration of a function without a known name, from the parameter types that the code shows.
fn unnamed_signature(name: &str, types: &[String]) -> Option<ParsedSig> {
    if types.iter().any(|ty| ty.contains(UNKNOWN_TYPE)) {
        return None;
    }
    let mut list = types.join(",");
    if types.len() > V2_MAX_SLOTS {
        // A struct without references is encoded like its members, and takes one slot.
        list = format!("({list})");
    }
    let sig = parse_signature(&format!("{name}({list})"), SigKind::Function)?;
    let is_static = |ty: &String| !ty.ends_with(']') && !ty.starts_with('(') && ty != "bytes";
    (types.len() <= V2_MAX_SLOTS || types.iter().all(is_static)).then_some(sig)
}

/// Pick a declaration for each recovered selector, in deterministic output order. `parameters` holds what
/// [`parameter_types`](crate::ir::parameter_types) found, and is only read for functions without a known signature.
pub(crate) fn plan<'a>(
    analysis: &'a ContractAnalysis,
    fn_names: &BTreeMap<String, Vec<String>>,
    parameters: impl Deref<Target = BTreeMap<String, Vec<String>>>,
    contract_name: &str,
) -> Vec<FunctionDecl<'a>> {
    let mut rows: Vec<(&FunctionEntry, Vec<ParsedSig>)> = analysis
        .dispatch
        .functions
        .iter()
        .map(|func| {
            let candidates = fn_names
                .get(&func.selector)
                .map(|cands| {
                    cands
                        .iter()
                        .filter_map(|raw| parse_signature(raw, SigKind::Function))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            (func, candidates)
        })
        .collect();
    rows.sort_by(|(a, a_sigs), (b, b_sigs)| {
        let a_key = a_sigs
            .first()
            .map(|sig| sig.canonical.as_str())
            .unwrap_or(a.selector.as_str());
        let b_key = b_sigs
            .first()
            .map(|sig| sig.canonical.as_str())
            .unwrap_or(b.selector.as_str());
        a_key
            .cmp(b_key)
            .then_with(|| a.selector.cmp(&b.selector))
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
            .then_with(|| mutability_rank(a.mutability).cmp(&mutability_rank(b.mutability)))
            .then_with(|| a.reachable_blocks.cmp(&b.reachable_blocks))
            .then_with(|| a.has_dynamic_jumps.cmp(&b.has_dynamic_jumps))
            .then_with(|| a.has_nonpayable_guard.cmp(&b.has_nonpayable_guard))
    });

    let mut used: BTreeSet<String> = BTreeSet::new();
    rows.into_iter()
        .map(|(func, candidates)| {
            let chosen = candidates
                .iter()
                .find(|sig| !used.contains(&sig.canonical) && sig.name != contract_name);
            if let Some(sig) = chosen {
                used.insert(sig.canonical.clone());
                let mut alts: Vec<String> = Vec::new();
                for alt in &candidates {
                    let declaration = alt.inline_declaration();
                    if alt.canonical != sig.canonical && !alts.contains(&declaration) {
                        alts.push(declaration);
                    }
                    if alts.len() >= 3 {
                        break;
                    }
                }
                return FunctionDecl {
                    func,
                    name: sig.name.clone(),
                    sig: Some(sig.clone()),
                    alts,
                    is_named: true,
                    inferred: Vec::new(),
                };
            }
            let base = format!("unresolved_{}", selector_identifier(&func.selector));
            let mut name = base.clone();
            let mut counter = 2usize;
            while !used.insert(format!("{name}()")) {
                name = format!("{base}_{counter}");
                counter += 1;
            }
            let inferred = parameters.get(&func.selector).cloned().unwrap_or_default();
            FunctionDecl {
                func,
                sig: unnamed_signature(&name, &inferred),
                name,
                alts: Vec::new(),
                is_named: false,
                inferred,
            }
        })
        .collect()
}

/// What a standard says about the results of a function with a known name, if the code leaves a type open.
fn standard_of(
    row: &FunctionDecl,
    shown: &Shown,
) -> Option<(&'static str, &'static [&'static str])> {
    let sig = row
        .sig
        .as_ref()
        .filter(|_| row.is_named && shown.has_code)?;
    let (returns, selector) = (&shown.returns, &row.func.selector);
    if returns.contradictory.contains(selector) {
        return None;
    }
    let types = returns.types.get(selector).map(Vec::as_slice);
    let constants = returns
        .constants
        .get(selector)
        .map_or(&[][..], Vec::as_slice);
    standards::completed(&sig.canonical, types, constants, shown.is_vyper)
}

pub(crate) fn write_functions(
    out: &mut String,
    rows: &[FunctionDecl],
    shown: &Shown,
    coder: AbiCoder,
    structs: &mut StructRegistry,
    mut bodies: Option<Bodies>,
) {
    let returns = &shown.returns.types;
    if !rows.is_empty() {
        let _ = writeln!(out, "    // --- Recovered External Functions ---");
    }
    if rows.iter().any(FunctionDecl::shows_parameters) {
        let _ = writeln!(
            out,
            "    // Return types, and the parameters of functions without a known name, are read from the code, where some
    // look the same: `uint256` can be `int256` or `bytes32`, `address` can be `uint160`, `bytes` can be `string`, an
    // enum is a `uint8`, and a struct without arrays or texts is a list of its members. `params=` and `returns=` list
    // types that are not all known or cannot be declared."
        );
    } else if returns.values().any(|types| !types.is_empty()) {
        let _ = writeln!(
            out,
            "    // Return types are read from the code, where some look the same: `uint256` can be `int256` or
    // `bytes32`, `address` can be `uint160`, `string` can be `bytes`, and an enum is a `uint8`."
        );
    }
    if rows.iter().any(|row| standard_of(row, shown).is_some()) {
        let _ = writeln!(
            out,
            "    // `returns=ERC-..`: the code does not show the types, and that standard says what a function with this name returns."
        );
    }
    if bodies.is_some() && !rows.is_empty() {
        let _ = writeln!(
            out,
            "    // A body is only written if it does what the code does for all arguments that are encoded as the ABI says, and
    // in every state in which texts are stored as Solidity stores them. An empty one was not recovered. Old code also
    // takes arguments with bits that their type does not have, and does nothing else then. `assembly` returns a word
    // whose type the code does not show."
        );
    }
    let (mut loads, mut stores, mut panics) = (false, false, false);
    let mut logs = [false; 5];
    let mut texts = [false; 2];
    let mut divides = [false; 2];
    let mut asks = [false; 16];
    if rows.iter().any(|row| row.func.has_dynamic_jumps) {
        let _ = writeln!(
            out,
            "    // `jumps=unresolved`: nobody could follow a jump, so the function may run more than was found."
        );
    }
    for row in rows {
        let func = row.func;
        let mut params: Vec<String> = row.sig.as_ref().map_or_else(Vec::new, |sig| {
            sig.params
                .iter()
                .zip(coder.data_locations(&sig.params))
                .map(|(ty, location)| structs.render(ty) + location)
                .collect()
        });
        let sig_params = row.sig.as_ref().map_or(&[][..], |sig| &sig.params);
        let returned = returns.get(&func.selector).map_or(&[][..], Vec::as_slice);
        let (mut declared, note) = declared_returns(sig_params, returned, coder);
        let known_params = row.sig.as_ref().map(|sig| sig.params.as_slice());
        // Without a type, the body may show what it is.
        let is_unknown = |name: &String| name.contains(UNKNOWN);
        let wanted: Option<Vec<Option<AbiType>>> = if returned.is_empty() {
            None
        } else if returned.iter().any(is_unknown) {
            let known = |name: &String| (name != UNKNOWN).then(|| AbiType::from_return(name));
            Some(returned.iter().map(known).collect())
        } else {
            Some(declared.iter().cloned().map(Some).collect())
        };
        let body = (bodies.as_mut())
            .and_then(|bodies| bodies.body(func, known_params, wanted.as_deref()))
            .filter(|body| match &body.returns {
                Some(types) => {
                    coder.declarable_returns(sig_params, types.clone()).as_ref() == Some(types)
                }
                None => true,
            })
            // The code may refuse all calls that are encoded like this because its author declared other parameters.
            .filter(|body| row.is_named || !body.only_fails);
        let found = body.as_ref().and_then(|body| body.returns.clone());
        let note = if found.is_some() { String::new() } else { note };
        declared = found.unwrap_or(declared);
        // What the code leaves open, the standard with this signature may say. That changes no body.
        let standard = (standard_of(row, shown).filter(|_| declared.is_empty()))
            .and_then(|(standard, types)| {
                let types = types.iter().map(|name| AbiType::from_return(name));
                Some((
                    standard,
                    coder.declarable_returns(sig_params, types.collect())?,
                ))
            })
            .filter(|(_, types)| {
                body.as_ref()
                    .is_none_or(|body| body.has_room_for(types.len()))
            });
        let note = match standard {
            Some((standard, types)) => {
                declared = types;
                format!(" returns={standard}")
            }
            None => note,
        };
        let names_results = body.as_ref().is_some_and(|body| body.names_results);
        let results = render_returns(&declared, names_results, structs);
        if body.as_ref().is_some_and(|body| body.names_arguments) {
            for (number, param) in params.iter_mut().enumerate() {
                let _ = write!(param, " {ARGUMENT}{number}");
            }
        }
        loads |= body.as_ref().is_some_and(|body| body.loads);
        stores |= body.as_ref().is_some_and(|body| body.stores);
        panics |= body.as_ref().is_some_and(|body| body.panics);
        let needed = body.as_ref().map_or([false; 5], |body| body.logs);
        for (logs, needed) in logs.iter_mut().zip(needed) {
            *logs |= needed;
        }
        let needed = body.as_ref().map_or([false; 2], |body| body.texts);
        for (texts, needed) in texts.iter_mut().zip(needed) {
            *texts |= needed;
        }
        let needed = body.as_ref().map_or([false; 2], |body| body.divides);
        for (divides, needed) in divides.iter_mut().zip(needed) {
            *divides |= needed;
        }
        for (asks, needed) in asks
            .iter_mut()
            .zip(body.as_ref().map_or([false; 16], |body| body.asks))
        {
            *asks |= needed;
        }
        let text = body.map_or_else(String::new, |body| format!(" {}", body.text));
        let alts = if row.alts.is_empty() {
            String::new()
        } else {
            format!(" | alts: {}", row.alts.join(", "))
        };
        let shown = match &row.sig {
            None if row.shows_parameters() => format!(" params={}", row.inferred.join(",")),
            _ => String::new(),
        };
        let jumps = if func.has_dynamic_jumps {
            " jumps=unresolved"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "    function {}({}) external{}{results} {{ /* selector={} mutability={} entry=0x{:x} blocks={}{jumps}{shown}{note}{alts} */{text} }}",
            row.name,
            params.join(","),
            mutability_keyword(func.mutability),
            sanitize_block_comment(&func.selector),
            mutability_label(func.mutability),
            func.entry_pc,
            func.reachable_blocks,
        );
    }
    if let Some(bodies) = bodies {
        if loads {
            let _ = writeln!(out, "{}", bodies.loader());
        }
        if stores {
            let _ = writeln!(out, "{}", bodies.writer());
        }
        out.push_str(&bodies.loggers(logs));
        out.push_str(&bodies.text_loaders(texts));
        if panics {
            let _ = writeln!(out, "{}", bodies.panic());
        }
        out.push_str(&bodies.dividers(divides));
        out.push_str(&bodies.askers(asks));
    }
}

/// Without `unmatched`, a payable `fallback` stands for whatever accepts such calls. So it does if none of them
/// succeeded: the report knows of one that does, for example with a selector whose hash is compared.
pub(super) fn write_fallbacks(
    out: &mut String,
    analysis: &ContractAnalysis,
    unmatched: Option<UnmatchedCalls>,
) {
    if !analysis.dispatch.has_fallback_or_receive {
        return;
    }
    let known = unmatched.filter(|calls| calls.receive || calls.fallback);
    let calls = known.unwrap_or(UnmatchedCalls {
        receive: false,
        fallback: true,
        fallback_payable: true,
    });
    if calls.receive {
        let _ = writeln!(out, "    receive() external payable {{ /* detected */ }}");
    }
    if calls.fallback {
        let payable = if calls.fallback_payable {
            " payable"
        } else {
            ""
        };
        let _ = writeln!(out, "    fallback() external{payable} {{ /* detected */ }}");
    }
}

/// The types to declare as returned, or a remark for the comment if they cannot be declared.
fn declared_returns(
    params: &[AbiType],
    returned: &[String],
    coder: AbiCoder,
) -> (Vec<AbiType>, String) {
    if returned.is_empty() {
        return Default::default();
    }
    let is_known = returned.iter().all(|name| !name.contains(UNKNOWN));
    let types = returned.iter().map(|name| AbiType::from_return(name));
    match coder.declarable_returns(params, types.collect()) {
        Some(types) if is_known => (types, String::new()),
        _ => (Vec::new(), format!(" returns={}", returned.join(","))),
    }
}

/// The `returns (...)` clause.
fn render_returns(types: &[AbiType], are_named: bool, structs: &mut StructRegistry) -> String {
    if types.is_empty() {
        return String::new();
    }
    let types: Vec<String> = (types.iter().enumerate())
        .map(|(number, ty)| {
            let location = if ty.is_reference() { " memory" } else { "" };
            let name = if are_named {
                format!(" {RESULT}{number}")
            } else {
                String::new()
            };
            structs.render(ty) + location + &name
        })
        .collect();
    format!(" returns ({})", types.join(","))
}

#[cfg(test)]
mod tests {
    use super::super::returns::Results;
    use super::*;

    fn with_returns(types: BTreeMap<String, Vec<String>>) -> Shown {
        Shown {
            returns: Results {
                types,
                ..Results::default()
            },
            has_code: true,
            ..Shown::default()
        }
    }

    #[test]
    fn a_payable_fallback_is_only_assumed_if_no_call_shows_what_accepts_it() {
        // CALLDATASIZE, PUSH1 5, JUMPI, STOP, JUMPDEST, STOP
        let mut analysis = crate::analyze_bytecode(&[0x36, 0x60, 0x05, 0x57, 0x00, 0x5b, 0x00]).0;
        let mut declared = |unmatched, flag| {
            analysis.dispatch.has_fallback_or_receive = flag;
            let mut out = String::new();
            write_fallbacks(&mut out, &analysis, unmatched);
            out
        };
        let refused = UnmatchedCalls::default();
        let unpaid = UnmatchedCalls {
            fallback: true,
            ..refused
        };
        assert!(declared(Some(unpaid), true).contains("fallback() external {"));
        for unmatched in [None, Some(refused)] {
            assert!(declared(unmatched, true).contains("fallback() external payable"));
            assert_eq!(declared(unmatched, false), "");
        }
    }

    /// solc has no stack for too many results, whether their types are known or only the body shows them.
    #[test]
    fn results_that_cannot_be_declared_are_not_returned() {
        // Returns `count` times the caller, which is an address.
        let returned = |count: usize, types: &[&str], coder| {
            let words = (0..count).map(|number| format!("3361{:04x}52", 32 * number));
            let start = "5f3560e01c63123456781461001057005b";
            let end = format!("61{:04x}5ff3", 32 * count);
            let code = hex::decode(start.to_string() + &words.collect::<String>() + &end).unwrap();
            let mut analysis = crate::analyze_bytecode(&code).0;
            analysis.dispatch.functions = vec![FunctionEntry {
                selector: "0x12345678".to_string(),
                entry_pc: 0x10,
                mutability: Mutability::View,
                reachable_blocks: 1,
                has_dynamic_jumps: false,
                has_nonpayable_guard: false,
            }];
            let types = types.iter().map(ToString::to_string).collect();
            let returns = BTreeMap::from([("0x12345678".to_string(), types)]);
            let rows = plan(&analysis, &BTreeMap::new(), &BTreeMap::new(), "Contract");
            let taken = BTreeSet::new();
            let names = BTreeMap::new();
            let (none, events) = (std::iter::empty(), BTreeMap::new());
            let bodies = Bodies::new(&code, &analysis, &[], none, events, &taken, &names);
            let mut structs = StructRegistry::new(&taken);
            let mut out = String::new();
            let shown = with_returns(returns);
            write_functions(&mut out, &rows, &shown, coder, &mut structs, Some(bodies));
            let line = out.lines().find(|line| line.contains("function")).unwrap();
            let is_declared = line.contains(") external view returns (address");
            assert_eq!(is_declared, line.contains("msg.sender"), "{line}");
            assert_eq!(
                is_declared,
                !line.contains(" returns=") && !line.contains("Struct"),
                "{line}"
            );
            is_declared
        };
        assert!(returned(1, &["?"], AbiCoder::V2));
        assert!(returned(12, &["?"; 12], AbiCoder::V2));
        assert!(!returned(13, &["?"; 13], AbiCoder::V2));
        assert!(!returned(13, &["address"; 13], AbiCoder::V2));
        assert!(returned(7, &["?"; 7], AbiCoder::V1));
        assert!(returned(7, &["address"; 7], AbiCoder::V1));
        assert!(!returned(8, &["?"; 8], AbiCoder::V1));
        assert!(!returned(8, &["address"; 8], AbiCoder::V1));
    }

    /// One unknown type is also what the analysis says if it has found out nothing.
    #[test]
    fn a_single_unknown_type_is_no_remark() {
        let remark = |types: &[&str]| {
            let code = hex::decode("5f3560e01c63123456781461001057005b00").unwrap();
            let analysis = crate::analyze_bytecode(&code).0;
            let types = types.iter().map(ToString::to_string).collect();
            let parameters = BTreeMap::from([("0x12345678".to_string(), types)]);
            let rows = plan(&analysis, &BTreeMap::new(), &parameters, "Contract");
            let taken = BTreeSet::new();
            let mut structs = StructRegistry::new(&taken);
            let (shown, coder) = (Shown::default(), AbiCoder::V2);
            let mut out = String::new();
            write_functions(&mut out, &rows, &shown, coder, &mut structs, None);
            assert!(out.contains("unresolved_12345678("), "{out}");
            out.contains(" params=")
        };
        assert!(!remark(&[]));
        assert!(!remark(&["?"]));
        assert!(remark(&["?", "?"]));
        assert!(remark(&["address", "?"]));
        assert!(remark(&["?[]"]));
        // It is declared.
        assert!(!remark(&["address"]));
    }

    /// What the code does not show about a result, the standard with this signature may say.
    #[test]
    fn a_standard_says_what_the_code_leaves_open() {
        let line = |signature: &str, is_named: bool, shown: &[&str]| {
            let selector = crate::keccak256_hex(signature.as_bytes())[..10].to_string();
            let code = format!("5f3560e01c63{}1461001057005b00", &selector[2..]);
            let analysis = crate::analyze_bytecode(&hex::decode(code).unwrap()).0;
            let mut names = BTreeMap::new();
            if is_named {
                names.insert(selector.clone(), vec![signature.to_string()]);
            }
            let types = shown.iter().map(ToString::to_string).collect();
            let returns = BTreeMap::from([(selector.clone(), types)]);
            let rows = plan(&analysis, &names, &BTreeMap::new(), "Contract");
            let taken = BTreeSet::new();
            let mut structs = StructRegistry::new(&taken);
            let mut out = String::new();
            let shown = with_returns(returns);
            write_functions(&mut out, &rows, &shown, AbiCoder::V2, &mut structs, None);
            let line = out.lines().find(|line| line.contains(&selector));
            line.expect("the function").to_string()
        };
        let open = line("decimals()", true, &["?"]);
        assert!(open.contains(" returns (uint8) {"), "{open}");
        assert!(open.contains(" returns=ERC-20 "), "{open}");
        let known = line("decimals()", true, &["uint256"]);
        assert!(known.contains(" returns (uint256) {"), "{known}");
        assert!(!known.contains("ERC-20"), "{known}");
        // Without the name, or with a name that no ERC has, nobody knows.
        for line in [
            line("decimals()", false, &["?"]),
            line("precision()", true, &["?"]),
            line("decimals()", true, &["?", "?"]),
        ] {
            assert!(!line.contains(" returns ("), "{line}");
            assert!(line.contains(" returns=?"), "{line}");
        }
    }

    fn declared(types: &[&str]) -> Option<String> {
        let types: Vec<String> = types.iter().map(|ty| ty.to_string()).collect();
        unnamed_signature("f", &types).map(|sig| sig.canonical)
    }

    #[test]
    fn long_lists_become_one_struct() {
        assert_eq!(
            declared(&["uint8"; 11]),
            Some(format!("f({})", ["uint8"; 11].join(",")))
        );
        assert_eq!(
            declared(&["uint8"; 12]),
            Some(format!("f(({}))", ["uint8"; 12].join(",")))
        );
        // An offset counts from the start of the struct, so that would be another encoding.
        let mut types = ["uint8"; 12];
        types[3] = "bytes";
        assert_eq!(declared(&types), None);
        assert_eq!(declared(&["uint8", "?[]"]), None);
        assert_eq!(declared(&[]), Some("f()".to_string()));
    }
}
