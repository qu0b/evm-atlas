//! Structural tests for the rules that make emitted skeletons compile with solc 0.8.
//!
//! CI has no solc, so each test pins one solc rule and the emitter's answer to it.

use evm_re::emit::emit_solidity_skeleton;
use evm_re::ir::{StorageAccessKind, StorageSlotSummary};
use evm_re::selector::{EventTopic, FunctionEntry, Mutability};
use evm_re::{ContractAnalysis, analyze_bytecode};
use std::collections::BTreeMap;

/// Emits a contract whose n-th function, event, and error have the n-th given candidates.
struct Skeleton {
    analysis: ContractAnalysis,
    fn_names: BTreeMap<String, Vec<String>>,
    ev_names: BTreeMap<String, Vec<String>>,
}

impl Skeleton {
    fn new() -> Self {
        Self {
            analysis: analyze_bytecode(&[0x00]).0,
            fn_names: BTreeMap::new(),
            ev_names: BTreeMap::new(),
        }
    }

    fn function(mut self, sig: &str) -> Self {
        let id = self.analysis.dispatch.functions.len();
        let selector = format!("0xaaaaaa{id:02x}");
        self.analysis.dispatch.functions.push(FunctionEntry {
            selector: selector.clone(),
            entry_pc: id,
            mutability: Mutability::Nonpayable,
            has_nonpayable_guard: true,
            reachable_blocks: 1,
            has_dynamic_jumps: false,
        });
        self.fn_names.insert(selector, vec![sig.to_string()]);
        self
    }

    fn event(self, sig: &str) -> Self {
        self.log(1, sig)
    }

    /// An event logged with `log_arity` topics.
    fn log(mut self, log_arity: u8, sig: &str) -> Self {
        let id = self.analysis.dispatch.events.len();
        let topic0 = format!("0x{:064x}", 0xbb00 + id);
        self.analysis.dispatch.events.push(EventTopic {
            topic0: topic0.clone(),
            log_arity,
            pc: id,
        });
        self.ev_names.insert(topic0, vec![sig.to_string()]);
        self
    }

    fn error(mut self, selector: &str, sigs: &[&str]) -> Self {
        let selectors = &mut self.analysis.symbolic.revert_selectors;
        selectors.push(selector.to_string());
        self.fn_names.insert(
            selector.to_string(),
            sigs.iter().map(|sig| sig.to_string()).collect(),
        );
        self
    }

    fn slot(self, slot: &str) -> Self {
        self.storage(slot, false)
    }

    fn mapping(self, slot: &str) -> Self {
        self.storage(slot, true)
    }

    fn storage(mut self, slot: &str, is_mapping: bool) -> Self {
        self.analysis
            .symbolic
            .storage_slots
            .push(StorageSlotSummary {
                slot: slot.to_string(),
                is_mapping,
                access: StorageAccessKind::Read,
            });
        self
    }

    fn emit(&self) -> String {
        emit_solidity_skeleton(&self.analysis, &self.fn_names, &self.ev_names)
    }
}

fn params(ty: &str, count: usize) -> String {
    vec![ty; count].join(",")
}

#[track_caller]
fn assert_has(out: &str, needle: &str) {
    assert!(out.contains(needle), "missing `{needle}` in:\n{out}");
}

#[track_caller]
fn assert_lacks(out: &str, needle: &str) {
    assert!(!out.contains(needle), "unexpected `{needle}` in:\n{out}");
}

#[test]
fn tuples_become_shared_structs_declared_members_first() {
    let out = Skeleton::new()
        .function("fill(((address,uint256)[2],bytes)[],uint256)")
        .function("single((address,uint256))")
        .event("Filled((address,uint256)[])")
        .emit();
    // The event is rendered first, so the shared inner tuple gets the first name.
    assert_has(&out, "event Filled(Struct_0[]);");
    assert_has(
        &out,
        "function fill(Struct_1[] calldata,uint256) external {",
    );
    assert_has(&out, "function single(Struct_0 calldata) external {");
    let inner = out.find("struct Struct_0 { address field0; uint256 field1; }");
    let outer = out.find("struct Struct_1 { Struct_0[2] field0; bytes field1; }");
    assert!(inner.unwrap() < outer.unwrap());
    assert_eq!(out.matches("struct Struct_").count(), 2);
}

#[test]
fn contracts_without_tuples_or_errors_get_no_extra_sections() {
    let out = Skeleton::new()
        .function("f(uint256[2][],string)")
        .event("E(bytes)")
        .emit();
    for absent in [
        "struct ", "error", "abicoder", "via-ir", "memory", "Structs", "0.8.4",
    ] {
        assert_lacks(&out, absent);
    }
    assert_has(
        &out,
        "function f(uint256[2][] calldata,string calldata) external {",
    );
}

/// The reader cannot see otherwise that a function may do more than its label and its events say.
#[test]
fn a_function_with_a_jump_that_nobody_could_follow_says_so() {
    let mut skeleton = Skeleton::new().function("plain()").function("open()");
    let followed = skeleton.emit();
    assert_lacks(&followed, "jumps=unresolved");
    skeleton.analysis.dispatch.functions[1].has_dynamic_jumps = true;
    let out = skeleton.emit();
    assert_has(&out, "\n    // `jumps=unresolved`: ");
    let marked = |name: &str| {
        let line = out.lines().find(|line| line.contains(name));
        line.expect(name).contains(" jumps=unresolved ")
    };
    assert!(marked("function open()"));
    assert!(!marked("function plain()"));
}

#[test]
fn synthesized_names_avoid_every_recovered_identifier() {
    let out = Skeleton::new()
        .function("Struct_0((uint256,uint256))")
        .function("slot_1()")
        .event("Struct_1(uint256)")
        .error("0xcccccc00", &["Struct_2()"])
        .slot("0x1")
        .slot("0x2")
        .emit();
    assert_has(&out, "function Struct_0(Struct_3 calldata) external {");
    assert_has(&out, "struct Struct_3 {");
    assert_has(&out, "uint256 internal slot_1_2; // slot=0x1");
    assert_has(&out, "uint256 internal slot_2; // slot=0x2");
}

#[test]
fn functions_win_name_clashes_and_overloads_survive() {
    let out = Skeleton::new()
        .function("Mint(address)")
        .function("over(uint256)")
        .function("over(address)")
        .event("Mint(address,uint256)")
        .event("Log(uint256)")
        .event("Log(address)")
        .error("0xcccccc00", &["over()", "Fallback2()"])
        .error("0xcccccc01", &["Log()"])
        .error("0xcccccc02", &["Fallback2(uint256)"])
        .emit();
    assert_has(&out, "function Mint(address) external {");
    assert_lacks(&out, "    event Mint(");
    assert_has(
        &out,
        "// duplicate event declaration Mint(address,uint256) (topic0=",
    );
    // Functions and events may be overloaded.
    assert_has(&out, "function over(uint256) external {");
    assert_has(&out, "function over(address) external {");
    assert_has(&out, "event Log(uint256);");
    assert_has(&out, "event Log(address);");
    // Errors may not, and lose to functions and events.
    assert_has(&out, "    error Fallback2(); // selector=0xcccccc00");
    assert_has(
        &out,
        "// error Log() clashes with another name (selector=0xcccccc01)",
    );
    assert_has(
        &out,
        "// error Fallback2(uint256) clashes with another name (selector=0xcccccc02)",
    );
}

#[test]
fn a_function_cannot_take_the_contract_name() {
    let mut skeleton = Skeleton::new().function("Contract_01234567()");
    skeleton.analysis.codehash = "0x0123456789abcdef".to_string();
    let out = skeleton.emit();
    assert_has(&out, "contract Contract_01234567 {");
    assert_has(&out, "function unresolved_aaaaaa00() external {");
}

#[test]
fn custom_errors_are_declared_and_raise_the_pragma() {
    let out = Skeleton::new()
        .error(
            "0xcccccc00",
            &["error Insufficient(address who, (uint256,bytes) info)"],
        )
        .error("0xcccccc01", &[])
        .error("0x08c379a0", &["Error(string)"])
        .error("0x4e487b71", &["Panic(uint256)"])
        .emit();
    assert_has(&out, "pragma solidity ^0.8.4;\n");
    assert_has(
        &out,
        "    error Insufficient(address,Struct_0); // selector=0xcccccc00",
    );
    assert_has(&out, "// error UnknownError_cccccc01 (selector=0xcccccc01)");
    assert_has(&out, "// built-in error Error(string)");
    assert_has(&out, "// built-in error Panic(uint256)");
    assert_eq!(out.matches("\n    error ").count(), 1);
}

/// solc allows one error per name, so the next one cannot be declared, but its signature is known.
#[test]
fn errors_that_lose_a_name_clash_keep_their_signature() {
    let out = Skeleton::new()
        .function("Paused()")
        .event("Failed(uint256)")
        .error("0xcccccc00", &["Denied(address)"])
        .error("0xcccccc01", &["Denied(address,(uint256,bytes)[])"])
        .error("0xcccccc02", &["Paused()"])
        .error("0xcccccc03", &["Failed()"])
        // Another candidate for the same selector is still preferred over a comment.
        .error("0xcccccc04", &["Denied()", "Other()"])
        .emit();
    assert_has(&out, "\n    error Denied(address); // selector=0xcccccc00");
    assert_has(&out, "\n    error Other(); // selector=0xcccccc04");
    for comment in [
        "// error Denied(address,(uint256,bytes)[]) clashes with another name (selector=0xcccccc01)",
        "// error Paused() clashes with another name (selector=0xcccccc02)",
        "// error Failed() clashes with another name (selector=0xcccccc03)",
    ] {
        assert_has(&out, &format!("\n    {comment}\n"));
    }
    assert_lacks(&out, "UnknownError_");
    // Comments need no struct.
    assert_lacks(&out, "struct ");
}

/// solc: "The selector 0xffffffff is reserved. Please rename the error to avoid the collision."
#[test]
fn errors_with_a_reserved_selector_are_not_declared() {
    let (zero, ones) = ("buyAndFree22457070633(uint256)", "LOCK8605463013()");
    let out = Skeleton::new()
        .error("0x00000000", &[zero])
        .error("0xffffffff", &[ones])
        .emit();
    assert_has(
        &out,
        &format!("// error {zero} has a reserved selector (selector=0x00000000)"),
    );
    assert_has(
        &out,
        &format!("// error {ones} has a reserved selector (selector=0xffffffff)"),
    );
    assert_lacks(&out, "\n    error ");
    assert_has(&out, "pragma solidity ^0.8.0;");

    // An undeclared error does not reserve its name, and neighbouring selectors are ordinary.
    let out = Skeleton::new()
        .error("0x00000000", &[zero])
        .error("0x00000001", &["buyAndFree22457070633()"])
        .error("0xfffffffe", &["Last()"])
        .emit();
    assert_has(&out, "\n    error buyAndFree22457070633();");
    assert_has(&out, "\n    error Last();");

    // Functions may have these selectors.
    let mut skeleton = Skeleton::new().function(ones);
    skeleton.analysis.dispatch.functions[0].selector = "0xffffffff".to_string();
    skeleton.fn_names = BTreeMap::from([("0xffffffff".to_string(), vec![ones.to_string()])]);
    assert_has(&skeleton.emit(), "function LOCK8605463013() external {");
}

#[test]
fn only_real_keywords_are_rejected_as_names() {
    for name in [
        "days", "seconds", "gwei", "mutable", "of", "match", "uint256", "bytes4", "calldata",
    ] {
        let out = Skeleton::new().function(&format!("{name}()")).emit();
        assert_has(&out, "function unresolved_aaaaaa00() external {");
    }
    // Contextual words, removed units, and near-miss type names are ordinary identifiers.
    for name in [
        "fallback", "receive", "error", "revert", "now", "from", "finney", "tuple", "uint7",
        "bytes33",
    ] {
        let out = Skeleton::new().function(&format!("{name}(uint256)")).emit();
        assert_has(&out, &format!("function {name}(uint256) external {{"));
    }
    // Events and errors are stricter than functions.
    let out = Skeleton::new()
        .event("receive()")
        .error("0xcccccc00", &["super()"])
        .error("0xcccccc01", &["Panic()"])
        .emit();
    assert_lacks(&out, "    event ");
    assert_lacks(&out, "\n    error ");
}

#[test]
fn types_solc_cannot_declare_stay_unresolved() {
    for ty in [
        "IERC20",
        "Lib.Kind",
        "fixed",
        "fixed128x18",
        "byte",
        "uint7",
        "uint256[0]",
        "uint256[134217728]",
        "uint256[134217728][]",
        "(uint256[134217728],bool)",
        "uint256[99999999999999999999999999]",
        "()",
    ] {
        let out = Skeleton::new().function(&format!("f({ty})")).emit();
        assert_has(&out, "function unresolved_aaaaaa00() external {");
    }
    let out = Skeleton::new()
        .function("f(uint256[134217727],uint,int[])")
        .emit();
    assert_has(
        &out,
        "function f(uint256[134217727] calldata,uint256,int256[] calldata) external {",
    );
}

#[test]
fn wide_signatures_pick_the_least_invasive_abi_coder() {
    let out = |sig: String| Skeleton::new().function(&sig).emit();

    let v2 = out(format!("f({})", params("uint256", 11)));
    assert_lacks(&v2, "abicoder");
    assert_lacks(&v2, "via-ir");

    for width in [12, 16] {
        let v1 = out(format!("f({})", params("uint256", width)));
        assert_has(&v1, "\npragma abicoder v1;\n");
        assert_lacks(&v1, "via-ir");
    }

    let ir = out(format!("f({})", params("uint256", 17)));
    assert_lacks(&ir, "abicoder");
    assert_has(&ir, "// Compile with `solc --via-ir`");
}

#[test]
fn abicoder_v1_is_not_used_when_any_declaration_needs_v2() {
    let wide = format!("wide({})", params("uint256", 12));
    for ty in [
        "(uint256,bool)",
        "bytes[]",
        "string[2]",
        "uint256[][]",
        "uint256[][2]",
    ] {
        let one = format!("one({ty})");
        for skeleton in [
            Skeleton::new().function(&wide).function(&one),
            Skeleton::new().function(&wide).event(&one),
            Skeleton::new().function(&wide).error("0xcccccc00", &[&one]),
        ] {
            let out = skeleton.emit();
            assert_lacks(&out, "abicoder");
            assert_has(&out, "// Compile with `solc --via-ir`");
        }
    }
    let supported = Skeleton::new()
        .function(&wide)
        .function("one(uint256[2][],bytes,address[],uint8[3])")
        .emit();
    assert_has(&supported, "pragma abicoder v1;");
}

#[test]
fn only_excess_calldata_slices_move_to_memory() {
    // Five slices use ten slots and fit; a sixth needs one slot back.
    let fits = Skeleton::new()
        .function(&format!("f({})", params("bytes", 5)))
        .emit();
    assert_lacks(&fits, " memory");
    let tight = Skeleton::new()
        .function(&format!("f({})", params("bytes", 6)))
        .emit();
    assert_has(&tight, "function f(bytes memory,bytes calldata,");
    assert_eq!(tight.matches(" memory").count(), 1);

    // Fixed arrays and structs already take one slot, so moving them would not help.
    let mixed = Skeleton::new()
        .function(&format!(
            "f(uint256[2],(uint256,bytes),string,{})",
            params("bool", 8)
        ))
        .emit();
    assert_has(
        &mixed,
        "function f(uint256[2] calldata,Struct_0 calldata,string memory,bool,",
    );
}

/// With the optimizer, solc puts the decoder of a list into the function if nothing else calls it. If the elements are
/// lists, texts, or structs, it refuses the function in memory (0.8.0 to 0.8.39, from 7 to 10 parameters on), and
/// without the optimizer it refuses more than 11 slots in calldata. So only the other pipeline is left.
#[test]
fn nested_lists_never_move_to_memory_with_the_default_coder() {
    let nested = [
        "(address,uint256)[]",
        "(address,string)[]",
        "string[]",
        "bytes[]",
        "uint256[][]",
        "uint256[][3][]",
        "(address,uint256)[2][]",
    ];
    for list in nested {
        for sig in [
            format!("f({},{list})", params("uint256", 10)),
            format!("f({list},{})", params("uint256", 10)),
            format!("f({})", params(list, 6)),
            format!("f({list},{list},{})", params("bool", 8)),
        ] {
            let out = Skeleton::new().function("g(bytes)").function(&sig).emit();
            assert_has(&out, "// Compile with `solc --via-ir`");
            assert_has(&out, "\n// 0.8.21 need `--optimize`, too.");
            assert_lacks(&out, " memory");
        }
        // The twins: one slot less, and a text that can move instead of the lists.
        for fits in [
            format!("f({list},{})", params("uint256", 9)),
            format!("f({})", params(list, 5)),
        ] {
            let out = Skeleton::new().function(&fits).emit();
            assert_lacks(&out, "via-ir");
            assert_lacks(&out, " memory");
        }
        let instead = format!("f({list},{},bytes,uint256[])", params("uint256", 6));
        let out = Skeleton::new().function(&instead).emit();
        assert_lacks(&out, "via-ir");
        assert_has(&out, "[] calldata,uint256,uint256,");
        assert_has(&out, "uint256,bytes memory,uint256[] calldata) external");
    }
    // The other coder has no such decoder.
    let sig = format!("f(uint256[2][],{})", params("uint256", 10));
    let out = Skeleton::new().function(&sig).emit();
    assert_has(&out, "\npragma abicoder v1;\n");
    assert_has(&out, "function f(uint256[2][] calldata,uint256,");
}

#[test]
fn hostile_type_nesting_is_bounded() {
    let deep = |n: usize| format!("f({}uint256{})", "(".repeat(n), ")".repeat(n));
    let out = Skeleton::new().function(&deep(32)).emit();
    assert_eq!(out.matches("    struct Struct_").count(), 32);
    for sig in [
        deep(33),
        deep(4000),
        "f(".repeat(2000),
        format!("f(uint256{})", "[4]".repeat(2000)),
        "f(uint256[".to_string(),
        "f((uint256,)".to_string(),
        "error(".to_string(),
    ] {
        let out = Skeleton::new()
            .function(&sig)
            .event(&sig)
            .error("0xcccccc00", &[&sig])
            .emit();
        assert_has(&out, "function unresolved_aaaaaa00() external {");
        assert_lacks(&out, "struct ");
    }
}

/// Slot solc assigns to each emitted state variable: consecutive from 0, arrays take their length,
/// constants take none.
fn solc_layout(out: &str) -> BTreeMap<String, u128> {
    let mut next = 0u128;
    let mut layout = BTreeMap::new();
    for line in out.lines().map(str::trim) {
        let decl = line.split(';').next().unwrap();
        let name = decl.rsplit(' ').next().unwrap().to_string();
        let size = if let Some(array) = decl.strip_prefix("uint256[") {
            array.split(']').next().unwrap().parse().unwrap()
        } else if decl.starts_with("uint256 internal")
            || decl.starts_with("mapping(uint256 => uint256) internal")
        {
            1
        } else {
            continue;
        };
        assert!(layout.insert(name, next).is_none(), "duplicate in:\n{out}");
        next += size;
    }
    layout
}

#[test]
fn variables_are_laid_out_at_their_recovered_slots() {
    let out = Skeleton::new()
        .slot("0xffffffffffffffff")
        .mapping("0x33")
        .slot("0x0000000000000000000000000000000000000000000000000000000000000005")
        .slot("0x6")
        .slot("0x34")
        .slot("0xA0")
        .emit();
    let layout = solc_layout(&out);
    for (suffix, slot) in [
        ("0000000000000005", 5),
        ("slot_6", 6),
        ("mapping_slot_33", 0x33),
        ("slot_34", 0x34),
        ("slot_a0", 0xa0),
        ("slot_ffffffffffffffff", u128::from(u64::MAX)),
    ] {
        let found = layout.iter().find(|(name, _)| name.ends_with(suffix));
        assert_eq!(found.map(|(_, at)| *at), Some(slot), "{suffix} in:\n{out}");
    }
    assert_has(
        &out,
        "uint256[5] private __gap_0; // slots 0x0 to 0x4 not recovered",
    );
    // Adjacent slots need no gap: 0 to 5, 6 to 0x33, 0x34 to 0xa0, and 0xa0 to the last one.
    assert_eq!(out.matches(" private __gap_").count(), 4);
}

#[test]
fn contiguous_slots_from_zero_have_no_gaps() {
    let out = Skeleton::new()
        .slot("0x0")
        .mapping("0x1")
        .slot("0x2")
        .emit();
    assert_lacks(&out, "__gap_");
    assert_eq!(solc_layout(&out).len(), 3);
}

#[test]
fn hashed_slots_are_constants_and_do_not_shift_the_layout() {
    let hashed = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
    let out = Skeleton::new()
        .slot("0x1")
        .slot(&format!("0x{hashed}"))
        .mapping("0x10000000000000000")
        .emit();
    assert_has(
        &out,
        &format!(
            "bytes32 internal constant slot_{hashed} = 0x{hashed}; // hashed slot access=read"
        ),
    );
    // solc only converts a literal to bytes32 when it has all 64 digits.
    assert_has(
        &out,
        "bytes32 internal constant mapping_slot_10000000000000000 = \
         0x0000000000000000000000000000000000000000000000010000000000000000; // hashed mapping slot",
    );
    assert_eq!(solc_layout(&out).get("slot_1"), Some(&1));
    assert_eq!(solc_layout(&out).len(), 2);
}

#[test]
fn one_slot_gets_one_variable() {
    let out = Skeleton::new()
        .mapping("0x0")
        .slot("0x0")
        .slot("0x00")
        .slot("0x1")
        .emit();
    let layout = solc_layout(&out);
    assert_eq!(layout.get("slot_0"), Some(&0));
    assert_eq!(layout.get("slot_1"), Some(&1));
    assert_eq!(layout.len(), 2);
    assert_eq!(out.matches("same slot as the variable above").count(), 2);
}

#[test]
fn malformed_slots_are_comments() {
    let too_long = format!("0x1{}", "0".repeat(64));
    let mut skeleton = Skeleton::new().slot("0x1");
    let malformed = [
        "",
        "0x",
        "1",
        "0xzz",
        "mapping(slot=0x2)",
        "0x+1",
        &too_long,
    ];
    for slot in malformed {
        skeleton = skeleton.slot(slot);
    }
    let out = skeleton.emit();
    assert_eq!(
        out.matches(": not a slot number (slot=").count(),
        malformed.len()
    );
    assert_eq!(solc_layout(&out).get("slot_1"), Some(&1));
    assert_lacks(&out, "constant");
}

#[test]
fn gap_names_avoid_recovered_identifiers() {
    let out = Skeleton::new().function("__gap_0()").slot("0x1").emit();
    assert_has(&out, "uint256[1] private __gap_0_2;");
    assert_eq!(solc_layout(&out).get("slot_1"), Some(&1));
}

#[test]
fn events_have_one_indexed_parameter_per_extra_topic() {
    let assumed = " (indexed positions assumed)";
    for (arity, decl, is_assumed) in [
        // LOG0 cannot carry topic0; treat it like LOG1 instead of underflowing.
        (0, "event E(address,uint256[],bool);", false),
        (1, "event E(address,uint256[],bool);", false),
        (2, "event E(address indexed,uint256[],bool);", true),
        (3, "event E(address indexed,uint256[] indexed,bool);", true),
        (
            4,
            "event E(address indexed,uint256[] indexed,bool indexed);",
            false,
        ),
    ] {
        let out = Skeleton::new()
            .log(arity, "E(address,uint256[],bool)")
            .emit();
        assert_has(&out, decl);
        assert_eq!(out.contains(assumed), is_assumed, "LOG{arity} in:\n{out}");
    }
}

#[test]
fn indexed_annotations_are_used_only_when_they_fit_the_log() {
    let annotated = "event E(uint256 amount, address indexed who)";
    let fits = Skeleton::new().log(2, annotated).emit();
    assert_has(&fits, "event E(uint256,address indexed);");
    assert_lacks(&fits, "assumed");

    let contradicted = Skeleton::new().log(1, annotated).emit();
    assert_has(&contradicted, "event E(uint256,address);");
    let contradicted = Skeleton::new().log(3, annotated).emit();
    assert_has(&contradicted, "event E(uint256 indexed,address indexed);");
}

#[test]
fn events_that_cannot_have_that_many_topics_are_not_declared() {
    for (arity, sig) in [
        (2, "E()"),
        (4, "E(address,address)"),
        // solc allows at most three indexed parameters.
        (5, "E(bool,bool,bool,bool)"),
        (255, "E(bool,bool,bool,bool)"),
    ] {
        let out = Skeleton::new().log(arity, sig).emit();
        assert_lacks(&out, "    event ");
        assert_has(&out, &format!("// event {sig} cannot have {arity} topics"));
    }
    // A later candidate that fits is preferred over an earlier one that does not.
    let mut skeleton = Skeleton::new().log(2, "E()");
    for sigs in skeleton.ev_names.values_mut() {
        sigs.push("F(address)".to_string());
    }
    assert_has(&skeleton.emit(), "event F(address indexed);");
}
