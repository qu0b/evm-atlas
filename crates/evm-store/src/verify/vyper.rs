//! Recompiles a [`SubmissionBundle`] with `vyper --standard-json`.
//!
//! The rules are those of the solc runner. Vyper differs in three ways:
//! - Immutables are not in the code. The constructor appends them to it, so the deployed contract
//!   is longer than the compiled one, by a length that only the compiler can tell.
//! - The code contains no digest of the source, so all of it has to match.
//! - Versions 0.3.4 to 0.3.7 do not always compile the same input to the same code.

use super::compiler::{
    COMPILER_LIMITS, CompiledRuntime, HostFault, Limits, Part, SeveralContracts, check_errors,
    is_release, release, resolve_compiler, run_and_read, run_standard_json, validate_source_path,
    wanted_contract, with_other_white_space,
};
use super::solc::with_digests;
use super::{
    ImmutableRange, MAX_FILES_TRIED, MAX_JSON_VALUES, SubmissionBundle, TIME_FOR_FILES,
    charge_json_values, used_settings,
};
use anyhow::{Context, Result, bail};
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::path::Path;
use std::time::Instant;

/// Standard JSON settings a bundle may set: all that decide about the code, up to 0.5.
const ALLOWED_SETTINGS: &[&str] = &[
    "bytecodeMetadata",
    "debug",
    "disableStaticExceptions",
    "enable_decimals",
    "evmVersion",
    "experimentalCodegen",
    "optLevel",
    "optimize",
    "search_paths",
    "venom",
    "venomExperimental",
];

/// Versions that emit internal functions in the order of a Python set of objects, which depends on
/// where the objects are in memory. 0.3.8 made the order fixed.
const UNORDERED_RELEASES: &[&str] = &["0.3.4", "0.3.5", "0.3.6", "0.3.7"];

/// How often to compile with an unordered release before giving up on finding the target's order.
/// Each try moves the objects by one place, and the order of a small set repeats after 8.
const ORDER_ATTEMPTS: usize = 16;

/// Largest section of immutables to allocate. Deployed code is far smaller.
const MAX_IMMUTABLES_LEN: u64 = 1 << 20;

fn vyper_settings(submission: &SubmissionBundle) -> Result<Map<String, Value>> {
    if submission.optimizer_runs.is_some() || submission.via_ir {
        bail!("optimizer_runs and via_ir do not apply to Vyper; use compiler_settings");
    }
    let Some(settings) = used_settings(submission) else {
        let mut settings = Map::new();
        if let Some(evm_version) = &submission.evm_version {
            settings.insert("evmVersion".into(), json!(evm_version));
        }
        return Ok(settings);
    };
    if submission.evm_version.is_some() {
        bail!("compiler_settings replaces evm_version; set one or the other");
    }
    if let Some(key) = settings
        .keys()
        .find(|k| !ALLOWED_SETTINGS.contains(&k.as_str()))
    {
        bail!("compiler_settings key {key:?} is not supported (allowed: {ALLOWED_SETTINGS:?})");
    }
    Ok(settings)
}

/// Whether a version is older than 0.`minor`.
fn is_before(version: &str, minor: u32) -> bool {
    let mut parts = release(version).split('.').map(str::parse::<u32>);
    matches!((parts.next(), parts.next()), (Some(Ok(0)), Some(Ok(m))) if m < minor)
}

/// The files that can be the contract, each with its name as in `contract_name`. A Vyper contract is a file,
/// and its name is the file name without `.vy`.
pub(super) fn contract_files(submission: &SubmissionBundle) -> Vec<(&str, String)> {
    let (want_file, want_name) = wanted_contract(submission);
    let files = submission.sources.keys().map(String::as_str);
    files
        .filter(|file| want_file.is_none_or(|want| want == *file))
        .filter_map(|file| {
            let name = file.rsplit('/').next().unwrap_or(file);
            let name = name.strip_suffix(".vy")?;
            want_name
                .is_none_or(|want| want == name)
                .then(|| (file, format!("{file}:{name}")))
        })
        .collect()
}

/// The file to compile.
fn target_file(submission: &SubmissionBundle) -> Result<&str> {
    match contract_files(submission).as_slice() {
        [(file, _)] => Ok(file),
        [] => bail!(
            "no .vy source for contract_name={:?} in submission bundle",
            submission.contract_name
        ),
        many => {
            let names = many.iter().map(|(_, name)| name.clone());
            Err(SeveralContracts(names.collect()).into())
        }
    }
}

/// The ABI in a JSON file: the file itself, or the `abi` of a build artifact.
///
/// Since 0.4 Vyper reads such files like any other. Before, it wants the ABI and not the file.
///
/// In the bundle the file is one text, so its values are counted here. All files share what is `left`.
fn read_abi(file: &str, content: &str, left: &mut usize) -> Result<Value> {
    charge_json_values(content.as_bytes(), left)?;
    let mut json: Value = serde_json::from_str(content)
        .with_context(|| format!("interface {file:?} is not valid JSON"))?;
    if let Some(abi) = json.get_mut("abi") {
        json = abi.take();
    }
    if !json.is_array() {
        bail!("interface {file:?} has no ABI");
    }
    Ok(json)
}

/// Build a deterministic Standard JSON Input payload for `vyper --standard-json`.
pub fn build_vyper_standard_json(submission: &SubmissionBundle) -> Result<Value> {
    standard_json(submission, Part::Runtime)
}

pub(super) fn standard_json(submission: &SubmissionBundle, part: Part) -> Result<Value> {
    let target = target_file(submission)?;
    let mut sources = Map::new();
    let mut interfaces = Map::new();
    let mut left = MAX_JSON_VALUES;
    // Before 0.4 there are no modules: another file can only be an interface, and listing it as a
    // source would compile it as a contract.
    let has_modules = !is_before(&submission.compiler_version, 4);
    // Where the size of the immutables is. Older versions have no `layout` here. Since 0.5 the IR
    // comes from the old code generator, also if the new one makes the code, and the old one refuses
    // types without a bound.
    let immutables = if is_before(&submission.compiler_version, 5) {
        "ir"
    } else {
        "layout"
    };
    for (file, content) in &submission.sources {
        validate_source_path(file)?;
        if has_modules || file == target {
            sources.insert(file.clone(), json!({ "content": content }));
        } else if file.ends_with(".json") {
            interfaces.insert(
                file.clone(),
                json!({ "abi": read_abi(file, content, &mut left)? }),
            );
        } else {
            interfaces.insert(file.clone(), json!({ "content": content }));
        }
    }
    let mut settings = vyper_settings(submission)?;
    let mut outputs = vec![format!("evm.{}.object", part.key())];
    if part == Part::Runtime {
        outputs.push(immutables.to_string());
    }
    settings.insert("outputSelection".into(), json!({ target: outputs }));
    let mut input = json!({
        "language": "Vyper",
        "sources": sources,
        "settings": settings,
    });
    if !interfaces.is_empty() {
        input["interfaces"] = interfaces.into();
    }
    Ok(input)
}

/// JSON without characters outside ASCII. Vyper decodes its input as the locale says, which need not
/// be UTF-8.
fn ascii_json(value: &Value) -> Vec<u8> {
    let mut json = String::new();
    for c in value.to_string().chars() {
        if c.is_ascii() {
            json.push(c);
        } else {
            // Only strings contain such characters.
            for unit in c.encode_utf16(&mut [0; 2]) {
                json.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    json.into_bytes()
}

/// Compile the submission with `vyper`, a compiler or a directory of compilers by version.
///
/// Where the compiler itself is not deterministic, compile until `is_target` accepts the result.
/// Every result is what the compiler makes of these sources, so trying again cannot prove
/// anything that is false. If none is accepted, return the first one.
pub fn compile_submission_with_vyper(
    submission: &SubmissionBundle,
    vyper: &Path,
    is_target: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    compile_within(COMPILER_LIMITS, submission, vyper, Part::Runtime, is_target)
}

/// `compiled` and the other codes that [`compile_submission_with_vyper`] can find for the same sources.
/// There are some only if the compiler is not deterministic.
pub(super) fn all_orders(
    submission: &SubmissionBundle,
    vyper: &Path,
    compiled: CompiledRuntime,
) -> Result<Vec<CompiledRuntime>> {
    let is_unordered = UNORDERED_RELEASES.contains(&release(&compiled.compiler_version));
    let found = RefCell::new(vec![compiled]);
    if is_unordered {
        compile_submission_with_vyper(submission, vyper, |other| {
            let mut found = found.borrow_mut();
            if found.iter().all(|known| known.runtime != other.runtime) {
                found.push(other.clone());
            }
            false
        })?;
    }
    Ok(found.into_inner())
}

/// The digest of the source in the list that Vyper puts at the end of the creation code since 0.4.1. It
/// is the first of five entries. The length behind the list includes its own two bytes, unlike the one
/// of the metadata in runtime code.
pub(super) fn integrity_digest(code: &[u8]) -> Option<Range<usize>> {
    let (_, len) = code.split_last_chunk()?;
    let list = code.len().checked_sub(u16::from_be_bytes(*len).into())?;
    let digest = list + 3..list + 3 + 32;
    (code.get(list..digest.start)? == [0x85, 0x58, 0x20] && digest.end <= code.len())
        .then_some(digest)
}

/// The same for the creation code. Its digest of the source is in the result only if a second compilation
/// confirms it, because the end of the code can also be a constant.
pub(super) fn compile_creation_with_vyper(
    submission: &SubmissionBundle,
    vyper: &Path,
    matches: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    let started = Instant::now();
    let compiled = compile_within(COMPILER_LIMITS, submission, vyper, Part::Creation, &matches)?;
    let Some(digest) = integrity_digest(&compiled.runtime) else {
        return Ok(compiled);
    };
    let with_digest = CompiledRuntime {
        embedded_digests: vec![digest.clone()],
        ..compiled.clone()
    };
    if !matches(&with_digest) {
        return Ok(compiled);
    }
    let limits = Limits {
        time: COMPILER_LIMITS.time.saturating_sub(started.elapsed()),
        ..COMPILER_LIMITS
    };
    let changed = with_other_white_space(submission);
    let changed = compile_within(limits, &changed, vyper, Part::Creation, |_| true)?;
    Ok(with_digests(compiled, &changed, vec![digest]))
}

/// Whether the digest in the creation code changes with each file alone. Vyper leaves some out: until
/// 0.4.3 an interface that only another interface imports, although nothing compiles without it.
///
/// `compiled` comes from [`compile_creation_with_vyper`], so its digest changes if all files do.
pub(super) fn digest_covers_all_files(
    submission: &SubmissionBundle,
    vyper: &Path,
    compiled: &CompiledRuntime,
) -> Result<bool> {
    let digests = &compiled.embedded_digests;
    if digests.is_empty() || submission.sources.len() > MAX_FILES_TRIED {
        return Ok(false);
    }
    if submission.sources.len() == 1 {
        return Ok(true);
    }
    // `with_digests` finds them again, or leaves the code as it is.
    let without = CompiledRuntime {
        embedded_digests: Vec::new(),
        ..compiled.clone()
    };
    let started = Instant::now();
    for file in submission.sources.keys() {
        if started.elapsed() >= TIME_FOR_FILES {
            return Ok(false);
        }
        let mut changed = submission.clone();
        if let Some(content) = changed.sources.get_mut(file) {
            content.push('\n');
        }
        let changed = compile_within(COMPILER_LIMITS, &changed, vyper, Part::Creation, |_| true);
        let changed = match changed {
            Err(err) if !err.is::<HostFault>() => return Ok(false),
            changed => changed?,
        };
        let found = with_digests(without.clone(), &changed, digests.clone());
        if found.embedded_digests.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The limits of time are for the submission, not for each of the attempts. Attempts after the first
/// are optional, so they do not get the extra time that a busy machine needs.
fn compile_within(
    limits: Limits,
    submission: &SubmissionBundle,
    vyper: &Path,
    part: Part,
    is_target: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    let started = Instant::now();
    let input = ascii_json(&standard_json(submission, part)?);
    let vyper = resolve_compiler(vyper, "vyper", &submission.compiler_version)?;
    let time_for_all = limits.time.min(limits.cpu);
    let compile = |attempt: usize| {
        let time = if attempt == 0 {
            limits.time
        } else {
            time_for_all
        };
        let limits = Limits {
            time: time.saturating_sub(started.elapsed()),
            ..limits
        };
        let run = || {
            run_standard_json("vyper", &vyper, input.clone(), limits, |command| {
                // The caller's environment would move the compiler's objects in memory, so it is
                // not passed on. Each name added here puts one more small object before them. A
                // name of more than 15 bytes is stored elsewhere and has no effect.
                command.env_clear();
                for key in ["PATH", "TMPDIR"] {
                    if let Some(value) = std::env::var_os(key) {
                        command.env(key, value);
                    }
                }
                command.envs((0..attempt).map(|i| (format!("ORDER_{i}"), "1")));
            })
        };
        run_and_read(
            "vyper",
            &vyper,
            &submission.compiler_version,
            run,
            |output| read_vyper_output(submission, output, part),
        )
    };
    let first = compile(0)?;
    if !UNORDERED_RELEASES.contains(&release(&first.compiler_version)) || is_target(&first) {
        return Ok(first);
    }
    for attempt in 1..ORDER_ATTEMPTS {
        if started.elapsed() >= time_for_all {
            break;
        }
        match compile(attempt) {
            Ok(other) if is_target(&other) => return Ok(other),
            Ok(_) => {}
            // Stopped because the time is used up. The first result still counts.
            Err(_) if started.elapsed() >= time_for_all => break,
            Err(err) => return Err(err),
        }
    }
    Ok(first)
}

#[derive(serde::Deserialize)]
struct Output {
    #[serde(default)]
    compiler: String,
    #[serde(default)]
    errors: Vec<Value>,
    #[serde(default)]
    contracts: BTreeMap<String, BTreeMap<String, Artifact>>,
}

#[derive(serde::Deserialize)]
struct Artifact {
    evm: Value,
    #[serde(default)]
    ir: IrNode<true>,
    #[serde(default)]
    layout: Layout,
}

#[derive(Default, serde::Deserialize)]
struct Layout {
    #[serde(default)]
    code_layout: Option<CodeLayout>,
}

/// Where the immutables are in their section. Those of a module are below its name.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum CodeLayout {
    Immutable { offset: u64, length: u64 },
    Module(BTreeMap<String, CodeLayout>),
}

impl CodeLayout {
    fn end(&self) -> u64 {
        match self {
            Self::Immutable { offset, length } => offset.saturating_add(*length),
            Self::Module(members) => members.values().map(Self::end).max().unwrap_or(0),
        }
    }
}

/// The parts of Vyper's IR that tell the size of the section of immutables: the last operand of
/// the `deploy` node, which is the root or a statement of the root's `seq`.
///
/// Everything else is skipped without recursion. IR can be nested deeper than what `serde_json`
/// accepts for a [`Value`].
#[derive(Default)]
struct IrNode<const ROOT: bool> {
    number: Option<u64>,
    immutables_len: Option<u64>,
}

impl<'de, const ROOT: bool> Deserialize<'de> for IrNode<ROOT> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(IrVisitor::<ROOT>)
    }
}

/// The size of the immutables in the IR of 0.3.1, the first version that has them.
///
/// The last statement of such a contract returns its code, of `_lllsz` bytes, and the immutables:
/// `[return, 384, [add, 160, _lllsz]]`, inside the root and two more nodes. Names and lines of the
/// source are in the text as well, but none can be its end: they are followed by `>` or `*/`.
fn immutables_in_text(ir: &str) -> Option<u64> {
    let ir = ir.strip_suffix(", _lllsz]]]]]")?;
    let (ir, len) = ir.rsplit_once(", [add, ")?;
    let (_, code_start) = ir.rsplit_once("[return, ")?;
    code_start.parse::<u64>().ok()?;
    len.parse().ok()
}

struct IrVisitor<const ROOT: bool>;

impl<'de, const ROOT: bool> Visitor<'de> for IrVisitor<ROOT> {
    type Value = IrNode<ROOT>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a Vyper IR node")
    }

    fn visit_u64<E>(self, number: u64) -> Result<Self::Value, E> {
        Ok(IrNode {
            number: Some(number),
            immutables_len: None,
        })
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(IrNode::default())
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(IrNode::default())
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(IrNode::default())
    }

    /// An instruction without operands. Up to 0.3.1 also the whole IR, as text.
    fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
        Ok(IrNode {
            number: None,
            immutables_len: if ROOT { immutables_in_text(text) } else { None },
        })
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(IrNode::default())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(IrNode::default())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut node = IrNode::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "deploy" => {
                    let operands: Vec<IrNode<false>> = map.next_value()?;
                    node.immutables_len = operands.last().and_then(|last| last.number);
                }
                "seq" if ROOT => {
                    let statements: Vec<IrNode<false>> = map.next_value()?;
                    node.immutables_len = statements.iter().find_map(|s| s.immutables_len);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(node)
    }
}

pub(super) fn read_vyper_output(
    submission: &SubmissionBundle,
    output: &[u8],
    part: Part,
) -> Result<CompiledRuntime> {
    let output: Output =
        serde_json::from_slice(output).context("failed to parse vyper standard-json stdout")?;
    check_errors("vyper", &output.errors)?;
    let compiler_version = output
        .compiler
        .strip_prefix("vyper-")
        .context("vyper output has no compiler version")?;
    if !is_release(compiler_version, &submission.compiler_version) {
        bail!(
            "submission compiler_version {:?} does not match vyper {compiler_version}",
            submission.compiler_version
        );
    }

    let mut contracts = output
        .contracts
        .iter()
        .flat_map(|(file, by_name)| by_name.values().map(move |artifact| (file, artifact)));
    let (Some((file, artifact)), None) = (contracts.next(), contracts.next()) else {
        bail!("vyper output does not have exactly one contract");
    };
    if file != target_file(submission)? {
        bail!("vyper compiled {file:?}, which is not the submitted contract");
    }
    let key = part.key();
    let object = artifact.evm[key]["object"]
        .as_str()
        .with_context(|| format!("vyper output has no {key}.object"))?;
    let mut runtime = super::decode_hex_bytecode(object)
        .with_context(|| format!("failed to decode vyper {key}.object"))?;
    if runtime.is_empty() {
        bail!("vyper produced an empty {key}.object");
    }

    // Without the size, the target is longer than the result, which is no match.
    let by_layout = artifact.layout.code_layout.as_ref().map(CodeLayout::end);
    let immutables_len = match part {
        Part::Runtime => by_layout.or(artifact.ir.immutables_len).unwrap_or(0),
        // The constructor appends them to what it returns.
        Part::Creation => 0,
    };
    if immutables_len > MAX_IMMUTABLES_LEN {
        bail!("vyper reports {immutables_len} bytes of immutables");
    }
    let code_len = runtime.len();
    runtime.resize(code_len + immutables_len as usize, 0);
    let open_ranges = (code_len..runtime.len())
        .step_by(32)
        .map(|offset| ImmutableRange {
            offset,
            len: (runtime.len() - offset).min(32),
            label: Some(format!("immutable_{}", offset - code_len)),
        })
        .collect();
    let others = submission.sources.keys().filter(|name| *name != file);
    Ok(CompiledRuntime {
        runtime,
        open_ranges,
        maybe_unused: others.cloned().collect(),
        names_used_files: false,
        embedded_digests: Vec::new(),
        compiler_version: compiler_version.to_string(),
        without_digest: true,
        signatures: BTreeMap::new(),
    })
}

#[cfg(test)]
#[path = "vyper_tests.rs"]
mod tests;
