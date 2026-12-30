//! Recompiles a [`SubmissionBundle`] with `solc --standard-json`.
//!
//! The bundle is untrusted. What it compiles to must depend on the bundle and the compiler alone,
//! so the compiler runs in an empty directory, every source it used must be in the bundle, and the
//! version is taken from the compiler's own output.

use super::compiler::{
    COMPILER_LIMITS, CompiledRuntime, Limits, MAX_NAME_LEN, Part, SeveralContracts, check_errors,
    is_release, resolve_compiler, run_and_read, run_standard_json, validate_source_path,
    wanted_contract, with_other_white_space,
};
use super::solc_before_json::is_before;
use super::source_lines::SourceMap;
use super::{
    ImmutableRange, Metadata, SubmissionBundle, is_solidity, keccak256_hex, matches_bytecode,
    solc_before_json, used_settings,
};
use crate::sigs::is_canonical_signature;
use anyhow::{Context, Result, bail};
use evm_re::metadata::{ContractMetadata, find_all_metadata, parse_metadata};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::Path;
use std::time::Instant;

/// Standard JSON settings a bundle may set. Everything else is refused; `modelChecker`, for
/// example, makes solc start other programs.
///
/// `experimental` (since 0.8.35) only permits features that something else selects. A bundle can
/// select code generators and EVM versions, but no other input language and no other output.
const ALLOWED_SETTINGS: &[&str] = &[
    "debug",
    "evmVersion",
    "experimental",
    "libraries",
    "metadata",
    "optimizer",
    "remappings",
    "viaIR",
    "viaSSACFG",
];

/// The settings that `optimizer_runs`, `evm_version`, and `via_ir` stand for.
fn settings_of_fields(submission: &SubmissionBundle) -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert(
        "optimizer".into(),
        match submission.optimizer_runs {
            Some(runs) => json!({ "enabled": true, "runs": runs }),
            None => json!({ "enabled": false }),
        },
    );
    if let Some(evm_version) = &submission.evm_version {
        settings.insert("evmVersion".into(), json!(evm_version));
    }
    if submission.via_ir {
        settings.insert("viaIR".into(), json!(true));
    }
    settings
}

/// What the settings of solc need under `metadata`, so that it writes the same behind the code as in the target:
/// another digest than the usual one, only its release, or nothing. `None` if it does so without, or if this
/// release cannot.
///
/// Without metadata, solc also leaves out the `INVALID` in front of it, so the code itself is another one.
fn metadata_settings(target: &[u8], release: &str) -> Option<Value> {
    let keys = Metadata::of(target).keys;
    let has = |key: &str| keys.iter().any(|other| other == key);
    if keys.is_empty() {
        let can_leave_it_out = !is_before(release, [0, 8, 18]);
        return can_leave_it_out.then(|| json!({ "appendCBOR": false, "bytecodeHash": "none" }));
    }
    let hash = match (has("ipfs"), has("bzzr1")) {
        (true, _) => return None,
        (_, true) => "bzzr1",
        _ => "none",
    };
    let can_choose = has("solc") && !is_before(release, [0, 6, 0]);
    can_choose.then(|| json!({ "bytecodeHash": hash }))
}

impl SubmissionBundle {
    /// The same submission, compiled with the same kind of metadata as the target has. Nobody has to say which:
    /// the code shows it. One that has its own `compiler_settings` stays as it is.
    pub fn with_metadata_like(mut self, target: &[u8]) -> Self {
        if self.compiler_settings.is_some() || !is_solidity(&self) {
            return self;
        }
        if let Some(metadata) = metadata_settings(target, &self.compiler_version) {
            let mut settings = settings_of_fields(&self);
            settings.insert("metadata".into(), metadata);
            // They replace these fields.
            (self.optimizer_runs, self.evm_version, self.via_ir) = (None, None, false);
            self.compiler_settings = Some(settings);
        }
        self
    }
}

pub(super) fn solc_settings(submission: &SubmissionBundle) -> Result<Map<String, Value>> {
    let Some(mut settings) = used_settings(submission) else {
        return Ok(settings_of_fields(submission));
    };
    if submission.evm_version.is_some() || submission.optimizer_runs.is_some() || submission.via_ir
    {
        bail!(
            "compiler_settings replaces evm_version, optimizer_runs and via_ir; set one or the other"
        );
    }
    if let Some(key) = settings
        .keys()
        .find(|k| !ALLOWED_SETTINGS.contains(&k.as_str()))
    {
        bail!("compiler_settings key {key:?} is not supported (allowed: {ALLOWED_SETTINGS:?})");
    }
    if let Some(Value::Object(libraries)) = settings.get_mut("libraries") {
        nest_libraries(libraries);
    }
    Ok(settings)
}

/// Turn `{"File.sol:Name": address}`, the form in metadata files, into `{"File.sol": {"Name":
/// address}}`, which is the only one that solc reads. Early versions write the name alone. They also
/// ignore the file that a library is given for, so it can be empty.
fn nest_libraries(libraries: &mut Map<String, Value>) {
    if !libraries.values().all(Value::is_string) {
        return;
    }
    let mut files: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for (library, address) in std::mem::take(libraries) {
        let (file, name) = library.rsplit_once(':').unwrap_or(("", &library));
        files
            .entry(file.to_string())
            .or_default()
            .insert(name.to_string(), address);
    }
    libraries.extend(files.into_iter().map(|(file, names)| (file, names.into())));
}

/// Build a deterministic Solidity Standard JSON Input payload for `solc --standard-json`.
pub fn build_solc_standard_json(submission: &SubmissionBundle) -> Result<Value> {
    standard_json(submission, Part::Runtime)
}

pub(super) fn standard_json(submission: &SubmissionBundle, part: Part) -> Result<Value> {
    if !submission.language.eq_ignore_ascii_case("solidity") {
        bail!(
            "solc standard-json runner only supports language=\"solidity\" (got {:?})",
            submission.language
        );
    }
    if submission.sources.is_empty() {
        bail!("submission bundle has empty `sources`; cannot compile with solc");
    }
    let mut sources = Map::new();
    for (filename, content) in &submission.sources {
        validate_source_path(filename)?;
        sources.insert(filename.clone(), json!({ "content": content }));
    }
    let mut settings = solc_settings(submission)?;
    // The file stays open: several can have a contract of this name, which is an error later.
    let contract = match wanted_contract(submission) {
        (_, Some(name)) if solc_before_json::compiles_selected(&submission.compiler_version) => {
            name
        }
        _ => "*",
    };
    let code = part.key();
    let mut outputs = vec![
        "metadata".to_string(),
        format!("evm.{code}.object"),
        format!("evm.{code}.linkReferences"),
    ];
    if part == Part::Runtime {
        outputs.insert(2, format!("evm.{code}.immutableReferences"));
    }
    settings.insert(
        "outputSelection".into(),
        json!({ "*": { contract: outputs } }),
    );
    Ok(json!({
        "language": "Solidity",
        "sources": sources,
        "settings": settings,
    }))
}

/// Compile `submission.sources` with `solc`, a compiler or a directory of compilers by version.
///
/// The target only decides whether it is worth finding out where the result has digests of the source,
/// which takes a second compilation.
pub fn compile_submission_with_solc(
    submission: &SubmissionBundle,
    solc: &Path,
    target_runtime: &[u8],
) -> Result<CompiledRuntime> {
    compile_part(
        submission,
        solc,
        Part::Runtime,
        |compiled| digest_candidates(compiled, target_runtime.len()),
        |compiled| matches_bytecode(target_runtime, compiled),
    )
}

/// The same for the creation code, which `matches` compares with one of `creation_len` bytes.
pub(super) fn compile_creation_with_solc(
    submission: &SubmissionBundle,
    solc: &Path,
    creation_len: usize,
    matches: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    compile_part(
        submission,
        solc,
        Part::Creation,
        |compiled| digests_in_creation_code(compiled, creation_len),
        matches,
    )
}

fn compile_part(
    submission: &SubmissionBundle,
    solc: &Path,
    part: Part,
    candidates: impl Fn(&CompiledRuntime) -> Vec<Range<usize>>,
    matches: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    let started = Instant::now();
    // A directory can have solc and Solar for the same release.
    let name = submission.compiler_name();
    let solc = resolve_compiler(solc, name, &submission.compiler_version)?;
    let compile = |submission: &SubmissionBundle, limits| {
        compile(submission, &solc, part, limits, |output| {
            read_solc_output(submission, output, part)
        })
    };
    let compiled = compile(submission, COMPILER_LIMITS)?;
    let candidates = candidates(&compiled);
    if !needs_digests(&compiled, &candidates, matches) {
        return Ok(compiled);
    }
    let changed = with_other_white_space(submission);
    let limits = Limits {
        time: COMPILER_LIMITS.time.saturating_sub(started.elapsed()),
        ..COMPILER_LIMITS
    };
    let changed = compile(&changed, limits)?;
    Ok(with_digests(compiled, &changed, candidates))
}

/// Whether `compiled` only matches if some of `candidates` are digests of the source.
fn needs_digests(
    compiled: &CompiledRuntime,
    candidates: &[Range<usize>],
    matches: impl Fn(&CompiledRuntime) -> bool,
) -> bool {
    if candidates.is_empty() || matches(compiled) {
        return false;
    }
    matches(&CompiledRuntime {
        embedded_digests: candidates.to_vec(),
        ..compiled.clone()
    })
}

/// Compile a submission that can mean several contracts, and `read` each one: its name, its code, and whether
/// that would match if what looks like digests of the source in it are some. Only
/// [`compile_submission_with_solc`] finds that out, because it takes another compilation.
pub(super) fn compile_all_with_solc<T>(
    submission: &SubmissionBundle,
    solc: &Path,
    target_runtime: &[u8],
    read: impl Fn(String, CompiledRuntime, bool) -> T,
) -> Result<Vec<T>> {
    let name = submission.compiler_name();
    let solc = resolve_compiler(solc, name, &submission.compiler_version)?;
    let part = Part::Runtime;
    compile(submission, &solc, part, COMPILER_LIMITS, |output| {
        check_output(submission, output)?;
        let contracts = contracts_with_code(submission, output, part).into_iter();
        let contracts = contracts.map(|contract| {
            let name = contract.0.clone();
            let compiled = read_contract(submission, contract, part)?;
            let candidates = digest_candidates(&compiled, target_runtime.len());
            let needs_digests = needs_digests(&compiled, &candidates, |compiled| {
                matches_bytecode(target_runtime, compiled)
            });
            Ok(read(name, compiled, needs_digests))
        });
        contracts.collect()
    })
}

/// Run the compiler, and `read` its output in the form of `--standard-json`.
fn compile<T>(
    submission: &SubmissionBundle,
    solc: &Path,
    part: Part,
    limits: Limits,
    read: impl FnOnce(&Value) -> Result<T>,
) -> Result<T> {
    let input = standard_json(submission, part)?;
    if solc_before_json::lacks_standard_json(&submission.compiler_version) {
        return solc_before_json::compile(submission, solc, part, limits, read);
    }
    compile_and_read(submission, solc, &input, limits, read)
}

fn compile_and_read<T>(
    submission: &SubmissionBundle,
    solc: &Path,
    input: &Value,
    limits: Limits,
    read: impl FnOnce(&Value) -> Result<T>,
) -> Result<T> {
    let input = serde_json::to_vec(input)?;
    run_and_read(
        "solc",
        solc,
        &submission.compiler_version,
        || run_standard_json("solc", solc, input, limits, |_| {}),
        |output| {
            let output = serde_json::from_slice(output)
                .context("failed to parse solc standard-json stdout")?;
            read(&output)
        },
    )
}

/// Compile a submission to explain its code: also with where each instruction comes from, if the compiler
/// says so. Nothing else asks for that, because it makes the output much larger, which has a limit.
pub(super) fn compile_with_source_map(
    submission: &SubmissionBundle,
    solc: &Path,
) -> Result<(CompiledRuntime, Option<SourceMap>)> {
    let solc = resolve_compiler(
        solc,
        submission.compiler_name(),
        &submission.compiler_version,
    )?;
    let part = Part::Runtime;
    if solc_before_json::lacks_standard_json(&submission.compiler_version) {
        let compiled = compile(submission, &solc, part, COMPILER_LIMITS, |output| {
            read_solc_output(submission, output, part)
        })?;
        return Ok((compiled, None));
    }
    let mut input = standard_json(submission, part)?;
    let selected = input["settings"]["outputSelection"]["*"].as_object_mut();
    for outputs in selected.into_iter().flat_map(Map::values_mut) {
        let outputs = outputs.as_array_mut().into_iter();
        outputs.for_each(|outputs| outputs.push(json!("evm.deployedBytecode.sourceMap")));
    }
    compile_and_read(submission, &solc, &input, COMPILER_LIMITS, |output| {
        let compiled = read_solc_output(submission, output, part)?;
        let (_, artifact, _) = find_contract(submission, output, part)?;
        let map = &artifact["evm"][part.key()]["sourceMap"];
        Ok((compiled, SourceMap::read(map, &output["sources"])))
    })
}

/// The first version that puts a digest of the source at the end of the code.
const FIRST_WITH_DIGEST: [u64; 3] = [0, 4, 7];

/// The first version whose metadata names only the files that the contract uses, not all of the input.
const FIRST_WITH_USED_SOURCES: [u64; 3] = [0, 4, 14];

/// The first version with immutables. In code from before, the operand of a `PUSH32` is a constant.
const FIRST_WITH_IMMUTABLES: [u64; 3] = [0, 6, 5];

/// Whether code of this compiler can have immutables as operands of `PUSH32`. Vyper has them behind the
/// code.
pub(crate) fn has_immutables(compiler: Option<&str>, version: Option<&str>) -> bool {
    compiler == Some("solc") && version.is_some_and(|v| !is_before(v, FIRST_WITH_IMMUTABLES))
}

/// Bytes of the hash in the metadata. IPFS puts two bytes before it that say which hash it is.
const DIGEST_LEN: usize = 32;
const IPFS_PREFIX: &str = "0x1220";

/// Where the digest of the source is in the `metadata` of `code`, if it has one of the size that
/// solc writes. The parser takes any size, up to a kilobyte.
fn digest_range(code: &[u8], metadata: &ContractMetadata) -> Option<Range<usize>> {
    let hex = match (&metadata.ipfs_hex, &metadata.swarm_hex) {
        (Some(ipfs), None) => ipfs.strip_prefix(IPFS_PREFIX)?,
        (None, Some(swarm)) => swarm.strip_prefix("0x")?,
        _ => return None,
    };
    let digest = hex::decode(hex).ok().filter(|d| d.len() == DIGEST_LEN)?;
    let start = code[metadata.offset..]
        .windows(DIGEST_LEN)
        .position(|bytes| bytes == digest)?;
    Some(metadata.offset + start..metadata.offset + start + DIGEST_LEN)
}

/// The digest of the source that solc put at the end of `compiled`.
pub(super) fn digest_at_end(compiled: &CompiledRuntime) -> Option<Range<usize>> {
    if compiled.without_digest {
        return None;
    }
    digest_range(&compiled.runtime, &parse_metadata(&compiled.runtime)?)
}

/// Whether `target` ends with the metadata of `compiled`, digest of the source included.
///
/// The digest covers the settings and every source that the contract needs, but not the other files of
/// the compilation. They move the AST IDs, and since `viaIR` names functions after these, the code can
/// depend on them. Anybody can copy a digest, so this is a hint and never evidence.
pub(super) fn has_same_metadata(target: &[u8], compiled: &CompiledRuntime) -> bool {
    let metadata = parse_metadata(&compiled.runtime);
    digest_at_end(compiled).is_some()
        && metadata.is_some_and(|m| target.ends_with(&compiled.runtime[m.offset..]))
}

/// Everything in the code, except at its end, that looks like a digest. A constant can look the
/// same, see [`with_digests`].
///
/// Nothing in code that has not the length of the target, because it cannot match. A target is as
/// large as a chain allows, but a compiler prints megabytes.
pub(super) fn digest_candidates(
    compiled: &CompiledRuntime,
    target_len: usize,
) -> Vec<Range<usize>> {
    if compiled.without_digest || compiled.runtime.len() != target_len {
        return Vec::new();
    }
    let code = &compiled.runtime;
    let end = parse_metadata(code).map_or(code.len(), |metadata| metadata.offset);
    find_all_metadata(&code[..end])
        .iter()
        .filter_map(|metadata| digest_range(code, metadata))
        .collect()
}

/// The same for creation code, at its end too: what looks like metadata there belongs to the runtime
/// code or to another contract, or is a constant of the constructor.
pub(super) fn digests_in_creation_code(
    compiled: &CompiledRuntime,
    creation_len: usize,
) -> Vec<Range<usize>> {
    let code = &compiled.runtime;
    if compiled.without_digest || code.len() > creation_len {
        return Vec::new();
    }
    find_all_metadata(code)
        .iter()
        .filter_map(|metadata| digest_range(code, metadata))
        .collect()
}

/// Set the digests of `compiled`: candidates that differ in the code compiled from the same source
/// with other white space. A constant stays the same, even one that repeats a real digest.
pub(super) fn with_digests(
    mut compiled: CompiledRuntime,
    changed: &CompiledRuntime,
    mut digests: Vec<Range<usize>>,
) -> CompiledRuntime {
    if compiled.runtime.len() != changed.runtime.len() {
        return compiled;
    }
    digests.retain(|range| {
        // Two hashes have almost no bytes in common. A constant that overlaps one has many.
        let same = range
            .clone()
            .filter(|&i| compiled.runtime[i] == changed.runtime[i])
            .count();
        same <= DIGEST_LEN / 4
    });
    compiled.embedded_digests = digests;
    compiled
}

/// The functions in an ABI by selector. A library can have some that take storage pointers. No signature
/// in an ABI has these, so they are left out.
fn signatures(abi: &Value) -> BTreeMap<String, String> {
    fn types(params: &Value) -> Option<String> {
        let types = params.as_array()?.iter().map(|param| {
            let name = param["type"].as_str()?;
            match name.strip_prefix("tuple") {
                Some(array) => Some(types(&param["components"])? + array),
                None => Some(name.to_string()),
            }
        });
        Some(format!(
            "({})",
            types.collect::<Option<Vec<_>>>()?.join(",")
        ))
    }
    let functions = abi.as_array().into_iter().flatten();
    functions
        .filter(|item| item["type"] == "function")
        .filter_map(|item| Some(item["name"].as_str()?.to_string() + &types(&item["inputs"])?))
        .filter(|signature| is_canonical_signature(signature))
        .map(|signature| (keccak256_hex(signature.as_bytes())[..10].into(), signature))
        .collect()
}

/// A contract in the output of solc: its name with the file, all about it, and its code.
type Contract<'a> = (String, &'a Value, &'a str);

/// The contracts in the output of solc that have code, and the name that the submission asks for, if it does.
fn contracts_with_code<'a>(
    submission: &SubmissionBundle,
    output: &'a Value,
    part: Part,
) -> Vec<Contract<'a>> {
    let (want_file, want_name) = wanted_contract(submission);
    // Absent if no contract has the name that was asked for.
    output["contracts"]
        .as_object()
        .into_iter()
        .flatten()
        .flat_map(|(file, by_name)| {
            by_name
                .as_object()
                .into_iter()
                .flatten()
                .map(move |(name, artifact)| (format!("{file}:{name}"), artifact))
        })
        .filter(|(contract, _)| {
            // Early versions split this at the first colon, also if it belongs to the file:
            // `https` and `//example.org/File.sol:Name`. A name has none.
            contract.rsplit_once(':').is_some_and(|(file, name)| {
                want_file.is_none_or(|want| want == file)
                    && want_name.is_none_or(|want| want == name)
            })
        })
        .filter_map(|(contract, artifact)| {
            let object = artifact["evm"][part.key()]["object"].as_str()?.trim();
            (!object.is_empty()).then_some((contract, artifact, object))
        })
        .collect()
}

/// The contract of a submission.
fn find_contract<'a>(
    submission: &SubmissionBundle,
    output: &'a Value,
    part: Part,
) -> Result<Contract<'a>> {
    match contracts_with_code(submission, output, part).as_slice() {
        [] => bail!(
            "solc produced no non-empty {}.object (contract_name={:?})",
            part.key(),
            submission.contract_name
        ),
        [found] => Ok(found.clone()),
        many => {
            let names = many.iter().map(|(name, _, _)| name.clone());
            Err(SeveralContracts(names.collect()).into())
        }
    }
}

pub(super) fn read_solc_output(
    submission: &SubmissionBundle,
    output: &Value,
    part: Part,
) -> Result<CompiledRuntime> {
    check_output(submission, output)?;
    let contract = find_contract(submission, output, part)?;
    read_contract(submission, contract, part)
}

fn check_output(submission: &SubmissionBundle, output: &Value) -> Result<()> {
    check_errors(
        "solc",
        output["errors"].as_array().map_or(&[], Vec::as_slice),
    )?;
    if let Some(name) = output["sources"]
        .as_object()
        .into_iter()
        .flat_map(Map::keys)
        .find(|name| !submission.sources.contains_key(*name))
    {
        bail!("solc used source {name:?}, which is not in the submission bundle");
    }
    Ok(())
}

fn read_contract(
    submission: &SubmissionBundle,
    (contract, artifact, object): Contract,
    part: Part,
) -> Result<CompiledRuntime> {
    let metadata: Value = artifact["metadata"]
        .as_str()
        .and_then(|m| serde_json::from_str(m).ok())
        .context("solc output has no contract metadata")?;
    let compiler_version = metadata["compiler"]["version"]
        .as_str()
        .context("solc metadata has no compiler version")?;
    if !is_release(compiler_version, &submission.compiler_version) {
        bail!(
            "submission compiler_version {:?} does not match solc {compiler_version}",
            submission.compiler_version
        );
    }

    let (runtime, open_ranges) = read_code(&artifact["evm"][part.key()], object)?;
    let file = contract.rsplit_once(':').map(|(file, _)| file);
    let used = metadata["sources"]
        .as_object()
        .filter(|_| !is_before(compiler_version, FIRST_WITH_USED_SOURCES));
    let may_be_unused = |name: &&String| match used {
        Some(used) => !used.contains_key(*name),
        None => Some(name.as_str()) != file,
    };
    let maybe_unused = submission.sources.keys().filter(may_be_unused);
    Ok(CompiledRuntime {
        runtime,
        open_ranges,
        maybe_unused: maybe_unused.cloned().collect(),
        names_used_files: used.is_some(),
        compiler_version: compiler_version.to_string(),
        embedded_digests: Vec::new(),
        // What looks like metadata at the end of the code is then a constant.
        without_digest: is_before(compiler_version, FIRST_WITH_DIGEST)
            || submission
                .compiler_settings
                .as_ref()
                .is_some_and(|settings| {
                    settings
                        .get("metadata")
                        .is_some_and(|m| m["appendCBOR"] == false)
                }),
        signatures: signatures(&metadata["output"]["abi"]),
    })
}

/// Read `{ key: [{start, length}] }`, the format of both reference maps.
fn read_references(
    map: &Value,
    label: impl Fn(&str) -> String,
    out: &mut Vec<ImmutableRange>,
) -> Result<()> {
    for (key, references) in map.as_object().into_iter().flatten() {
        if key.len() > MAX_NAME_LEN {
            bail!(
                "a name of {} bytes in solc output, and at most {MAX_NAME_LEN} are allowed",
                key.len()
            );
        }
        for r in references.as_array().into_iter().flatten() {
            let field = |name: &str| {
                r[name]
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    .with_context(|| format!("invalid reference for {key:?} in solc output"))
            };
            out.push(ImmutableRange {
                offset: field("start")?,
                len: field("length")?,
                label: Some(label(key)),
            });
        }
    }
    Ok(())
}

fn read_code(output: &Value, object: &str) -> Result<(Vec<u8>, Vec<ImmutableRange>)> {
    let mut libraries = Vec::new();
    for (file, by_name) in output["linkReferences"].as_object().into_iter().flatten() {
        read_references(
            by_name,
            |name| format!("library_{file}:{name}"),
            &mut libraries,
        )?;
    }
    // An unlinked address is a textual placeholder, `__$<hash>$__` or `__<name>___`.
    let mut digits = object.as_bytes().to_vec();
    for r in &libraries {
        r.offset
            .checked_add(r.len)
            .and_then(|end| Some(r.offset.checked_mul(2)?..end.checked_mul(2)?))
            .and_then(|range| digits.get_mut(range))
            .context("library reference is out of bounds in solc output")?
            .fill(b'0');
    }
    let runtime = hex::decode(&digits)
        .context("failed to decode the bytecode of solc (unlinked library?)")?;

    let mut open_ranges = libraries;
    read_references(
        &output["immutableReferences"],
        |id| format!("immutable_{id}"),
        &mut open_ranges,
    )?;
    // Since 0.4.20 a library starts with `PUSH20 <own address> ADDRESS EQ` to detect direct calls.
    // solc emits a zero address and does not list it; the creation code fills it in. No contract
    // contains this, because solc never pushes a zero with PUSH20.
    let mut guard = [0u8; 23];
    guard[0] = 0x73;
    guard[21..].copy_from_slice(&[0x30, 0x14]);
    if runtime.starts_with(&guard) {
        open_ranges.push(ImmutableRange {
            offset: 1,
            len: 20,
            label: Some("library_address".into()),
        });
    }
    open_ranges.sort_by_key(|r| (r.offset, r.len));
    Ok((runtime, open_ranges))
}

#[cfg(test)]
#[path = "solc_tests.rs"]
mod tests;
