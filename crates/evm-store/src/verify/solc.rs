//! Recompiles a [`SubmissionBundle`] with `solc --standard-json`.
//!
//! The bundle is untrusted. What it compiles to must depend on the bundle and the compiler alone,
//! so the compiler runs in an empty directory, every source it used must be in the bundle, and the
//! version is taken from the compiler's own output.

use super::compiler::{
    COMPILER_LIMITS, CompiledRuntime, Limits, check_errors, release, resolve_compiler,
    run_standard_json, validate_source_path,
};
use super::{ImmutableRange, SubmissionBundle, solc_before_json};
use anyhow::{Context, Result, bail};
use evm_re::metadata::ContractMetadata;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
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

pub(super) fn solc_settings(submission: &SubmissionBundle) -> Result<Map<String, Value>> {
    let Some(given) = &submission.compiler_settings else {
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
        return Ok(settings);
    };
    if submission.evm_version.is_some() || submission.optimizer_runs.is_some() || submission.via_ir
    {
        bail!(
            "compiler_settings replaces evm_version, optimizer_runs and via_ir; set one or the other"
        );
    }
    let mut settings = given.clone();
    // Present in settings copied from a compiler input or metadata file, without effect on code.
    settings.remove("outputSelection");
    settings.remove("compilationTarget");
    if let Some(key) = settings
        .keys()
        .find(|k| !ALLOWED_SETTINGS.contains(&k.as_str()))
    {
        bail!("compiler_settings key {key:?} is not supported (allowed: {ALLOWED_SETTINGS:?})");
    }
    Ok(settings)
}

/// Build a deterministic Solidity Standard JSON Input payload for `solc --standard-json`.
pub fn build_solc_standard_json(submission: &SubmissionBundle) -> Result<Value> {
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
    settings.insert(
        "outputSelection".into(),
        json!({
            "*": {
                "*": [
                    "metadata",
                    "evm.deployedBytecode.object",
                    "evm.deployedBytecode.immutableReferences",
                    "evm.deployedBytecode.linkReferences"
                ]
            }
        }),
    );
    Ok(json!({
        "language": "Solidity",
        "sources": sources,
        "settings": settings,
    }))
}

/// Compile `submission.sources` with `solc`, a compiler or a directory of compilers by version.
///
/// `is_target` tells whether a result is the wanted code. It only decides whether it is worth
/// finding out where the result has digests of the source, which takes a second compilation.
pub fn compile_submission_with_solc(
    submission: &SubmissionBundle,
    solc: &Path,
    is_target: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    let started = Instant::now();
    let solc = resolve_compiler(solc, "solc", &submission.compiler_version)?;
    let compiled = compile(submission, &solc, COMPILER_LIMITS)?;
    let candidates = digest_candidates(&compiled);
    if candidates.is_empty() || is_target(&compiled) {
        return Ok(compiled);
    }
    let with_candidates = CompiledRuntime {
        embedded_digests: candidates,
        ..compiled.clone()
    };
    if !is_target(&with_candidates) {
        return Ok(compiled);
    }
    // White space at the end of a file changes the digests and nothing else.
    let mut changed = submission.clone();
    for content in changed.sources.values_mut() {
        content.push('\n');
    }
    let limits = Limits {
        time: COMPILER_LIMITS.time.saturating_sub(started.elapsed()),
        ..COMPILER_LIMITS
    };
    let changed = compile(&changed, &solc, limits)?;
    Ok(with_digests(compiled, &changed))
}

fn compile(submission: &SubmissionBundle, solc: &Path, limits: Limits) -> Result<CompiledRuntime> {
    let input = serde_json::to_vec(&build_solc_standard_json(submission)?)?;
    if solc_before_json::lacks_standard_json(&submission.compiler_version) {
        return solc_before_json::compile(submission, solc, limits);
    }
    let output = run_standard_json("solc", solc, input, limits, |_| {})?;
    let output: Value =
        serde_json::from_slice(&output).context("failed to parse solc standard-json stdout")?;
    read_solc_output(submission, &output)
}

/// Bytes of the hash in the metadata. IPFS puts two bytes before it that say which hash it is.
const DIGEST_LEN: usize = 32;
const IPFS_PREFIX: &str = "0x1220";

/// Longest version of a prerelease in the metadata. They have about 45 characters.
const MAX_VERSION_LEN: usize = 100;

/// Whether solc writes metadata like this. The parser takes any map with a known key, in which
/// a kilobyte of code could hide.
fn is_solc_metadata(metadata: &ContractMetadata) -> bool {
    let mut digests = 0;
    let mut others = BTreeSet::new();
    metadata.keys.iter().all(|key| match key.as_str() {
        "ipfs" | "bzzr0" | "bzzr1" => {
            digests += 1;
            let (hex, prefix) = match key.as_str() {
                "ipfs" => (&metadata.ipfs_hex, IPFS_PREFIX),
                _ => (&metadata.swarm_hex, "0x"),
            };
            digests == 1
                && hex
                    .as_deref()
                    .and_then(|hex| hex.strip_prefix(prefix))
                    .is_some_and(|hash| hash.len() == 2 * DIGEST_LEN)
        }
        "solc" => {
            let version = metadata.compiler_version.as_deref().unwrap_or_default();
            others.insert(key) && is_solc_version(version)
        }
        "experimental" => others.insert(key),
        _ => false,
    })
}

/// `X.Y.Z`, or the text that prereleases write. The parser gives other bytes as `0x...`, and also
/// reads longer lists of numbers.
fn is_solc_version(version: &str) -> bool {
    let is_release = version.split('.').count() == 3
        && version.split('.').all(|part| part.parse::<u8>().is_ok());
    let is_prerelease = version.contains('-')
        && version.len() <= MAX_VERSION_LEN
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b));
    is_release || is_prerelease
}

/// Where the metadata starts that solc put at the end of the code.
pub(super) fn metadata_offset(code: &[u8]) -> Option<usize> {
    evm_re::metadata::parse_metadata(code)
        .filter(is_solc_metadata)
        .map(|metadata| metadata.offset)
}

/// Everything in the code, except at its end, that looks like a digest. A constant can look the
/// same, see [`with_digests`].
fn digest_candidates(compiled: &CompiledRuntime) -> Vec<Range<usize>> {
    let code = &compiled.runtime;
    let end = metadata_offset(code).unwrap_or(code.len());
    if compiled.without_digest {
        return Vec::new();
    }
    evm_re::metadata::find_all_metadata(&code[..end])
        .into_iter()
        .filter(is_solc_metadata)
        .filter_map(|metadata| {
            let hex = metadata.ipfs_hex.or(metadata.swarm_hex)?;
            let digest = hex::decode(&hex[hex.len() - 2 * DIGEST_LEN..]).ok()?;
            let start = code[metadata.offset..]
                .windows(DIGEST_LEN)
                .position(|bytes| bytes == digest)?;
            Some(metadata.offset + start..metadata.offset + start + DIGEST_LEN)
        })
        .collect()
}

/// Set the digests of `compiled`: candidates that differ in the code compiled from the same source
/// with other white space. A constant stays the same, even one that repeats a real digest.
pub(super) fn with_digests(
    mut compiled: CompiledRuntime,
    changed: &CompiledRuntime,
) -> CompiledRuntime {
    if compiled.runtime.len() != changed.runtime.len() {
        return compiled;
    }
    let mut digests = digest_candidates(&compiled);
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

pub(super) fn read_solc_output(
    submission: &SubmissionBundle,
    output: &Value,
) -> Result<CompiledRuntime> {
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

    // `Name`, or `path/File.sol:Name` where several files declare the same name.
    let (want_file, want_name) = match submission.contract_name.as_deref() {
        Some(name) => match name.rsplit_once(':') {
            Some((file, name)) => (Some(file), Some(name)),
            None => (None, Some(name)),
        },
        None => (None, None),
    };
    let contracts = output["contracts"]
        .as_object()
        .context("solc output missing `contracts` object")?;
    let candidates: Vec<(String, &Value, &str)> = contracts
        .iter()
        .filter(|(file, _)| want_file.is_none_or(|want| want == *file))
        .flat_map(|(file, by_name)| {
            by_name
                .as_object()
                .into_iter()
                .flatten()
                .map(move |(name, artifact)| (file, name, artifact))
        })
        .filter(|(_, name, _)| want_name.is_none_or(|want| want == *name))
        .filter_map(|(file, name, artifact)| {
            let object = artifact["evm"]["deployedBytecode"]["object"]
                .as_str()?
                .trim();
            (!object.is_empty()).then(|| (format!("{file}:{name}"), artifact, object))
        })
        .collect();
    let (artifact, object) = match candidates.as_slice() {
        [] => bail!(
            "solc produced no non-empty deployedBytecode.object (contract_name={:?})",
            submission.contract_name
        ),
        [(_, artifact, object)] => (*artifact, *object),
        many => {
            let names: Vec<&str> = many.iter().map(|(name, _, _)| name.as_str()).collect();
            bail!(
                "solc produced multiple contracts ({}); specify `contract_name` in submission bundle",
                names.join(", ")
            );
        }
    };

    let metadata: Value = artifact["metadata"]
        .as_str()
        .and_then(|m| serde_json::from_str(m).ok())
        .context("solc output has no contract metadata")?;
    let compiler_version = metadata["compiler"]["version"]
        .as_str()
        .context("solc metadata has no compiler version")?;
    if release(&submission.compiler_version) != release(compiler_version) {
        bail!(
            "submission compiler_version {:?} does not match solc {compiler_version}",
            submission.compiler_version
        );
    }

    let (runtime, open_ranges) = read_runtime(&artifact["evm"]["deployedBytecode"], object)?;
    Ok(CompiledRuntime {
        runtime,
        open_ranges,
        compiler_version: compiler_version.to_string(),
        embedded_digests: Vec::new(),
        // What looks like metadata at the end of the code is then a constant.
        without_digest: submission
            .compiler_settings
            .as_ref()
            .is_some_and(|settings| {
                settings
                    .get("metadata")
                    .is_some_and(|m| m["appendCBOR"] == false)
            }),
        unknown_tail: false,
    })
}

/// Read `{ key: [{start, length}] }`, the format of both reference maps.
fn read_references(
    map: &Value,
    label: impl Fn(&str) -> String,
    out: &mut Vec<ImmutableRange>,
) -> Result<()> {
    for (key, references) in map.as_object().into_iter().flatten() {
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

fn read_runtime(deployed: &Value, object: &str) -> Result<(Vec<u8>, Vec<ImmutableRange>)> {
    let mut libraries = Vec::new();
    for (file, by_name) in deployed["linkReferences"].as_object().into_iter().flatten() {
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
        .context("failed to decode solc deployedBytecode.object (unlinked library?)")?;

    let mut open_ranges = libraries;
    read_references(
        &deployed["immutableReferences"],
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
