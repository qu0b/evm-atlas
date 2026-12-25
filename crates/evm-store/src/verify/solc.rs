//! Recompiles a [`SubmissionBundle`] with `solc --standard-json`.
//!
//! The bundle is untrusted. What it compiles to must depend on the bundle and the compiler alone,
//! so the compiler runs in an empty directory, every source it used must be in the bundle, and the
//! version is taken from the compiler's own output.

use super::compiler::{
    COMPILER_LIMITS, CompiledRuntime, check_errors, release, resolve_compiler, run_standard_json,
    validate_source_path,
};
use super::{ImmutableRange, SubmissionBundle, solc_before_json};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::path::Path;

/// Standard JSON settings a bundle may set. Everything else is refused; `modelChecker`, for
/// example, makes solc start other programs.
const ALLOWED_SETTINGS: &[&str] = &[
    "debug",
    "evmVersion",
    "libraries",
    "metadata",
    "optimizer",
    "remappings",
    "viaIR",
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
pub fn compile_submission_with_solc(
    submission: &SubmissionBundle,
    solc: &Path,
) -> Result<CompiledRuntime> {
    let input = serde_json::to_vec(&build_solc_standard_json(submission)?)?;
    let solc = resolve_compiler(solc, "solc", &submission.compiler_version)?;
    if solc_before_json::lacks_standard_json(&submission.compiler_version) {
        return solc_before_json::compile(submission, &solc);
    }
    let output = run_standard_json("solc", &solc, input, COMPILER_LIMITS, |_| {})?;
    let output: Value =
        serde_json::from_slice(&output).context("failed to parse solc standard-json stdout")?;
    read_solc_output(submission, &output)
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
        without_digest: false,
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
