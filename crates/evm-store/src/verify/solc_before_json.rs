//! solc before 0.4.11 has no `--standard-json`.
//!
//! These versions read one source file from stdin, and get their settings as options. Submissions
//! with more files are refused. The result is put into the form of `--standard-json`, so that the
//! rules of the solc runner apply to it.

use super::SubmissionBundle;
use super::compiler::{
    CompiledRuntime, Limits, Part, release, run_and_read, run_compiler, validate_source_path,
};
use super::solc::{read_solc_output, solc_settings};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;

/// The first version with `--standard-json`.
const FIRST_WITH_JSON: [u64; 3] = [0, 4, 11];
/// The first version that puts a digest of the source at the end of the code.
const FIRST_WITH_DIGEST: [u64; 3] = [0, 4, 7];
/// The first version that can compile single contracts, by their name in any file. Before 0.5.9, asking
/// for one gives no output at all. Up to 0.8.3, solc fails with "Compiled contract not found" if the
/// contract creates another one in a function of a library, or outside of all contracts.
const FIRST_WITH_SELECTION: [u64; 3] = [0, 8, 4];

/// How these versions name the source they read from stdin.
const STDIN: &str = "<stdin>";

/// Bytes of an address.
const ADDRESS_LEN: usize = 20;

pub(super) fn is_before(version: &str, first: [u64; 3]) -> bool {
    let mut numbers = release(version).split(['.', '-']).map(str::parse::<u64>);
    let mut next = || numbers.next()?.ok();
    matches!((next(), next(), next()), (Some(a), Some(b), Some(c)) if [a, b, c] < first)
}

pub(super) fn lacks_standard_json(version: &str) -> bool {
    is_before(version, FIRST_WITH_JSON)
}

/// Not for prereleases, because one of 0.8.4 may be older than the change.
pub(super) fn compiles_selected(version: &str) -> bool {
    !is_before(version, FIRST_WITH_SELECTION) && !release(version).contains('-')
}

/// The options for the settings of the bundle. A setting without an option is refused unless it is
/// empty, because ignoring it would compile something else than what was submitted.
pub(super) fn options(submission: &SubmissionBundle, part: Part) -> Result<Vec<String>> {
    let outputs = match part {
        Part::Runtime => "bin-runtime,srcmap-runtime",
        Part::Creation => "bin,srcmap",
    };
    let mut options = vec!["--combined-json".to_string(), outputs.to_string()];
    for (key, value) in solc_settings(submission)? {
        let is_empty = match &value {
            Value::Null | Value::Bool(false) => true,
            Value::Array(items) => items.is_empty(),
            Value::Object(items) => items.is_empty(),
            _ => false,
        };
        if is_empty {
            continue;
        }
        let optimizer = value.as_object().filter(|optimizer| {
            key == "optimizer" && optimizer.keys().all(|k| k == "enabled" || k == "runs")
        });
        let Some(optimizer) = optimizer else {
            bail!("compiler_settings key {key:?} is not supported for solc before 0.4.11");
        };
        let enabled = match optimizer.get("enabled") {
            None | Some(Value::Null) => false,
            Some(enabled) => enabled
                .as_bool()
                .context("optimizer enabled is neither true nor false")?,
        };
        if enabled {
            options.push("--optimize".into());
            if let Some(runs) = optimizer.get("runs") {
                let runs = runs.as_u64().context("optimizer runs is not a number")?;
                options.extend(["--optimize-runs".into(), runs.to_string()]);
            }
        }
    }
    Ok(options)
}

#[derive(serde::Deserialize)]
struct Output {
    version: String,
    /// Only present if a source map is asked for.
    #[serde(rename = "sourceList")]
    sources: Vec<String>,
    #[serde(default)]
    contracts: BTreeMap<String, Artifact>,
}

/// Has the part that was asked for.
#[derive(serde::Deserialize)]
struct Artifact {
    #[serde(rename = "bin-runtime")]
    runtime: Option<String>,
    #[serde(rename = "bin")]
    creation: Option<String>,
}

/// Unlinked libraries in the form of `linkReferences`. An address is 40 characters, `__<name>___`.
fn link_references(object: &str) -> Result<Value> {
    let mut references: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut at = 0;
    while let Some(found) = object.get(at..).and_then(|rest| rest.find('_')) {
        let start = at + found;
        at = start + 2 * ADDRESS_LEN;
        let name = object
            .get(start..at)
            .filter(|name| name.starts_with("__") && start % 2 == 0)
            .context("invalid library placeholder in solc output")?
            .trim_matches('_');
        let name = name.rsplit(':').next().unwrap_or(name);
        references
            .entry(name)
            .or_default()
            .push(json!({ "start": start / 2, "length": ADDRESS_LEN }));
    }
    Ok(json!(references))
}

/// Read the output of `--combined-json`.
pub(super) fn read_output(
    submission: &SubmissionBundle,
    output: &[u8],
    part: Part,
) -> Result<CompiledRuntime> {
    let output: Output =
        serde_json::from_slice(output).context("failed to parse solc combined-json stdout")?;
    if output.sources != [STDIN] {
        bail!(
            "solc used sources {:?}, but only one is in the submission bundle",
            output.sources
        );
    }
    let file = submission.sources.keys().next().context("no source")?;
    let metadata = json!({ "compiler": { "version": output.version } }).to_string();
    let mut contracts = Map::new();
    for (name, artifact) in &output.contracts {
        // 0.4.9 and 0.4.10 put the file before the name.
        let name = name.rsplit(':').next().unwrap_or(name);
        let object = match part {
            Part::Runtime => &artifact.runtime,
            Part::Creation => &artifact.creation,
        };
        let object = object
            .as_deref()
            .context("solc printed other code than it was asked for")?;
        let code = json!({
            "object": object,
            "linkReferences": { file: link_references(object)? },
        });
        contracts.insert(
            name.to_string(),
            json!({ "metadata": metadata, "evm": { part.key(): code } }),
        );
    }
    let mut compiled = read_solc_output(
        submission,
        &json!({ "sources": { file: {} }, "contracts": { file: contracts } }),
        part,
    )?;
    compiled.without_digest = is_before(&compiled.compiler_version, FIRST_WITH_DIGEST);
    Ok(compiled)
}

pub(super) fn compile(
    submission: &SubmissionBundle,
    solc: &Path,
    part: Part,
    limits: Limits,
) -> Result<CompiledRuntime> {
    let mut sources = submission.sources.iter();
    let (Some((file, content)), None) = (sources.next(), sources.next()) else {
        bail!(
            "solc before 0.4.11 can only verify a submission with exactly one source file: \
             join those that the contract needs, each after the ones it imports, without `import`"
        );
    };
    validate_source_path(file)?;
    let options = options(submission, part)?;
    let input = content.clone().into_bytes();
    run_and_read(
        "solc",
        solc,
        &submission.compiler_version,
        || run_compiler("solc", solc, &options, input, limits, |_| {}),
        |output| read_output(submission, output, part),
    )
}

#[cfg(test)]
#[path = "solc_before_json_tests.rs"]
mod tests;
