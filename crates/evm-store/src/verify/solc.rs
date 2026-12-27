//! Recompiles a [`SubmissionBundle`] with `solc --standard-json`.
//!
//! The bundle is untrusted. What it compiles to must depend on the bundle and the compiler alone,
//! so the compiler runs in an empty directory, every source it used must be in the bundle, and the
//! version is taken from the compiler's own output.

use super::{ImmutableRange, SubmissionBundle};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Longest time one compilation may take. Large `viaIR` contracts need more than a minute.
const SOLC_TIMEOUT: Duration = Duration::from_secs(600);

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

/// Runtime bytecode as solc emits it: positions whose value is only known at deployment are zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRuntime {
    pub runtime: Vec<u8>,
    /// Immutables, unlinked libraries, and a library's own address. References to the same value
    /// have the same label.
    pub open_ranges: Vec<ImmutableRange>,
    /// Version the compiler reports for itself, e.g. `0.8.28+commit.7893614a`.
    pub compiler_version: String,
}

fn validate_source_path(name: &str) -> Result<()> {
    if name.trim().is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.split('/').any(|seg| seg == "..")
    {
        bail!("invalid source path {:?} in submission bundle", name);
    }
    Ok(())
}

fn solc_settings(submission: &SubmissionBundle) -> Result<Map<String, Value>> {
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

/// `X.Y.Z` or `X.Y.Z-<prerelease>` of a version string, without `v` prefix, commit and platform.
///
/// The commit is not compared: official builds of one release for different platforms have
/// different commits (0.5.11 is `c082d0b4` or `22be8592`). The report names the one that ran.
fn release(version: &str) -> &str {
    let version = version.trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    version.split('+').next().unwrap_or(version)
}

/// Find the compiler: `solc` itself, or the binary for `version` in a directory laid out like the
/// ones `solc-select` and `svm` maintain (or simply holding `solc-<version>` files).
fn resolve_solc(solc: &Path, version: &str) -> Result<PathBuf> {
    if !solc.is_dir() {
        // Compilation runs in another directory. A bare name is looked up in PATH.
        return if solc.components().count() > 1 {
            std::path::absolute(solc).context("failed to resolve solc path")
        } else {
            Ok(solc.to_path_buf())
        };
    }
    let release = release(version);
    // The version is untrusted and becomes part of a path.
    let parts: Vec<&str> = release.split('.').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!("invalid compiler_version {version:?} in submission bundle");
    }
    let name = format!("solc-{release}");
    [
        solc.join(&name),
        solc.join(&name).join(&name),
        solc.join(release).join(&name),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .map(|p| std::path::absolute(p).context("failed to resolve solc path"))
    .unwrap_or_else(|| bail!("no solc {release} in {}", solc.display()))
}

/// A new, empty working directory, so that solc finds no files besides the sources it is given.
struct EmptyDir(PathBuf);

impl EmptyDir {
    fn new() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("evm-atlas-solc-{}-{id}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(err).with_context(|| format!("failed to create {}", dir.display()));
                }
            }
        }
    }
}

impl Drop for EmptyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn run_solc(solc: &Path, input: Vec<u8>, timeout: Duration) -> Result<Vec<u8>> {
    let dir = EmptyDir::new()?;
    let mut child = Command::new(solc)
        .arg("--standard-json")
        .current_dir(&dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn solc binary {}", solc.display()))?;
    let mut stdin = child.stdin.take().context("solc stdin is not piped")?;
    let mut stdout = child.stdout.take().context("solc stdout is not piped")?;
    let mut stderr = child.stderr.take().context("solc stderr is not piped")?;

    // A compiler that stops early closes stdin; its exit status and stderr say why.
    thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let (sender, finished) = mpsc::channel();
    thread::spawn(move || {
        let errors = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        let mut buf = Vec::new();
        let read = stdout.read_to_end(&mut buf).map(|_| buf);
        let _ = sender.send((read, errors.join().unwrap_or_default()));
    });
    let Ok((stdout, stderr)) = finished.recv_timeout(timeout) else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("solc did not finish within {} seconds", timeout.as_secs());
    };
    let status = child.wait().context("failed while waiting for solc")?;
    if !status.success() {
        bail!(
            "solc exited with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        );
    }
    stdout.context("failed to read solc output")
}

/// Compile `submission.sources` with `solc`, a compiler or a directory of compilers by version.
pub fn compile_submission_with_solc(
    submission: &SubmissionBundle,
    solc: &Path,
) -> Result<CompiledRuntime> {
    let input = serde_json::to_vec(&build_solc_standard_json(submission)?)?;
    let solc = resolve_solc(solc, &submission.compiler_version)?;
    let output = run_solc(&solc, input, SOLC_TIMEOUT)?;
    let output: Value =
        serde_json::from_slice(&output).context("failed to parse solc standard-json stdout")?;
    read_solc_output(submission, &output)
}

fn read_solc_output(submission: &SubmissionBundle, output: &Value) -> Result<CompiledRuntime> {
    let errors: Vec<&str> = output["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["severity"] == "error")
        .map(|e| {
            e["formattedMessage"]
                .as_str()
                .or(e["message"].as_str())
                .unwrap_or("compiler error")
                .trim()
        })
        .collect();
    if !errors.is_empty() {
        bail!("solc compilation failed: {}", errors.join("; "));
    }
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
