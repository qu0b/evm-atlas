//! Turns what a build tool has into a submission that `dataset promote` accepts.

use crate::util::{print, print_err, printable};
use anyhow::{Context, Error, Result, bail, ensure};
use evm_store::AtlasStore;
use evm_store::dataset::{read_bundle_json, write_atomic};
use evm_store::verify::{
    CodeComparison, Compilers, FoundSettings, Metadata, NoSuchContract, OtherMetadata, OtherName,
    SeveralContracts, SourceLine, SubmissionBundle, Unknown, VerificationReport, VerificationTier,
    compare_submission, compile_submission_with_solc, contract_names, find_settings,
    is_source_path, names_license, verify_project,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    /// What was compiled: the input of `solc --standard-json` or `vyper --standard-json`, as
    /// `vyper -f solc_json` writes it, too, a build-info file of Foundry (`forge build --build-info`)
    /// or Hardhat, or one .sol or .vy file.
    /// For a .sol file, solc writes the same kind of metadata behind the code as the contract has.
    pub input: PathBuf,
    /// The contract, as `Name` or `path/File.sol:Name`. If there are several, and this does not say which one, it
    /// is the one whose code is most like that in --db. The output has its name.
    #[arg(long)]
    pub contract: Option<String>,
    /// Address of the contract in --db
    #[arg(
        long,
        required_unless_present = "codehash",
        conflicts_with = "codehash"
    )]
    pub address: Option<String>,
    /// Keccak-256 of its runtime bytecode in --db, instead of an address
    #[arg(long)]
    pub codehash: Option<String>,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Compiler version, such as 0.8.28. A build-info file and `vyper -f solc_json` state it.
    #[arg(long)]
    pub compiler_version: Option<String>,
    /// solc binary, or directory with one per version, as for verify-submission. If nothing else states the
    /// version, the contract does: solc writes it behind the code since 0.5.9, Vyper from 0.3.4 to 0.3.9. If
    /// it does not either, all in the directory are tried.
    #[arg(long, required_unless_present = "vyper")]
    pub solc: Option<PathBuf>,
    /// Same as --solc for Vyper.
    #[arg(long)]
    pub vyper: Option<PathBuf>,
    /// Runs of the optimizer, for a .sol file. Without it, the optimizer is off.
    #[arg(long)]
    pub optimizer_runs: Option<u32>,
    /// EVM version, for a .sol or .vy file, if it is not the default of the compiler.
    #[arg(long)]
    pub evm_version: Option<String>,
    /// Compile a .sol file with `viaIR`
    #[arg(long, default_value_t = false)]
    pub via_ir: bool,
    /// Try the usual settings of the compiler for a .sol or .vy file, instead of the three options above, and
    /// take those that make the code most like that of the contract. This also works for a source that is not
    /// right yet. The output has the options for the next time.
    #[arg(long, default_value_t = false, conflicts_with_all = ["optimizer_runs", "evm_version", "via_ir"])]
    pub find_settings: bool,
    /// Who submits it. This name is published.
    #[arg(long)]
    pub submitter: String,
    /// License of the sources, which are published: MIT, Apache-2.0, or another permissive one.
    #[arg(long)]
    pub license: String,
    /// The pass that made the source, if it is a decompilation.
    #[arg(long)]
    pub pass_name: Option<String>,
    /// The model that made the source, if it is a decompilation.
    #[arg(long)]
    pub model: Option<String>,
    /// Where to write the submission. Nothing is written if it would not be accepted. Unless the code is
    /// the same, the output says which functions are not, where they start to differ, and which lines of
    /// the source that comes from.
    #[arg(long)]
    pub out: PathBuf,
    /// Print the verification report as JSON instead of a summary.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The parts of a compiler input that a submission needs. A build-info file has the whole input in one
/// field, next to the version and the output.
#[derive(Default, Deserialize)]
struct Input {
    input: Option<Box<Input>>,
    #[serde(rename = "solcLongVersion", alias = "compiler_version")]
    version: Option<String>,
    /// From Hardhat 3: the name that a file has in the project, and the one in the input.
    #[serde(rename = "userSourceNameMap", default)]
    names: BTreeMap<String, String>,
    #[serde(default)]
    language: String,
    #[serde(default)]
    sources: BTreeMap<String, Source>,
    /// Foundry and Vyper before 0.4 keep these apart. In a submission they are files like any other.
    #[serde(default)]
    interfaces: BTreeMap<String, Source>,
    settings: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
struct Source {
    content: Option<String>,
    /// What an interface can have instead.
    abi: Option<Value>,
}

fn read_input(path: &Path) -> Result<Input> {
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let language = match path.extension().and_then(|ext| ext.to_str()) {
        Some("sol") => "solidity",
        Some("vy") => "vyper",
        _ => {
            let mut file: Input = serde_json::from_str(&text)
                .with_context(|| format!("{} is no compiler input", path.display()))?;
            let input = match file.input.take() {
                Some(input) => Input {
                    version: file.version,
                    names: file.names,
                    ..*input
                },
                None => file,
            };
            ensure!(
                !input.sources.is_empty(),
                "{} has no sources; Foundry only writes them with `forge build --build-info`",
                path.display()
            );
            return Ok(input);
        }
    };
    // Only the name of the file, because the directories above it are nobody's business.
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let content = Some(text);
    Ok(Input {
        language: language.into(),
        sources: BTreeMap::from([(name.into_owned(), Source { content, abi: None })]),
        ..Input::default()
    })
}

/// The release that a contract names, if a compiler for `language` made it.
fn named_release(runtime: &[u8], language: &str) -> Option<String> {
    let metadata = evm_re::split_executable(runtime).1?;
    let compiler = if language == "vyper" { "vyper" } else { "solc" };
    let is_right = metadata.compiler.as_deref() == Some(compiler);
    metadata.compiler_version.filter(|_| is_right)
}

/// `contract` with the name that its file has in the input. Hardhat 3 shows `contracts/A.sol:A`, but the
/// compiler gets `project/contracts/A.sol`.
fn contract_in_input(contract: &str, input: &Input) -> Result<String> {
    let Some((file, name)) = contract.rsplit_once(':') else {
        return Ok(contract.into());
    };
    let file = input.names.get(file).map_or(file, String::as_str);
    let files: Vec<&str> = input.sources.keys().map(String::as_str).collect();
    // Without a file it is `:Name`, as on Sourcify.
    ensure!(
        file.is_empty() || files.contains(&file),
        "the input has no file {file:?}, only {}",
        files.join(", ")
    );
    Ok(format!("{file}:{name}"))
}

/// The contract that the input asks for. `vyper -f solc_json` writes every file that a contract needs, but
/// names only that one in `outputSelection`.
fn selected_contract(input: &Input) -> Option<String> {
    let settings = input.settings.as_ref()?;
    let mut files = settings.get("outputSelection")?.as_object()?.keys();
    let file = files.next().filter(|_| files.next().is_none())?;
    let name = file.rsplit('/').next()?.strip_suffix(".vy")?;
    Some(format!("{file}:{name}"))
}

/// What `venom` can have in the settings of Vyper 0.5.
const VENOM: [&str; 12] = [
    "disableAlgebraicOptimization",
    "disableAssertElimination",
    "disableBranchOptimization",
    "disableCSE",
    "disableDeadStoreElimination",
    "disableInlining",
    "disableLoadElimination",
    "disableMem2Var",
    "disableRemoveUnusedVariables",
    "disableSCCP",
    "disableSimplifyCFG",
    "inlineThreshold",
];

/// `vyper -f solc_json` of 0.5 writes some settings with names that Vyper itself does not read, such as
/// `disable_cse` in `venom_flags`. Without them, it would compile something else.
fn rename_settings(settings: &mut Map<String, Value>) -> Result<()> {
    if let Some(value) = settings.remove("disable_static_exceptions") {
        settings.insert("disableStaticExceptions".into(), value);
    }
    let Some(Value::Object(mut flags)) = settings.remove("venom_flags") else {
        return Ok(());
    };
    // The one that `optimize` sets.
    flags.remove("level");
    let mut venom = Map::new();
    for (flag, value) in flags {
        let letters = flag.replace('_', "");
        let name = VENOM
            .iter()
            .find(|name| name.eq_ignore_ascii_case(&letters));
        let name = name.with_context(|| format!("unknown setting {flag:?} in venom_flags"))?;
        venom.insert((*name).into(), value);
    }
    settings.insert("venom".into(), venom.into());
    Ok(())
}

/// Context, prefix, and target of the remapping `context:prefix=target`.
fn parts(remapping: &str) -> (&str, &str, &str) {
    let (import, target) = remapping.split_once('=').unwrap_or((remapping, ""));
    let (context, prefix) = import.split_once(':').unwrap_or(("", import));
    (context, prefix, target)
}

fn is_absolute(path: &str) -> bool {
    path.starts_with('/') || path.get(1..3) == Some(":/")
}

/// The directory that `path` is in, with a `/` at the end. That of `a/b/` is `a/`.
fn directory(path: &str) -> &str {
    let path = path.strip_suffix('/').unwrap_or(path);
    &path[..path.rfind('/').map_or(0, |end| end + 1)]
}

/// Some tools name sources by their whole path on this machine. No submission can have such a name, so cut
/// the directory that all of them start with, also where the settings or the contract name a file, and
/// return it. Only the digest that solc writes behind the code covers the names.
fn cut_common_directory(submission: &mut SubmissionBundle) -> Option<String> {
    let names = || submission.sources.keys().map(String::as_str);
    let settings = submission.compiler_settings.iter();
    let remappings = settings.filter_map(|settings| settings.get("remappings")?.as_array());
    // A remapping can lead to a directory further up. It keeps the last part of its name.
    let mapped = remappings.flatten().filter_map(Value::as_str);
    let mapped = mapped.flat_map(|text| {
        let (context, _, target) = parts(text);
        [context, target]
    });
    let mapped = mapped.filter(|path| names().any(|name| name.starts_with(path)));
    let paths = names().chain(mapped).filter(|path| is_absolute(path));
    let common = paths.map(directory).reduce(|mut common, other| {
        while !other.starts_with(common) {
            common = directory(common);
        }
        common
    })?;
    // Without `/` or `C:/` alone, the names would still tell where things are on this machine, and without
    // `/home/` they would start with the name of a user.
    let is_shared = |directory: &str| {
        let above = ["/home/", "/Users/"]
            .iter()
            .any(|users| directory.ends_with(users));
        above || directory.matches('/').count() < 2
    };
    let common = Some(common)
        .filter(|common| !is_shared(common))?
        .to_string();

    let cut = |path: &str| path.strip_prefix(&common).unwrap_or(path).to_string();
    let files = submission.sources.iter();
    let sources: BTreeMap<_, _> = files
        .map(|(name, text)| (cut(name), text.clone()))
        .collect();
    if sources.len() < submission.sources.len() {
        return None; // Two files would have the same name.
    }
    submission.sources = sources;
    submission.contract_name = submission.contract_name.as_deref().map(cut);
    let Some(settings) = &mut submission.compiler_settings else {
        return Some(common);
    };
    if let Some(Value::Array(remappings)) = settings.get_mut("remappings") {
        for remapping in remappings {
            let Some(text) = remapping.as_str() else {
                continue;
            };
            let (context, _, target) = parts(text);
            let import = &text[..text.len() - target.len()];
            // Without a context, it starts with the prefix, and that is the start of an import.
            let import = if is_absolute(context) {
                cut(import)
            } else {
                import.into()
            };
            *remapping = (import + &cut(target)).into();
        }
    }
    if let Some(Value::Object(libraries)) = settings.get_mut("libraries") {
        let all = std::mem::take(libraries).into_iter();
        libraries.extend(all.map(|(library, value)| (cut(&library), value)));
    }
    if let Some(Value::Array(paths)) = settings.get_mut("search_paths") {
        for path in paths {
            if let Some(text) = path.as_str().filter(|text| is_absolute(text)) {
                *path = cut(&format!("{}/", text.trim_end_matches('/'))).into();
            }
        }
    }
    Some(common)
}

/// Leave out of the settings what names a file or directory of this machine, and return it. Sources have
/// relative names, so none of them can use such a remapping, library, or search path, and the code stays
/// the same. Only the digest that solc writes behind the code covers the settings as well.
fn leave_out_local_paths(submission: &mut SubmissionBundle) -> Vec<String> {
    let mut left_out = Vec::new();
    let Some(settings) = &mut submission.compiler_settings else {
        return left_out;
    };
    let mut check = |text: &str, stays: bool| {
        if !stays {
            left_out.push(text.to_string());
        }
        stays
    };
    let is_usable = |path: &str| path.is_empty() || is_source_path(path);
    if let Some(Value::Array(remappings)) = settings.get_mut("remappings") {
        remappings.retain(|remapping| {
            let text = remapping.as_str().unwrap_or_default();
            // An import starts with the prefix, so that can be any text.
            let (context, prefix, target) = parts(text);
            let mut contents = submission.sources.values();
            let mut is_imported = |prefix| contents.any(|text| text.contains(prefix));
            let stays = is_usable(context)
                && is_usable(target)
                && (is_usable(prefix) || is_imported(prefix));
            check(text, stays)
        });
    }
    if let Some(Value::Object(libraries)) = settings.get_mut("libraries") {
        // `File.sol`, or `File.sol:Name` in metadata.
        libraries.retain(|library, _| check(library, is_usable(library)));
    }
    if let Some(Value::Array(paths)) = settings.get_mut("search_paths") {
        paths.retain(|path| {
            let path = path.as_str().unwrap_or_default();
            check(path, is_usable(path))
        });
    }
    left_out
}

/// Verify the submission without the files that the contract does not use, or with all of them if that is
/// better. A project has many that do not belong to it. Nobody else should get them, and one can have a
/// license that does not allow it.
fn verify(
    submission: &SubmissionBundle,
    target: &[u8],
    compilers: &Compilers,
) -> Result<(SubmissionBundle, VerificationReport)> {
    let check = |submission: &SubmissionBundle| verify_project(submission, target, compilers);
    if let Some(solc) = &compilers.solc
        && submission.language.eq_ignore_ascii_case("solidity")
    {
        let compiled = compile_submission_with_solc(submission, solc, target)?;
        if compiled.names_used_files && !compiled.maybe_unused.is_empty() {
            let smaller = check(&submission.without(&compiled.maybe_unused))?;
            if smaller.1.tier >= Some(VerificationTier::BytecodeExecMatch) {
                return Ok(smaller);
            }
            // `viaIR` can name functions after numbers that count the declarations of all files.
            return match check(submission) {
                Ok(all) if all.1.tier > smaller.1.tier => Ok(all),
                _ => Ok(smaller),
            };
        }
    }
    check(submission)
}

/// How many contracts are named if the submission wants one that is not there.
const MAX_NAMES: usize = 20;

/// The same error, with the names that `--contract` can have if it has none of them.
fn with_contract_names(err: Error, submission: &SubmissionBundle, compilers: &Compilers) -> Error {
    let names = match err.is::<NoSuchContract>() {
        true => contract_names(submission, compilers).unwrap_or_default(),
        false => Vec::new(),
    };
    if names.is_empty() {
        return err;
    }
    let more = names.len().saturating_sub(MAX_NAMES);
    let more = match more {
        0 => String::new(),
        more => format!(", and {more} more"),
    };
    let names = names[..names.len().min(MAX_NAMES)].join(", ");
    err.context(format!("--contract can be {names}{more}"))
}

/// The report, and what is different if the code is not the same.
#[derive(Serialize)]
struct Verified<'a> {
    #[serde(flatten)]
    report: &'a VerificationReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<&'a CodeComparison>,
    /// How it was compiled, if that had to be found out.
    #[serde(skip_serializing_if = "Option::is_none")]
    found_settings: Option<&'a FoundSettings>,
    /// How many files name no license. Only the submitter can know if those may be published.
    #[serde(skip_serializing_if = "Option::is_none")]
    files_without_license: Option<usize>,
}

/// How many files do not name a license, if there are some.
fn without_license(submission: &SubmissionBundle) -> Option<usize> {
    let files = submission.sources.values();
    let without = files.filter(|source| !names_license(source)).count();
    (without > 0).then_some(without)
}

/// `text` as one word for a shell. A build-info file can come from anybody, and so can the names in it.
fn quoted(text: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "_-./:@+".contains(c);
    if text.chars().all(is_plain) {
        return text.into();
    }
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// What was found out, as options for the next time.
fn in_options(found: &FoundSettings, unknown: Unknown) -> String {
    let FoundSettings {
        contract_name,
        compiler_version,
        optimizer_runs,
        via_ir,
        evm_version,
        compiled,
        refused,
        alike_percent,
        equal_releases,
    } = found;
    let is_about_compiler = unknown.release || unknown.settings;
    let mut out = if is_about_compiler {
        let ways = compiled + refused;
        format!("of {ways} ways to compile it, {compiled} work, and this one")
    } else {
        "of the contracts in the sources, this one".to_string()
    };
    out += &format!(" is most like the contract ({alike_percent} %):");
    if let Some(name) = contract_name {
        out += &format!(" --contract {}", quoted(name));
    }
    if is_about_compiler {
        out += &format!(" --compiler-version {compiler_version}");
    }
    if unknown.settings {
        if let Some(runs) = optimizer_runs {
            out += &format!(" --optimizer-runs {runs}");
        }
        if let Some(version) = evm_version {
            out += &format!(" --evm-version {version}");
        }
        if *via_ir {
            out += " --via-ir";
        }
    }
    if !equal_releases.is_empty() {
        out += &format!(". Just as much with {}", equal_releases.join(" "));
    }
    out
}

/// If fewer instructions than this are the same, in percent, the settings may be wrong. Another number or
/// operator in the source of a real contract leaves at least 97, and the optimizer, turned on or off, at
/// most 80: instructions such as `POP` are everywhere.
const SAME_WITH_RIGHT_SETTINGS: usize = 85;

/// How many differences the text shows. The first ones are often the reason for the others.
const DIFFERENCES_SHOWN: usize = 10;

/// Such as `ipfs, solc 0.8.28`. The compiler is the last one of the keys.
fn in_words(metadata: &Metadata) -> String {
    let mut words = metadata.keys.join(", ");
    if let Some(version) = &metadata.compiler_version {
        words += &format!(" {version}");
    }
    if words.is_empty() {
        words += "none";
    }
    words
}

/// What to change, so that the compiler writes the metadata of the target.
fn how_to_get(target: &Metadata, compiled: &Metadata) -> String {
    let release = match &target.compiler_version {
        Some(version) if target.compiler_version != compiled.compiler_version => version,
        // Seen in the output of 0.4.6, 0.4.7, 0.5.8, and 0.5.9.
        None if target.keys.iter().any(|key| key == "bzzr0") => {
            "0.4.7 to 0.5.8, which do not name themselves"
        }
        None if target.keys.is_empty() => {
            return "Releases before 0.4.7 write none, and from 0.8.18 on the settings under `metadata` can say so: \
                    `appendCBOR: false`. For a .sol file they do"
                .to_string();
        }
        _ => {
            return "The release of the compiler, the settings under `metadata`, and `pragma experimental` \
                    decide what it has"
                .to_string();
        }
    };
    format!(
        "Compile with release {release}. If it refuses the source, change what the `pragma` allows"
    )
}

/// Where the code is not the same, for whoever wants to change the source.
///
/// `can_search`: nobody has tried other settings, but `--find-settings` can.
fn explain(submission: &SubmissionBundle, comparison: &CodeComparison, can_search: bool) -> String {
    let CodeComparison {
        metadata,
        missing_functions,
        extra_functions,
        extra_names,
        other_names,
        same_functions,
        different_functions,
        is_cut_off,
        compared_instructions: compared,
        same_instructions: same,
        differences,
        more_differences,
    } = comparison;
    let mut out = "compared with the contract, ".to_string();
    out += &if *compared == 0 {
        "nothing is certain yet: no function has the same name, or enough of the same code\n"
            .to_string()
    } else {
        format!("{same} of {compared} instructions are the same\n")
    };
    if same * 100 < compared * SAME_WITH_RIGHT_SETTINGS {
        out += "  So few that the version or the settings of the compiler may be wrong: optimizer, runs, \
                viaIR, EVM version\n";
        if can_search {
            out += "  To try the usual ones: --find-settings\n";
        }
    }
    if let Some(OtherMetadata { target, compiled }) = metadata {
        out += &format!(
            "  the metadata behind the code is another one\n    contract: {}\n    yours:    {}\n  {}\n",
            in_words(target),
            in_words(compiled),
            how_to_get(target, compiled)
        );
    }
    // Nobody knows a function of their own by its selector.
    let named = |selector: &String| match extra_names.get(selector) {
        Some(name) => format!("{selector}={name}"),
        None => selector.clone(),
    };
    let extra_functions = &extra_functions.iter().map(named).collect();
    let lists = [
        ("only in the contract", missing_functions),
        ("only in your code", extra_functions),
        ("same instructions", same_functions),
        ("different", different_functions),
    ];
    for (what, functions) in lists {
        if !functions.is_empty() {
            out += &format!("  functions, {what}: {}\n", functions.join(" "));
        }
    }
    for other in other_names {
        let OtherName {
            target,
            compiled,
            signature,
            is_same,
            same_percent,
        } = other;
        let yours = signature.as_ref().unwrap_or(compiled);
        out += &if *is_same {
            format!(
                "  {target} has the same instructions as your {yours}, only the name is another one\n"
            )
        } else if other.is_guess() {
            format!(
                "  {target} is compared with your {yours}, but that is a guess: only {same_percent} % of their \
                 instructions are the same\n"
            )
        } else {
            format!("  {target} is compared with your {yours}, because they are alike\n")
        };
    }
    if !missing_functions.is_empty() {
        // The first one that is ready for it. A search takes minutes, so the code should be right by then.
        let ready = other_names.iter().filter(|other| other.is_same);
        let mut ready = ready.filter_map(|other| Some((&other.target, other.signature.as_ref()?)));
        let (selector, signature) = ready
            .next()
            .map_or(("SELECTOR", "NAME(TYPES)"), |(a, b)| (a, b));
        out += &format!(
            "  If nobody knows the name of one: evm-atlas mine-name {selector} '{signature}'\n"
        );
        if submission.is_via_ir() {
            out += "  With viaIR, a wrong name alone can make the code of other functions different, so find the \
                    names first\n";
        }
    }
    for difference in differences.iter().take(DIFFERENCES_SHOWN) {
        let functions = match &difference.functions[..] {
            [] => "in front of the functions".to_string(),
            some => format!("in {}", some.join(" ")),
        };
        out += &format!(
            "  at {:#06x}, in your code at {:#06x}, {functions}\n",
            difference.target_offset, difference.compiled_offset
        );
        let instructions = [
            ("both:    ", &difference.before),
            ("contract:", &difference.target),
            ("yours:   ", &difference.compiled),
        ];
        for (whose, instructions) in instructions {
            let instructions = match &instructions[..] {
                [] => "-".to_string(),
                some => some.join("; "),
            };
            out += &format!("    {whose} {instructions}\n");
        }
        if let Some(SourceLine {
            file,
            line,
            column,
            text,
        }) = &difference.source
        {
            out += &printable(&format!("    source:   {file}:{line}:{column}: {text}\n"));
        }
    }
    let more = differences.len().saturating_sub(DIFFERENCES_SHOWN) + more_differences;
    if more > 0 {
        out += &format!("  {more} more differences, see --json\n");
    }
    if *is_cut_off {
        out += "  This is not all: there was too much code to compare\n";
    } else if metadata.is_none()
        && differences.is_empty()
        && missing_functions.is_empty()
        && extra_functions.is_empty()
    {
        out += "  Every function has the same instructions. They are in another order, or there is something else \
                in the code that no function gets to\n";
    }
    out
}

pub fn run(args: Args) -> Result<()> {
    let mut input = read_input(&args.input)?;
    let contract_name = match &args.contract {
        Some(contract) => Some(contract_in_input(contract, &input)?),
        None => selected_contract(&input),
    };
    input.settings.as_mut().map_or(Ok(()), rename_settings)?;
    let mut sources = BTreeMap::new();
    for (name, source) in input.sources.into_iter().chain(input.interfaces) {
        let abi = source.abi.map(|abi| abi.to_string());
        let content = source
            .content
            .or(abi)
            .with_context(|| format!("the input has no content for {name:?}, only a link"))?;
        sources.insert(name, content);
    }
    let store = AtlasStore::open_existing(&args.db)?;
    let key = args.address.or(args.codehash.clone()).unwrap_or_default();
    let target = if args.codehash.is_some() {
        store.bytecode_by_codehash(&key)?
    } else {
        store.bytecode_by_address(&key)?
    };
    let target = target.with_context(|| {
        let db = args.db.display();
        format!("{db} has no bytecode for {key}; add it with `evm-atlas fetch`")
    })?;
    let language = input.language.to_lowercase();
    ensure!(
        !args.find_settings || input.settings.is_none(),
        "{} has the settings of the compiler, so --find-settings has nothing to find",
        args.input.display()
    );
    let given = args.compiler_version.or(input.version);
    let release = given.clone().or_else(|| named_release(&target, &language));
    if let Some(version) = release.as_ref().filter(|_| given.is_none()) {
        print_err(printable(&format!(
            "note: compiling with {version}, the release that the contract names"
        )));
    }
    let unknown = Unknown {
        release: release.is_none(),
        settings: args.find_settings,
    };

    let mut submission = SubmissionBundle {
        schema_version: 1,
        codehash: evm_re::keccak256_hex(&target),
        submitter: args.submitter,
        license: args.license,
        language,
        compiler: String::new(),
        compiler_version: release.unwrap_or_default(),
        evm_version: args.evm_version,
        optimizer_runs: args.optimizer_runs,
        via_ir: args.via_ir,
        sources,
        contract_name,
        compiler_settings: input.settings,
        immutable_ranges: Vec::new(),
        compiled_runtime_hex: String::new(),
        pass_name: args.pass_name,
        model: args.model,
    };
    let given = submission.sources.len();
    let compilers = Compilers {
        solc: args.solc,
        vyper: args.vyper,
    };
    let cut = cut_common_directory(&mut submission);
    let mut left_out = leave_out_local_paths(&mut submission);
    let can_search = !unknown.settings && submission.compiler_settings.is_none();
    let search = |submission: &mut SubmissionBundle, unknown| {
        let found = find_settings(submission, &target, &compilers, unknown);
        let found = found.map_err(|err| with_contract_names(err, submission, &compilers))?;
        let options = in_options(&found, unknown);
        print_err(printable(&format!("note: {options}")));
        anyhow::Ok(Some(found))
    };
    let mut found_settings = None;
    if unknown.release || unknown.settings {
        if unknown.release {
            print_err("note: the contract names no release of its compiler, so all are tried");
        }
        found_settings = search(&mut submission, unknown)?;
    }
    let compare = |submission: &SubmissionBundle, report: &VerificationReport| {
        let is_same = report.tier >= Some(VerificationTier::BytecodeExecMatch);
        let compared = (!is_same).then(|| compare_submission(submission, &target, &compilers));
        compared.transpose()
    };
    let as_json = |submission: &SubmissionBundle,
                   report: &VerificationReport,
                   comparison: Option<&CodeComparison>,
                   found_settings: &Option<FoundSettings>| {
        let json = serde_json::to_string_pretty(&Verified {
            report,
            comparison,
            found_settings: found_settings.as_ref(),
            files_without_license: without_license(submission),
        })?;
        print(&format!("{json}\n"))
    };
    let mut names_one = false;
    let (submission, report) = loop {
        let like_target = submission.clone().with_metadata_like(&target);
        let (used, report) = match verify(&like_target, &target, &compilers) {
            // Only the compiler knows how many there are.
            Err(err) if err.is::<SeveralContracts>() && !names_one => {
                let nothing_else = Unknown {
                    release: false,
                    settings: false,
                };
                found_settings = search(&mut submission, nothing_else)?;
                names_one = true;
                continue;
            }
            verified => {
                verified.map_err(|err| with_contract_names(err, &submission, &compilers))?
            }
        };
        if !report.accepted {
            let comparison = compare(&used, &report)?;
            if args.json {
                as_json(&used, &report, comparison.as_ref(), &found_settings)?;
            } else if let Some(comparison) = &comparison {
                print(&explain(&used, comparison, can_search))?;
            }
            bail!("it would be rejected: {}", report.reason.trim());
        }
        submission = used;
        // A path can have been there only for a file that is gone now. The digest behind the code can
        // cover it, so the result without it is another one.
        let more = leave_out_local_paths(&mut submission);
        if more.is_empty() {
            break (submission, report);
        }
        left_out.extend(more);
    };
    // `promote` also has limits for the size of the file.
    let json = read_bundle_json(&submission.published()?[..])?;
    write_atomic(&args.out, &json)?;

    let comparison = compare(&submission, &report)?;
    if args.json {
        return as_json(&submission, &report, comparison.as_ref(), &found_settings);
    }
    let mut out = format!(
        "wrote {}\n  {}\n  files: {} of {given}\n",
        args.out.display(),
        report.reason,
        submission.sources.len(),
    );
    for file in submission.sources.keys() {
        out += &format!("    {file}\n");
    }
    if let Some(directory) = &cut {
        out += &format!(
            "  cut from all names, because it is a directory of this machine: {directory}\n"
        );
    }
    for text in &left_out {
        out += &format!("  left out, because it names a directory of this machine: {text}\n");
    }
    for part in &report.not_checked {
        out += &format!("  not checked: {}\n", part.explain());
    }
    if let Some(without) = without_license(&submission) {
        out += &format!(
            "  not checked: whether you may publish this as {}, because {without} of {} files name no license\n",
            submission.license,
            submission.sources.len()
        );
    }
    if let Some(comparison) = &comparison {
        out += &explain(&submission, comparison, can_search);
    }
    print(&printable(&out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The last part of the name, which is another one for each file of a case.
    fn text_of(file: &str) -> String {
        format!("// {}", file.rsplit('/').next().unwrap())
    }

    fn submission(files: &[&str], contract: &str, settings: Value) -> SubmissionBundle {
        // No text has a path, because a remapping stays if a source seems to import it.
        let sources = files.iter().map(|file| (*file, text_of(file)));
        let bundle = json!({
            "schema_version": 1,
            "codehash": "0x00",
            "submitter": "alice",
            "license": "MIT",
            "language": "solidity",
            "compiler": "solc",
            "compiler_version": "0.8.28",
            "sources": Value::from_iter(sources),
            "contract_name": contract,
            "compiler_settings": settings,
        });
        serde_json::from_value(bundle).unwrap()
    }

    #[test]
    fn names_lose_the_directory_that_all_absolute_ones_start_with() {
        // Files, the directory that is cut, and the names without it.
        let cases: [(&[&str], &str, &[&str]); 6] = [
            (
                &["/srv/a/A.sol", "/srv/a/lib/B.sol"],
                "/srv/a/",
                &["A.sol", "lib/B.sol"],
            ),
            // The start of the text is the same, but not the directory.
            (
                &["/srv/a/A.sol", "/srv/ab/B.sol"],
                "/srv/",
                &["a/A.sol", "ab/B.sol"],
            ),
            (
                &["/srv/A.sol", "/srv/a/b/B.sol", "/srv/a/C.sol"],
                "/srv/",
                &["A.sol", "a/C.sol", "a/b/B.sol"],
            ),
            // Hardhat and Truffle name packages without their directory.
            (
                &["/srv/a/A.sol", "@oz/B.sol"],
                "/srv/a/",
                &["@oz/B.sol", "A.sol"],
            ),
            (
                &["C:/a/A.sol", "C:/a/lib/B.sol"],
                "C:/a/",
                &["A.sol", "lib/B.sol"],
            ),
            (
                &["/é/a/A.sol", "/é/b/B.sol"],
                "/é/",
                &["a/A.sol", "b/B.sol"],
            ),
        ];
        for (files, directory, expected) in cases {
            let contract = format!("{}:A", files[0]);
            let mut bundle = submission(files, &contract, json!({}));
            assert_eq!(
                cut_common_directory(&mut bundle).as_deref(),
                Some(directory),
                "{files:?}"
            );
            assert!(bundle.sources.keys().eq(expected), "{:?}", bundle.sources);
            for (name, text) in &bundle.sources {
                assert_eq!(*text, text_of(name), "{files:?}");
            }
            let file = files[0].strip_prefix(directory).unwrap();
            assert_eq!(bundle.contract_name, Some(format!("{file}:A")));
        }
    }

    #[test]
    fn names_stay_if_a_cut_would_not_help() {
        let cases: [&[&str]; 7] = [
            &["src/A.sol", "lib/B.sol"],
            &["../lib/B.sol", "src/A.sol"],
            // Only the root is common. One of the directories can have the name of a user.
            &["/srv/a/A.sol", "/opt/lib/B.sol"],
            &["C:/a/A.sol", "C:/lib/B.sol"],
            // Different drives do not even have that.
            &["/srv/a/A.sol", "C:/a/B.sol"],
            &["C:/a/A.sol", "D:/a/B.sol"],
            // Two files would have the same name.
            &["/srv/a/A.sol", "A.sol"],
        ];
        for files in cases {
            let mut bundle = submission(files, "A", json!({"remappings": ["b/=/srv/b/"]}));
            let before = bundle.clone();
            assert_eq!(cut_common_directory(&mut bundle), None, "{files:?}");
            assert_eq!(bundle, before);
        }
    }

    #[test]
    fn names_never_start_with_that_of_a_user() {
        for users in ["/home/", "/Users/", "C:/Users/", "/mnt/c/Users/"] {
            let cut = |files: [&str; 2]| {
                let files = files.map(|file| format!("{users}{file}"));
                let mut bundle = submission(&[&files[0], &files[1]], "A", json!({}));
                cut_common_directory(&mut bundle)
            };
            assert_eq!(cut(["alice/A.sol", "shared/B.sol"]), None, "{users}");
            // One directory further down, the user is the same for all of them.
            let own = Some(format!("{users}alice/"));
            assert_eq!(cut(["alice/a/A.sol", "alice/b/B.sol"]), own);
        }
    }

    #[test]
    fn settings_name_the_same_files_as_before() {
        let settings = json!({
            "remappings": [
                7,
                "/srv/a/src/:no target",
                "@oz/=/srv/a/node_modules/@oz/",
                "/srv/a/src/:lib/=/srv/a/lib/",
                "/srv/a/src/:near/=near/",
                "src/:c/=/srv/a/c/",
                "far/=/srv/far/",
                "/srv/a/=here/",
                "near/=near/",
            ],
            "libraries": {"/srv/a/src/L.sol": {"L": "0x11"}, "/srv/far/F.sol": {}, "": {}},
            "search_paths": ["/srv/a", "/srv/a/lib/", "/srv/far", "lib", "."],
        });
        let files = [
            "/srv/a/src/A.sol",
            "/srv/a/node_modules/@oz/O.sol",
            "/srv/a/lib/B.sol",
        ];
        let mut bundle = submission(&files, "A", settings);
        assert_eq!(
            cut_common_directory(&mut bundle).as_deref(),
            Some("/srv/a/")
        );
        let settings = Value::Object(bundle.compiler_settings.clone().unwrap());
        assert_eq!(
            settings,
            json!({
                "remappings": [
                    // solc refuses these two, and so it should.
                    7,
                    "src/:no target",
                    "@oz/=node_modules/@oz/",
                    "src/:lib/=lib/",
                    "src/:near/=near/",
                    "src/:c/=c/",
                    "far/=/srv/far/",
                    // This prefix is the start of an import, and no import has changed.
                    "/srv/a/=here/",
                    "near/=near/",
                ],
                "libraries": {"src/L.sol": {"L": "0x11"}, "/srv/far/F.sol": {}, "": {}},
                "search_paths": ["", "lib/", "/srv/far/", "lib", "."],
            })
        );
        // What is still absolute names something that no source can use.
        let left_out = leave_out_local_paths(&mut bundle);
        let far = [
            "far/=/srv/far/",
            "/srv/a/=here/",
            "/srv/far/F.sol",
            "/srv/far/",
        ];
        assert_eq!(left_out, far);
        assert!(
            !serde_json::to_string(&bundle).unwrap().contains("\"/srv"),
            "{bundle:?}"
        );
    }

    /// All absolute files are in `contracts/`, but the import `@oz/contracts/O.sol` needs the name of the
    /// directory above it.
    #[test]
    fn a_remapping_keeps_the_directory_that_it_leads_to() {
        for (target, directory, file, mapped) in [
            (
                "/srv/lib/@oz/",
                "/srv/lib/",
                "@oz/contracts/O.sol",
                "@oz/=@oz/",
            ),
            (
                "/srv/lib/@oz/contracts/",
                "/srv/lib/@oz/",
                "contracts/O.sol",
                "@oz/=contracts/",
            ),
            (
                "/srv/lib/@oz/contracts/O.sol",
                "/srv/lib/@oz/contracts/",
                "O.sol",
                "@oz/=O.sol",
            ),
            // No file is there, so it does not count.
            (
                "/srv/other/",
                "/srv/lib/@oz/contracts/",
                "O.sol",
                "@oz/=/srv/other/",
            ),
            ("/srv/lib/@", "/srv/lib/", "@oz/contracts/O.sol", "@oz/=@"),
        ] {
            let settings = json!({"remappings": [format!("@oz/={target}")]});
            let files = ["/srv/lib/@oz/contracts/O.sol", "src/A.sol"];
            let mut bundle = submission(&files, "src/A.sol:A", settings);
            assert_eq!(
                cut_common_directory(&mut bundle).as_deref(),
                Some(directory),
                "{target}"
            );
            assert!(
                bundle.sources.keys().eq([file, "src/A.sol"]),
                "{:?}",
                bundle.sources
            );
            let settings = bundle.compiler_settings.unwrap();
            assert_eq!(settings["remappings"], json!([mapped]), "{target}");
            assert_eq!(bundle.contract_name.as_deref(), Some("src/A.sol:A"));
        }
    }

    /// Without its context, the remapping would go, and the import of `x/X.sol` with it.
    #[test]
    fn a_context_can_be_above_all_files() {
        let settings = json!({"remappings": ["/srv/a/:x/=lib/x/", "/srv/b/:y/=lib/y/"]});
        let files = ["/srv/a/src/A.sol", "/srv/a/src/B.sol", "lib/x/X.sol"];
        let mut bundle = submission(&files, "A", settings);
        let directory = cut_common_directory(&mut bundle);
        assert_eq!(directory.as_deref(), Some("/srv/"));
        let names = ["a/src/A.sol", "a/src/B.sol", "lib/x/X.sol"];
        assert!(bundle.sources.keys().eq(names), "{:?}", bundle.sources);
        let settings = bundle.compiler_settings.unwrap();
        // No file is in the second one, so it decides nothing. It stays harmless.
        let remappings = json!(["a/:x/=lib/x/", "b/:y/=lib/y/"]);
        assert_eq!(settings["remappings"], remappings);
    }
}
