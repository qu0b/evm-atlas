//! Turns what a build tool has into a submission that `dataset promote` accepts.

use crate::util::{print, printable};
use anyhow::{Context, Result, ensure};
use evm_store::AtlasStore;
use evm_store::dataset::{read_bundle_json, write_atomic};
use evm_store::verify::{
    Compilers, SubmissionBundle, VerificationReport, VerificationTier,
    compile_submission_with_solc, is_source_path, verify_project,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    /// What was compiled: the input of `solc --standard-json` or `vyper --standard-json`, as
    /// `vyper -f solc_json` writes it, too, a build-info file of Foundry (`forge build --build-info`)
    /// or Hardhat, or one .sol or .vy file.
    pub input: PathBuf,
    /// The contract, as `Name` or `path/File.sol:Name`. Only needed if there are several.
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
    /// solc binary, or directory with one per version, as for verify-submission.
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
    /// Where to write the submission. Nothing is written if it would not be accepted.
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
    // No submission can have a file called `a/../B.sol`, but that is no loss if the contract does not use
    // it. If it does, the error is about this name.
    let names = submission.sources.keys();
    let unusable: Vec<String> = names
        .filter(|name| !is_source_path(name))
        .cloned()
        .collect();
    if !unusable.is_empty()
        && let Ok(smaller) = verify(&submission.without(&unusable), target, compilers)
        && smaller.1.accepted
    {
        return Ok(smaller);
    }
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
    let compiler_version = args
        .compiler_version
        .or(input.version)
        .context("give the version of the compiler with --compiler-version")?;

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

    let mut submission = SubmissionBundle {
        schema_version: 1,
        codehash: evm_re::keccak256_hex(&target),
        submitter: args.submitter,
        license: args.license,
        language: input.language.to_lowercase(),
        compiler: String::new(),
        compiler_version,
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
    let (submission, report) = loop {
        let (used, report) = verify(&submission, &target, &compilers)?;
        ensure!(
            report.accepted,
            "it would be rejected: {}",
            report.reason.trim()
        );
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

    if args.json {
        return print(&format!("{}\n", serde_json::to_string_pretty(&report)?));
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
