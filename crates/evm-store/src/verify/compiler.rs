//! What the compiler runners share: finding the compiler, running it, and what it returns.

use super::{ImmutableRange, SubmissionBundle};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Marks an error that is no fault of the submission: it could not be checked on this machine, now.
#[derive(Debug)]
pub(crate) struct HostFault;

impl fmt::Display for HostFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not be checked on this machine")
    }
}

/// The sources have several contracts, and the submission does not say which one it is for.
#[derive(Debug)]
pub struct SeveralContracts(pub(super) Vec<String>);

impl fmt::Display for SeveralContracts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.0.join(", ");
        write!(
            f,
            "the sources have multiple contracts ({names}); specify `contract_name` in submission bundle \
             (`new-submission --contract`)"
        )
    }
}

impl std::error::Error for SeveralContracts {}

/// No contract in the sources that has code is the one of this name.
#[derive(Debug)]
pub struct NoSuchContract(pub(super) Option<String>);

impl fmt::Display for NoSuchContract {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.0.as_deref().unwrap_or("contract");
        write!(f, "there is no {name} with code in the sources")
    }
}

impl std::error::Error for NoSuchContract {}

/// What one compilation may use. The sources are untrusted, and a few lines can ask for more than any
/// machine has: if every contract creates the two before it, each is 1.6 times as large as the last.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// CPU time of each process, in whole seconds. Reaching it is the fault of the submission. Not
    /// every system can limit it (Windows cannot).
    pub cpu: Duration,
    /// Time on the clock. A compiler only computes, so if it reaches this limit and not the other,
    /// the machine was busy.
    pub time: Duration,
    /// Address space of each process, in KiB. Not every system can limit it (macOS cannot).
    pub memory_kib: u64,
    pub output_bytes: usize,
}

/// The largest of 42 mainnet contracts needed 620 MB and printed 5 MB. Large `viaIR` contracts need more
/// than a minute.
pub(super) const COMPILER_LIMITS: Limits = Limits {
    cpu: Duration::from_secs(600),
    time: Duration::from_secs(1800),
    memory_kib: 4 << 20,
    output_bytes: 64 << 20,
};

/// How long a compiler may take to print its version. The official Vyper binaries need a second.
const VERSION_TIME: Duration = Duration::from_secs(60);

/// How much of a compiler's messages is kept. They quote the sources, so they can be of any size.
const MAX_MESSAGE_BYTES: usize = 4096;

/// The code of a contract that is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    /// What is at its address.
    Runtime,
    /// What created it: the constructor, and the runtime code that it returns.
    Creation,
}

impl Part {
    /// Its name in the `evm` output of solc and Vyper.
    pub fn key(self) -> &'static str {
        match self {
            Self::Runtime => "deployedBytecode",
            Self::Creation => "bytecode",
        }
    }
}

/// Runtime bytecode as the compiler emits it: positions whose value is only known at deployment
/// are zero. Or creation code, where only libraries are open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRuntime {
    pub runtime: Vec<u8>,
    /// Immutables, unlinked libraries, and a library's own address. References to the same value
    /// have the same label.
    pub open_ranges: Vec<ImmutableRange>,
    /// Digests of the source in the metadata of embedded contracts (a factory carries the code of
    /// its children). They change with comments and file paths, so they need not match.
    pub embedded_digests: Vec<Range<usize>>,
    /// Version the compiler reports for itself, e.g. `0.8.28+commit.7893614a`.
    pub compiler_version: String,
    /// The compiler puts no digest of the source into the code, so nothing at its end may differ.
    pub without_digest: bool,
    /// Files of the submission that the contract may not use: those that the compiler does not name in
    /// its metadata, or all but the file of the contract if it does not say.
    pub maybe_unused: Vec<String>,
    /// Whether the compiler says which files the contract uses.
    pub names_used_files: bool,
    /// Functions by selector, such as `setFee(uint256)`, if the compiler says how they are called.
    pub signatures: BTreeMap<String, String>,
}

/// The same submission with white space at the end of each file. This changes the digests of the
/// source, and nothing else in the code.
pub(super) fn with_other_white_space(submission: &SubmissionBundle) -> SubmissionBundle {
    let mut changed = submission.clone();
    for content in changed.sources.values_mut() {
        content.push('\n');
    }
    changed
}

/// Longest name of a source file or a library, in bytes. They are kept once for each contract or
/// reference, of which a few characters of source make another one.
pub(super) const MAX_NAME_LEN: usize = 1024;

pub(super) fn validate_source_path(name: &str) -> Result<()> {
    if name.len() > MAX_NAME_LEN {
        bail!(
            "invalid source path in submission bundle: {} bytes, and at most {MAX_NAME_LEN} are allowed",
            name.len()
        );
    }
    // Windows has absolute names with a drive, and solc writes them with slashes: `C:/src/A.sol`.
    let has_drive =
        matches!(name.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic());
    let scheme = name.split_once(':').map_or("", |(scheme, _)| scheme);
    if name.trim().is_empty()
        || name.starts_with('/')
        || has_drive
        || scheme.eq_ignore_ascii_case("file")
        || name.contains('\\')
        || name.contains(char::is_control)
        || name.split('/').any(|seg| seg == "..")
    {
        bail!(
            "invalid source path {name:?} in submission bundle: use a relative path without \"..\", \
             backslashes, and control characters. If the files keep their order, new names only change the digest of the source"
        );
    }
    Ok(())
}

/// Whether a source of a submission can have this name, or be in a directory of this name.
pub fn is_source_path(name: &str) -> bool {
    validate_source_path(name).is_ok()
}

/// The file and the name in `contract_name`: `Name`, or `path/File.sol:Name` where several files
/// declare the same name. Sourcify has `:Name` for contracts compiled before solc 0.4.9, which did not
/// know the file. No source can have an empty path, so this does not name one.
pub(super) fn wanted_contract(submission: &SubmissionBundle) -> (Option<&str>, Option<&str>) {
    match submission.contract_name.as_deref() {
        Some(name) => match name.rsplit_once(':') {
            Some((file, name)) => (Some(file).filter(|file| !file.is_empty()), Some(name)),
            None => (None, Some(name)),
        },
        None => (None, None),
    }
}

/// `X.Y.Z`, `X.Y.Z-<prerelease>` or `X.Y.Zb<n>` of a version string, without `v` prefix, commit and platform.
///
/// The commit is not compared: official builds of one release for different platforms have
/// different commits (0.5.11 is `c082d0b4` or `22be8592`). The report names the one that ran.
pub(super) fn release(version: &str) -> &str {
    let version = version.trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    version.split('+').next().unwrap_or(version)
}

/// The version of Solar in one like `0.8.39+commit.a849fe3d.solar.0.3.1`, the form in its metadata.
/// Solar is another compiler for Solidity. The release is that of the solc it is compatible with.
pub(super) fn solar_version(version: &str) -> Option<&str> {
    version.trim().split_once(".solar.").map(|(_, solar)| solar)
}

/// Whether a compiler that says it is `printed` is the one that a submission `wants`.
///
/// Tools write the same prerelease as `0.1.0-beta.17` (Sourcify, GitHub), `0.1.0beta17` (Vyper
/// itself), and `0.1.0b17` (PyPI).
pub(super) fn is_release(printed: &str, wants: &str) -> bool {
    // Records and published bundles take the name of the compiler from this part of the version.
    if solar_version(printed) != solar_version(wants) {
        return false;
    }
    // solc before 0.4.0 prints `0.3.5-48238c9f/Release-Linux/g++/Interpreter`, also if it is a
    // nightly. Then only the commit tells which one it is.
    let old = printed.split_once('/').and_then(|(v, _)| v.split_once('-'));
    if let Some((numbers, commit)) = old {
        let (wanted, is_prerelease) = match release(wants).split_once('-') {
            Some((wanted, _)) => (wanted, true),
            None => (release(wants), false),
        };
        let wanted_commit = wants.trim().split_once("+commit.").map(|(_, c)| c);
        return numbers == wanted
            && (!is_prerelease
                || wanted_commit.is_some_and(|c| c.len() > 6 && commit.starts_with(c)));
    }
    let parts = |version: &str| -> Vec<Vec<u8>> {
        let version = release(version).replace("alpha", "a").replace("beta", "b");
        let is_same = |a: &u8, b: &u8| {
            a.is_ascii_digit() == b.is_ascii_digit()
                && a.is_ascii_alphanumeric()
                && b.is_ascii_alphanumeric()
        };
        let parts = version.as_bytes().chunk_by(is_same);
        let parts = parts.filter(|part| part[0].is_ascii_alphanumeric());
        parts.map(<[u8]>::to_vec).collect()
    };
    parts(printed) == parts(wants)
}

/// Find the compiler `name`: `path` itself, or the binary for `version` in a directory laid out like
/// the ones `solc-select`, `svm` and `vvm` maintain, or with `v<version>/<name>` files.
pub(super) fn resolve_compiler(path: &Path, name: &str, version: &str) -> Result<PathBuf> {
    if !path.is_dir() {
        // Compilation runs in another directory. A bare name is looked up in PATH.
        return if path.components().count() > 1 {
            std::path::absolute(path).with_context(|| format!("failed to resolve {name} path"))
        } else {
            Ok(path.to_path_buf())
        };
    }
    let release = release(version);
    // The version is untrusted and becomes part of a path. Prereleases have more after the numbers:
    // `0.5.3-nightly.2018.12.20`, `0.4.1b4`.
    let mut parts = release.splitn(3, '.');
    let mut number = || {
        parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let numbered = number()
        && number()
        && parts
            .next()
            .is_some_and(|p| p.starts_with(|c: char| c.is_ascii_digit()));
    if !numbered
        || !release
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        bail!("invalid compiler_version {version:?} in submission bundle");
    }
    let file = format!("{name}-{release}");
    [
        path.join(&file),
        path.join(&file).join(&file),
        path.join(release).join(&file),
        path.join(format!("v{release}")).join(name),
    ]
    .into_iter()
    // `vvm` adds `.exe` on Windows, `solc-select` does not.
    .flat_map(|p| {
        let mut with_suffix = p.clone().into_os_string();
        with_suffix.push(std::env::consts::EXE_SUFFIX);
        [p, with_suffix.into()]
    })
    .find(|p| p.is_file())
    .map(|p| std::path::absolute(p).with_context(|| format!("failed to resolve {name} path")))
    .unwrap_or_else(|| {
        // Whether such a version exists is not known here.
        Err(anyhow!("no {name} {release} in {}", path.display()).context(HostFault))
    })
}

/// The releases of the compiler `name` that [`resolve_compiler`] finds in a directory, the newest first. Of a
/// single compiler, the one that it says it is.
pub(super) fn installed(path: &Path, name: &str) -> Result<Vec<String>> {
    if !path.is_dir() {
        let limits = Limits {
            time: VERSION_TIME,
            ..COMPILER_LIMITS
        };
        let compiler = resolve_compiler(path, name, "")?;
        let options = ["--version".to_string()];
        let output = run_compiler(name, &compiler, &options, Vec::new(), limits, |_| {})?;
        let output = String::from_utf8_lossy(&output);
        let version = printed_version(&output).with_context(|| {
            let path = path.display();
            format!("{path} does not say which release it is, so give it with --compiler-version")
        })?;
        // What is published names no platform. solc before 0.4.0 has it behind a dash, see [`is_release`].
        let version = match version.split_once('/') {
            Some((version, _)) => version.split('-').next().unwrap_or(version),
            None if solar_version(version).is_some() => version,
            None => release(version),
        };
        return Ok(vec![version.to_string()]);
    }
    let files = fs::read_dir(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut releases = Vec::new();
    for file in files {
        let file = file?.file_name();
        let file = file.to_string_lossy();
        let file = file
            .strip_suffix(std::env::consts::EXE_SUFFIX)
            .unwrap_or(&file);
        let of_name = file
            .strip_prefix(name)
            .and_then(|file| file.strip_prefix('-'));
        let release = of_name.or(file.strip_prefix('v')).unwrap_or(file);
        if resolve_compiler(path, name, release).is_ok() {
            releases.push(release.to_string());
        }
    }
    releases.sort_by_cached_key(|release| std::cmp::Reverse((numbers(release), release.clone())));
    releases.dedup();
    Ok(releases)
}

/// The numbers in a release. The newer one has the larger ones.
pub(super) fn numbers(release: &str) -> Vec<u64> {
    let numbers = release.split(|c: char| !c.is_ascii_digit());
    numbers.filter_map(|number| number.parse().ok()).collect()
}

/// A new, empty working directory, so that the compiler finds no files besides the sources it is given.
struct EmptyDir(PathBuf);

impl EmptyDir {
    fn new() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("evm-atlas-compile-{}-{id}", std::process::id()));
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

/// Fail if `compiler` cannot be started. This is a mistake of whoever chose it, not of a submission.
/// What is in a directory of compilers is only known when a version is needed.
pub(super) fn check_compiler(name: &str, compiler: &Path) -> Result<()> {
    if !compiler.is_dir() {
        Command::new(compiler)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .with_context(|| format!("cannot run {name} binary {}", compiler.display()))?;
    }
    Ok(())
}

/// Stop a compiler and what it started. The official Vyper binaries unpack themselves and compile
/// in a child process. They pass SIGTERM on to it, but SIGKILL would leave it running.
fn stop(child: &mut Child) {
    #[cfg(unix)]
    {
        // The standard library can only send SIGKILL. `kill` is part of every POSIX shell.
        let asked = Command::new("sh")
            .args(["-c", "kill -TERM \"$0\"", &child.id().to_string()])
            .stderr(Stdio::null())
            .status();
        if asked.is_ok_and(|status| status.success()) {
            // The official Vyper binaries need 0.1 seconds, this allows 5.
            for _ in 0..250 {
                if !matches!(child.try_wait(), Ok(None)) {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Sent by the system if the machine runs out of memory. A compiler that reaches its own limit fails
/// to allocate, and ends in another way.
const SIGKILL: i32 = 9;
/// Sent by the system if a process reaches its limit of CPU time.
const SIGXCPU: i32 = 24;

/// The signal that ended the compiler.
fn signal(status: ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = {
        let _ = status;
        None
    };
    signal
}

/// The command `compiler`, with limited memory and CPU time where the system supports it.
fn limited_command(compiler: &Path, limits: Limits) -> Command {
    #[cfg(unix)]
    let command = {
        // The standard library cannot set limits. The shell replaces itself with the compiler, so
        // signals reach it. The limit of CPU time is a soft one: at a hard one the system sends
        // SIGKILL, as it does without memory. That signal can write a file with all memory of the
        // process, hence `-c 0`. The variables are those that shells add; Vyper's output depends on
        // the number of them.
        const SCRIPT: &str = "ulimit -c 0 2>/dev/null; ulimit -v \"$0\" 2>/dev/null; \
             ulimit -S -t \"$1\" 2>/dev/null; shift; unset PWD OLDPWD SHLVL; exec \"$@\"";
        let mut command = Command::new("sh");
        command
            .args(["-c", SCRIPT, &limits.memory_kib.to_string()])
            .arg(limits.cpu.as_secs().max(1).to_string())
            .arg(compiler);
        command
    };
    #[cfg(not(unix))]
    let command = {
        let _ = (limits.memory_kib, limits.cpu);
        Command::new(compiler)
    };
    command
}

/// The beginning of `message`, cut to [`MAX_MESSAGE_BYTES`].
pub(crate) fn shorten(message: &str) -> String {
    let message = message.trim();
    if message.len() <= MAX_MESSAGE_BYTES {
        return message.to_string();
    }
    let mut end = MAX_MESSAGE_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} [...]", &message[..end])
}

/// Run `compiler --standard-json`, see [`run_compiler`].
pub(super) fn run_standard_json(
    name: &str,
    compiler: &Path,
    input: Vec<u8>,
    limits: Limits,
    configure: impl FnOnce(&mut Command),
) -> Result<Vec<u8>> {
    let options = ["--standard-json".to_string()];
    run_compiler(name, compiler, &options, input, limits, configure)
}

/// Run `compiler` with `input` as stdin and return its stdout (`name` is for messages). `configure`
/// can change the command, for example its environment.
pub(super) fn run_compiler(
    name: &str,
    compiler: &Path,
    options: &[String],
    input: Vec<u8>,
    limits: Limits,
    configure: impl FnOnce(&mut Command),
) -> Result<Vec<u8>> {
    let dir = EmptyDir::new().context(HostFault)?;
    let mut command = limited_command(compiler, limits);
    command.args(options);
    configure(&mut command);
    let mut child = command
        .current_dir(&dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {name} binary {}", compiler.display()))
        .context(HostFault)?;
    let mut stdin = child.stdin.take().context("compiler stdin is not piped")?;
    let mut stdout = child
        .stdout
        .take()
        .context("compiler stdout is not piped")?;
    let mut stderr = child
        .stderr
        .take()
        .context("compiler stderr is not piped")?;

    // A compiler that stops early closes stdin; its exit status and stderr say why.
    thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let (sender, finished) = mpsc::channel();
    thread::spawn(move || {
        let errors = thread::spawn(move || {
            let mut buf = Vec::new();
            // Read everything, or the compiler would wait. Keep one byte more than is shown.
            let _ = (&mut stderr)
                .take(MAX_MESSAGE_BYTES as u64 + 1)
                .read_to_end(&mut buf);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            buf
        });
        let mut buf = Vec::new();
        let read = (&mut stdout)
            .take(limits.output_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .map(|_| buf);
        // The compiler may still be running if it has more to print.
        let _ = match read {
            Ok(buf) if buf.len() > limits.output_bytes => sender.send(None),
            read => sender.send(Some((read, errors.join().unwrap_or_default()))),
        };
    });
    let (stdout, stderr) = match finished.recv_timeout(limits.time) {
        Ok(Some(output)) => output,
        Ok(None) => {
            stop(&mut child);
            bail!("{name} printed more than {} bytes", limits.output_bytes);
        }
        Err(_) => {
            stop(&mut child);
            let seconds = limits.time.as_secs();
            return Err(
                anyhow!("{name} did not finish within {seconds} seconds").context(HostFault)
            );
        }
    };
    let status = child
        .wait()
        .context("failed while waiting for the compiler")
        .context(HostFault)?;
    match signal(status) {
        Some(SIGKILL) => {
            return Err(anyhow!("{name} exited with {status}").context(HostFault));
        }
        Some(SIGXCPU) => bail!(
            "{name} used more than {} seconds of CPU time",
            limits.cpu.as_secs()
        ),
        _ => {}
    }
    if !status.success() {
        bail!(
            "{name} exited with {status}: {}",
            shorten(&String::from_utf8_lossy(&stderr))
        );
    }
    stdout.context("failed to read compiler output")
}

/// The version in the output of `--version`. solc prints `Version: 0.8.28+commit.7893614a.Linux.g++`
/// after its name, Vyper only `0.3.10+commit.91361694`. Solar prints that of Solidity first, and then
/// `Solc-Compatible Version:`, the one in its metadata.
fn printed_version(output: &str) -> Option<&str> {
    let version = output.rsplit_once("Version:").map_or(output, |(_, v)| v);
    let version = version.split_whitespace().next()?;
    let is_version = version.starts_with(|c: char| c.is_ascii_digit()) && version.contains('.');
    is_version.then_some(version)
}

/// Run `compiler` for a submission that wants `version`, and `read` its output. If one of them fails,
/// find out whether that says anything about the submission.
///
/// It does not if the compiler is another release. It does not either if the compiler gave no output
/// and cannot even print its version: a file is missing or damaged, there is no space to unpack it, or
/// it was not made for this machine.
pub(super) fn run_and_read<T>(
    name: &str,
    compiler: &Path,
    version: &str,
    run: impl FnOnce() -> Result<Vec<u8>>,
    read: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    match run() {
        Ok(output) => {
            read(&output).map_err(|err| whose_fault(name, compiler, version, Some(&output), err))
        }
        Err(err) => Err(whose_fault(name, compiler, version, None, err)),
    }
}

/// The release that a compiler names in its output. Vyper does so next to its errors as well, solc never does.
fn named_release(name: &str, output: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Output {
        compiler: String,
    }
    let output: Output = serde_json::from_slice(output).ok()?;
    let release = output.compiler.strip_prefix(name)?.strip_prefix('-')?;
    Some(release.to_string())
}

fn whose_fault(
    name: &str,
    compiler: &Path,
    version: &str,
    output: Option<&[u8]>,
    err: anyhow::Error,
) -> anyhow::Error {
    if err.is::<HostFault>() {
        return err;
    }
    let ask = || -> Result<Option<String>> {
        let limits = Limits {
            time: VERSION_TIME,
            ..COMPILER_LIMITS
        };
        let options = ["--version".to_string()];
        let printed = run_compiler(name, compiler, &options, Vec::new(), limits, |_| {})?;
        Ok(printed_version(&String::from_utf8_lossy(&printed)).map(str::to_string))
    };
    // To ask Vyper takes as long as to compile a small contract.
    let is = match output.and_then(|output| named_release(name, output)) {
        Some(named) => Ok(Some(named)),
        None => ask(),
    };
    match is {
        // A wrapper may only know the options for compiling.
        Err(_) if output.is_some() => err,
        Err(broken) => {
            anyhow!("{name} does not work, not even with --version: {broken:#}").context(HostFault)
        }
        Ok(Some(other)) if !is_release(&other, version) => anyhow!(
            "the submission needs {name} {}, and {} is {}",
            version.trim(),
            compiler.display(),
            shorten(&other)
        )
        .context(HostFault),
        Ok(_) => err,
    }
}

/// Fail with the messages of severity `error`, if the output has any.
pub(super) fn check_errors(name: &str, errors: &[Value]) -> Result<()> {
    let errors: Vec<&str> = errors
        .iter()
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
        bail!("{name} compilation failed: {}", shorten(&errors.join("; ")));
    }
    Ok(())
}

#[cfg(test)]
#[path = "compiler_tests.rs"]
mod tests;
