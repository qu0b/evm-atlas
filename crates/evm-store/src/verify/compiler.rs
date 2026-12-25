//! What the compiler runners share: finding the compiler, running it, and what it returns.

use super::ImmutableRange;
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Longest time one compilation may take. Large `viaIR` contracts need more than a minute.
pub(super) const COMPILER_TIMEOUT: Duration = Duration::from_secs(600);

/// Runtime bytecode as the compiler emits it: positions whose value is only known at deployment
/// are zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRuntime {
    pub runtime: Vec<u8>,
    /// Immutables, unlinked libraries, and a library's own address. References to the same value
    /// have the same label.
    pub open_ranges: Vec<ImmutableRange>,
    /// Version the compiler reports for itself, e.g. `0.8.28+commit.7893614a`.
    pub compiler_version: String,
    /// The compiler puts no digest of the source into the code, so nothing at its end may differ.
    pub without_digest: bool,
    /// The deployed contract may be longer than `runtime`, but the compiler does not say by how
    /// much. Such a target is never a bytecode match.
    pub unknown_tail: bool,
}

pub(super) fn validate_source_path(name: &str) -> Result<()> {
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

/// `X.Y.Z` or `X.Y.Z-<prerelease>` of a version string, without `v` prefix, commit and platform.
///
/// The commit is not compared: official builds of one release for different platforms have
/// different commits (0.5.11 is `c082d0b4` or `22be8592`). The report names the one that ran.
pub(super) fn release(version: &str) -> &str {
    let version = version.trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    version.split('+').next().unwrap_or(version)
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
    // The version is untrusted and becomes part of a path.
    let parts: Vec<&str> = release.split('.').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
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
    .find(|p| p.is_file())
    .map(|p| std::path::absolute(p).with_context(|| format!("failed to resolve {name} path")))
    .unwrap_or_else(|| bail!("no {name} {release} in {}", path.display()))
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

/// Run `compiler --standard-json` (`name` is for messages). `configure` can change the command, for example its environment.
pub(super) fn run_standard_json(
    name: &str,
    compiler: &Path,
    input: Vec<u8>,
    timeout: Duration,
    configure: impl FnOnce(&mut Command),
) -> Result<Vec<u8>> {
    let dir = EmptyDir::new()?;
    let mut command = Command::new(compiler);
    command.arg("--standard-json");
    configure(&mut command);
    let mut child = command
        .current_dir(&dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {name} binary {}", compiler.display()))?;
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
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        let mut buf = Vec::new();
        let read = stdout.read_to_end(&mut buf).map(|_| buf);
        let _ = sender.send((read, errors.join().unwrap_or_default()));
    });
    let Ok((stdout, stderr)) = finished.recv_timeout(timeout) else {
        stop(&mut child);
        bail!("{name} did not finish within {} seconds", timeout.as_secs());
    };
    let status = child
        .wait()
        .context("failed while waiting for the compiler")?;
    if !status.success() {
        bail!(
            "{name} exited with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        );
    }
    stdout.context("failed to read compiler output")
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
        bail!("{name} compilation failed: {}", errors.join("; "));
    }
    Ok(())
}
