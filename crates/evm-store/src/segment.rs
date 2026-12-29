//! Reading and writing segment files (`.ndjson`, `.ndjson.zst`) in constant memory.
//!
//! Export, verification, promotion and rollup all read segments through [`read_segment`]. What one
//! of them accepts, the others accept too, so a promoted segment cannot break a later rollup.

use crate::progress::{
    IndexedContractRef, SegmentKind, SegmentManifestEntry, SourcifyRef, VerifiedSubmissionRecord,
};
use crate::sha256::Sha256;
use crate::verify::{
    HostFault, MAX_RECORD_TEXT_LEN, VerificationTier, is_allowed_submission_license, is_record_text,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zstd::stream::write::Encoder;

pub(crate) type Codehash = [u8; 32];
pub(crate) type Address = [u8; 20];

/// Address in a [`SourcifyRef`] whose contract has no known address.
pub(crate) const NO_ADDRESS: Address = [0; 20];

/// Longest line. Real rows have a few hundred bytes.
const MAX_ROW_BYTES: usize = 64 * 1024;

/// How far a file may expand, beyond the first [`FREE_EXPANSION_BYTES`]. Every row has a hash or an
/// address of its own, which do not compress, so real segments stay below 20. A file of blank lines
/// reaches 30,000.
const MAX_EXPANSION: u64 = 200;
const FREE_EXPANSION_BYTES: u64 = FREE_BYTES;

/// Fewest bytes that a compressed row takes, on average. Rows have an address or a codehash of their
/// own, and 20 random bytes stay 20 bytes: half a million sorted addresses with one code need 23 for
/// each row. Invented ones that count up need 2, while a rollup keeps about 300 bytes for each. So a
/// small file would take all memory, also in every later rollup once it is promoted.
///
/// What counts is the content as [`promote_segment`] compresses it, see [`Origin`].
const MIN_ROW_BYTES: u64 = 8;

/// Compresses a segment as we publish it. Whoever writes one uses this, and so does whoever measures
/// what it will take: the same rows must get the same bytes, because their hash is its name. Ready-made
/// functions such as `zstd::stream::copy_encode` may change their settings with any version. Since 0.14
/// that one announces the size of content below 128 KiB, which gives other bytes.
fn encoder<W: Write>(writer: W) -> io::Result<Encoder<'static, W>> {
    Encoder::new(writer, 3)
}

/// Compress all of `reader` with an [`encoder`].
fn compress(mut reader: impl Read, writer: impl Write) -> io::Result<()> {
    let mut encoder = encoder(writer)?;
    io::copy(&mut reader, &mut encoder)?;
    encoder.finish().map(drop)
}

/// How many compressed bytes the encoder may still owe us. It holds back up to one block, 128 KiB of
/// content, and that is about 800 of the shortest rows, which have 160 bytes.
const HELD_BACK_BYTES: u64 = 8 << 10;

/// How much compressed data may be read before its content appears, beyond twice the content so
/// far. A skippable frame has up to 4 GiB without content, which need no space in a sparse file.
const FREE_OVERHEAD_BYTES: u64 = FREE_BYTES;

/// Smaller in tests, because hashing 16 MiB takes seconds without optimization. It must stay above
/// what `zstd` reads at once, 128 KiB.
const FREE_BYTES: u64 = if cfg!(test) { 1 << 19 } else { 16 << 20 };

/// Sourcify's names for a verified contract.
const SOURCIFY_MATCH_TYPES: &[&str] = &["exact_match", "match"];

/// A row that passed all checks, with its keys decoded.
pub(crate) enum Row {
    Indexed {
        chain_id: u64,
        address: Address,
        codehash: Codehash,
        block_number: Option<u64>,
        source: &'static str,
    },
    Sourcify {
        chain_id: u64,
        address: Address,
        codehash: Codehash,
    },
    Submission {
        codehash: Codehash,
        record: VerifiedSubmissionRecord,
    },
}

fn parse_hex<const N: usize>(what: &str, text: &str) -> Result<[u8; N]> {
    let mut out = [0; N];
    let digits = text.trim();
    let digits = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .unwrap_or(digits);
    hex::decode_to_slice(digits, &mut out)
        .map_err(|_| anyhow::anyhow!("invalid {what} {text:?}"))?;
    Ok(out)
}

pub(crate) fn parse_codehash(text: &str) -> Result<Codehash> {
    parse_hex("codehash", text)
}

pub(crate) fn parse_address(text: &str) -> Result<Address> {
    parse_hex("address", text)
}

fn parse_json<T: DeserializeOwned>(name: &str, line: &[u8]) -> Result<T> {
    serde_json::from_slice(line).with_context(|| format!("invalid {name}"))
}

/// Rows must not carry copies of what they refer to, such as verified source code, whose license may
/// forbid that. Reports show some of these texts. Unknown fields are errors already.
fn check_texts<'a>(texts: impl IntoIterator<Item = (&'a str, Option<&'a String>)>) -> Result<()> {
    for (name, text) in texts {
        ensure!(
            text.is_none_or(|text| is_record_text(text)),
            "{name} has control characters or more than {MAX_RECORD_TEXT_LEN} bytes"
        );
    }
    Ok(())
}

fn parse_row(kind: SegmentKind, line: &[u8]) -> Result<Row> {
    Ok(match kind {
        SegmentKind::Indexed => {
            let row: IndexedContractRef = parse_json("IndexedContractRef", line)?;
            check_texts(row.bytecode_ref.texts())?;
            Row::Indexed {
                chain_id: row.chain_id,
                address: parse_address(&row.address)?,
                codehash: parse_codehash(&row.codehash)?,
                block_number: row.block_number,
                source: row.bytecode_ref.source_name(),
            }
        }
        SegmentKind::SourcifyRefs => {
            let row: SourcifyRef = parse_json("SourcifyRef", line)?;
            ensure!(
                SOURCIFY_MATCH_TYPES.contains(&row.match_type.as_str()),
                "invalid match_type {:?} (expected one of {SOURCIFY_MATCH_TYPES:?})",
                row.match_type
            );
            check_texts([
                ("compiler", row.compiler.as_ref()),
                ("compiler_version", row.compiler_version.as_ref()),
                ("metadata_cid", row.metadata_cid.as_ref()),
            ])?;
            Row::Sourcify {
                chain_id: row.chain_id,
                address: parse_address(&row.address)?,
                codehash: parse_codehash(&row.codehash)?,
            }
        }
        SegmentKind::Submissions => {
            let record: VerifiedSubmissionRecord = parse_json("VerifiedSubmissionRecord", line)?;
            check_texts([
                ("submitter", Some(&record.submitter)),
                ("license", Some(&record.license)),
                ("compiler", record.compiler.as_ref()),
                ("compiler_version", record.compiler_version.as_ref()),
                ("pass_name", record.pass_name.as_ref()),
                ("model", record.model.as_ref()),
            ])?;
            ensure!(!record.submitter.trim().is_empty(), "empty submitter");
            // It names the published bundle, so any other text could lead to another file.
            ensure!(
                record.artifact_sha256.as_deref().is_none_or(is_digest),
                "artifact_sha256 is not a SHA-256 in lowercase hex"
            );
            ensure!(
                is_allowed_submission_license(&record.license),
                "disallowed license {:?}",
                record.license
            );
            ensure!(
                !matches!(
                    record.tier,
                    VerificationTier::Unresolved | VerificationTier::SourcifyRef
                ),
                "invalid submission tier {:?} (submissions must be T0..T3)",
                record.tier
            );
            Row::Submission {
                codehash: parse_codehash(&record.codehash)?,
                record,
            }
        }
    })
}

/// Hashes what is read through it, and fails after `limit` bytes.
struct HashingReader {
    file: File,
    hash: Sha256,
    limit: u64,
}

impl Read for HashingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.hash.update(&buf[..n]);
        if self.hash.len() > self.limit {
            return Err(io::Error::other("too much compressed data without content"));
        }
        Ok(n)
    }
}

/// Counts what is written to it.
struct Length(u64);

impl Write for Length {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_expansion(content: u64, compressed: u64) -> Result<()> {
    ensure!(
        content <= FREE_EXPANSION_BYTES + MAX_EXPANSION.saturating_mul(compressed),
        "compressed segment expands more than {MAX_EXPANSION} times"
    );
    Ok(())
}

fn check_row_bytes(row_count: u64, compressed: u64) -> Result<()> {
    ensure!(
        MIN_ROW_BYTES * row_count <= compressed,
        "rows take less than {MIN_ROW_BYTES} compressed bytes each, too few for an address or a \
         codehash of their own"
    );
    Ok(())
}

/// Who wrote a segment, which decides how its compressed size is measured for [`MIN_ROW_BYTES`] and
/// [`MAX_EXPANSION`].
#[derive(Clone, Copy, PartialEq)]
enum Origin {
    /// Anyone. A compressed file can be padded with skippable frames or empty blocks, which cost
    /// nothing as holes in a sparse file, and a plain one would be published compressed. So the
    /// content is compressed as [`promote_segment`] does it, which takes as long as the rest.
    Unverified,
    /// We did, or the operator vouches for it. All bytes of a compressed file hold content, and a
    /// plain one is not measured.
    Trusted,
}

enum Content {
    Plain(File),
    Zstd(zstd::stream::read::Decoder<'static, BufReader<HashingReader>>),
}

impl Read for Content {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(file) => file.read(buf),
            Self::Zstd(decoder) => decoder.read(buf),
        }
    }
}

pub(crate) fn is_compressed(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "zst")
}

/// Whether this is a SHA-256 as we write it.
fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The SHA-256 that a file is named after, as promoted files are and staged segments can be. Other
/// names state none.
fn digest_in_name(path: &Path) -> Option<&str> {
    let digest = path.file_name()?.to_str()?.split('.').next()?;
    is_digest(digest).then_some(digest)
}

/// Fail if the name states another digest. Most flipped bits leave valid rows that say something else.
pub(crate) fn check_name(path: &Path, sha256: &str) -> Result<()> {
    ensure!(
        digest_in_name(path).is_none_or(|digest| digest == sha256),
        "{} is damaged or was changed: the name states its SHA-256, but it is {sha256}",
        path.display()
    );
    Ok(())
}

/// Check a segment that anyone may have written, and describe the file. Accepts nothing that
/// [`promote_segment`] refuses for its compression.
pub(crate) fn verify_segment(path: &Path, kind: SegmentKind) -> Result<SegmentManifestEntry> {
    read_named_segment(path, kind, Origin::Unverified, |_| {})
}

/// Check every row of a segment, pass it to `visit`, and describe the file. If this fails, what
/// `visit` got must not be used: whether the file is damaged is only known at its end.
pub(crate) fn read_segment(
    path: &Path,
    kind: SegmentKind,
    visit: impl FnMut(Row),
) -> Result<SegmentManifestEntry> {
    read_named_segment(path, kind, Origin::Trusted, visit)
}

fn read_named_segment(
    path: &Path,
    kind: SegmentKind,
    origin: Origin,
    mut visit: impl FnMut(Row),
) -> Result<SegmentManifestEntry> {
    let file = File::open(path).with_context(|| format!("failed to read {}", path.display()))?;
    let entry = read_open_segment(file, is_compressed(path), origin, path, kind, |row| {
        visit(row);
        Ok(())
    })?;
    check_name(path, &entry.sha256)?;
    Ok(entry)
}

/// `shown` is the name for messages and the manifest entry. An error of `visit` refuses the segment.
fn read_open_segment(
    file: File,
    compressed: bool,
    origin: Origin,
    shown: &Path,
    kind: SegmentKind,
    mut visit: impl FnMut(Row) -> Result<()>,
) -> Result<SegmentManifestEntry> {
    let mut content = BufReader::with_capacity(
        1 << 16,
        if compressed {
            let reader = HashingReader {
                file,
                hash: Sha256::new(),
                limit: FREE_OVERHEAD_BYTES,
            };
            Content::Zstd(zstd::stream::read::Decoder::new(reader).context("failed to start zstd")?)
        } else {
            Content::Plain(file)
        },
    );

    let mut compressed_again = (origin == Origin::Unverified)
        .then(|| encoder(Length(0)))
        .transpose()?;

    let mut hash = Sha256::new();
    let mut row_count = 0;
    let mut codehashes = HashSet::new();
    let (mut min_block, mut max_block) = (None::<u64>, None::<u64>);
    let mut line = Vec::new();
    for line_number in 1u64.. {
        let at = || format!("{}:{line_number}", shown.display());
        line.clear();
        content
            .by_ref()
            .take(MAX_ROW_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .with_context(|| format!("failed to read {}", at()))?;
        if line.is_empty() {
            break;
        }
        ensure!(
            line.len() <= MAX_ROW_BYTES,
            "row is longer than {MAX_ROW_BYTES} bytes at {}",
            at()
        );
        hash.update(&line);
        let mut so_far = None;
        if let Content::Zstd(decoder) = content.get_mut() {
            let reader = decoder.get_mut().get_mut();
            reader.limit = FREE_OVERHEAD_BYTES + 2 * hash.len();
            so_far = Some(reader.hash.len());
        }
        if let Some(encoder) = &mut compressed_again {
            encoder.write_all(&line)?;
            so_far = Some(encoder.get_ref().0 + HELD_BACK_BYTES);
        }
        if let Some(so_far) = so_far {
            check_expansion(hash.len(), so_far)
                .with_context(|| format!("refused rows up to {}", at()))?;
        }
        let text = line.trim_ascii();
        if text.is_empty() {
            continue;
        }
        let row = parse_row(kind, text).with_context(|| format!("invalid row at {}", at()))?;
        let (Row::Indexed { codehash, .. }
        | Row::Sourcify { codehash, .. }
        | Row::Submission { codehash, .. }) = row;
        codehashes.insert(codehash);
        if let Row::Indexed {
            block_number: Some(b),
            ..
        } = row
        {
            min_block = Some(min_block.map_or(b, |m| m.min(b)));
            max_block = Some(max_block.map_or(b, |m| m.max(b)));
        }
        row_count += 1;
        if let Some(so_far) = so_far {
            check_row_bytes(row_count, so_far)
                .with_context(|| format!("refused rows up to {}", at()))?;
        }
        visit(row).with_context(|| format!("refused row at {}", at()))?;
    }

    if let Some(encoder) = compressed_again {
        let compressed = encoder.finish()?.0;
        check_expansion(hash.len(), compressed)
            .and_then(|()| check_row_bytes(row_count, compressed))
            .with_context(|| format!("refused rows of {}", shown.display()))?;
    }

    let uncompressed_bytes = hash.len();
    let content_sha256 = hash.finish_hex();
    let (compressed_bytes, sha256) = match content.into_inner() {
        Content::Plain(_) => (uncompressed_bytes, content_sha256.clone()),
        Content::Zstd(decoder) => {
            let hash = decoder.finish().into_inner().hash;
            (hash.len(), hash.finish_hex())
        }
    };
    Ok(SegmentManifestEntry {
        kind,
        path: shown.to_string_lossy().into_owned(),
        sha256,
        content_sha256,
        compressed_bytes,
        uncompressed_bytes,
        row_count,
        unique_codehashes: codehashes.len() as u64,
        min_block,
        max_block,
        cid: None,
    })
}

/// A file that is removed unless [`TempFile::rename`] gives it its final name, so that no reader
/// ever sees an incomplete file. The name does not look like one of a segment.
pub(crate) struct TempFile(PathBuf);

impl TempFile {
    pub(crate) fn create(dir: &Path) -> Result<(Self, File)> {
        fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
        let mut n = 0u64;
        loop {
            // Processes in different containers or on different hosts can have the same id, so only
            // a file that did not exist is ours.
            let path = dir.join(format!(".segment-{}-{n}.tmp", std::process::id()));
            match File::create_new(&path) {
                Ok(file) => return Ok((Self(path), file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => n += 1,
                Err(err) => {
                    return Err(err).with_context(|| format!("failed to write {}", path.display()));
                }
            }
        }
    }

    pub(crate) fn rename(mut self, to: &Path) -> Result<()> {
        self.sync()?;
        fs::rename(&self.0, to).with_context(|| format!("failed to replace {}", to.display()))?;
        // Another process may already use the old name again, so `drop` must not remove it.
        self.0.clear();
        Ok(())
    }

    /// As [`TempFile::rename`], but leave a file alone that already has the name, also one that another
    /// process has made a moment ago. Returns whether the name was free.
    pub(crate) fn rename_new(self, to: &Path) -> Result<bool> {
        self.sync()?;
        // Unlike renaming, this fails if the name is taken. `drop` removes the first name.
        match fs::hard_link(&self.0, to) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            // Some file systems, such as FAT, have no hard links. Then only a file that somebody else
            // makes between these two lines is replaced.
            Err(_) if is_missing(to) => self.rename(to).map(|()| true),
            Err(err) => Err(err).with_context(|| format!("failed to create {}", to.display())),
        }
    }

    /// Otherwise a power failure can leave the new name with an empty file.
    fn sync(&self) -> Result<()> {
        // Windows only does this for a file that is open for writing.
        File::options()
            .write(true)
            .open(&self.0)
            .and_then(|file| file.sync_all())
            .with_context(|| format!("failed to write {}", self.0.display()))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

/// How long nobody has written to a temporary file that belongs to no running process any more. Its
/// owner writes all the time, and then only reads it once more before it is renamed.
const ABANDONED_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// Remove what killed processes left in `dir`, where nobody else would: `drop` does not run after a
/// signal. Only the age tells, because a process id can belong to another host. A file that cannot be
/// removed is no reason to fail, it is in nobody's way.
pub(crate) fn remove_abandoned(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let is_abandoned = entry.file_name().to_str().is_some_and(is_temp_name)
            && entry.metadata().is_ok_and(|metadata| {
                // A time in the future has no age.
                let age = metadata.modified().ok().and_then(|at| at.elapsed().ok());
                age.is_some_and(|age| age > ABANDONED_AFTER)
            });
        if is_abandoned {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Whether [`TempFile::create`] gives names like this one.
fn is_temp_name(name: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix(".segment-")
        .and_then(|name| name.strip_suffix(".tmp"))
        .and_then(|numbers| numbers.split_once('-'))
        .is_some_and(|(process, n)| is_number(process) && is_number(n))
}

/// Whether nothing has this name. An error that says something else is no such answer.
fn is_missing(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
}

pub(crate) fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn write_rows<T: Serialize>(out: impl Write, rows: impl Iterator<Item = Result<T>>) -> Result<()> {
    let mut out = BufWriter::new(out);
    for row in rows {
        serde_json::to_writer(&mut out, &row?)?;
        out.write_all(b"\n")?;
    }
    // Flushing `out` would also flush the encoder below it, which ends a block of zstd too early. The
    // same rows would then have another hash than after `promote_segment`.
    out.into_inner().map_err(|err| err.into_error())?;
    Ok(())
}

/// Write rows to `path`, or to a file named after its hash if `path` is a directory. The segment
/// gets its name only after it was read back and passed every check.
pub(crate) fn write_segment<T: Serialize>(
    path: &Path,
    kind: SegmentKind,
    rows: impl Iterator<Item = Result<T>>,
) -> Result<SegmentManifestEntry> {
    let by_hash = path.is_dir();
    let compressed = by_hash || is_compressed(path);
    let dir = if by_hash { path } else { parent_dir(path) };
    let (temp, mut file) = TempFile::create(dir)?;
    if compressed {
        let mut encoder = encoder(&mut file)?;
        write_rows(&mut encoder, rows)?;
        encoder.finish()?;
    } else {
        write_rows(&mut file, rows)?;
    }
    let by_hash_in = by_hash.then_some(path);
    finish_segment(temp, compressed, path, kind, by_hash_in, |_| Ok(()))
}

/// Remembers an error of the reader and ends there, so that a copy only fails if writing does.
struct Source<R> {
    reader: R,
    error: Option<io::Error>,
}

impl<R: Read> Read for Source<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.reader.read(buf) {
            Err(err) if err.kind() != io::ErrorKind::Interrupted => {
                self.error = Some(err);
                Ok(0)
            }
            result => result,
        }
    }
}

/// Copy an untrusted segment from `staging` into `dest_dir`, compressed and named after its hash, if it passes
/// every check, `confirm` included.
///
/// Only the content is copied, and compressed again. A compressed file can hold any other data where
/// decoders skip it, such as source code that must not be published. The same content also gets the
/// same name, however it was compressed.
///
/// It is checked twice. The first check comes before anything is written, because a sparse file of
/// any size costs its owner nothing, but its copy would fill our disk. The second one reads the
/// copy, so changing the staged file meanwhile has no effect.
///
/// The inner error is the fault of the segment, unless it is a [`HostFault`]: then the staged file could
/// not be read. The outer one ends the promotion. A segment that is refused is lost to its contributor,
/// so a full disk or a damaged catalog must not look like one.
pub(crate) fn promote_segment(
    staging: &Path,
    staged: &Path,
    kind: SegmentKind,
    dest_dir: &Path,
    confirm: impl FnMut(Row) -> Result<()>,
) -> Result<Result<SegmentManifestEntry>> {
    let checked = open_staged(staging, staged).and_then(|file| {
        let entry = read_open_segment(
            file.try_clone()?,
            is_compressed(staged),
            Origin::Unverified,
            staged,
            kind,
            |_| Ok(()),
        )?;
        check_name(staged, &entry.sha256)?;
        Ok((file, entry))
    });
    let refused = |err| Ok(Err(mark_host_fault(err)));
    let (mut file, entry) = match checked {
        Ok(checked) => checked,
        Err(err) => return refused(err),
    };
    file.rewind()?;
    let file = file.take(entry.compressed_bytes);
    let reader: Box<dyn Read> = if is_compressed(staged) {
        Box::new(zstd::stream::read::Decoder::new(file)?)
    } else {
        Box::new(file)
    };
    let mut source = Source {
        reader: reader.take(entry.uncompressed_bytes),
        error: None,
    };
    let (temp, mut copy) = TempFile::create(dest_dir)?;
    compress(&mut source, &mut copy)
        .with_context(|| format!("failed to copy {}", staged.display()))?;
    if let Some(err) = source.error {
        return refused(anyhow!(err).context(format!("failed to read {}", staged.display())));
    }
    let dest_dir = Some(dest_dir);
    match finish_segment(temp, true, staged, kind, dest_dir, confirm) {
        // The copy is ours, and so is the catalog that `confirm` asks. Neither has bad content.
        Err(err)
            if err
                .chain()
                .any(|e| e.is::<io::Error>() || e.is::<rusqlite::Error>()) =>
        {
            Err(err.context(format!("could not check {}", staged.display())))
        }
        result => Ok(result),
    }
}

fn finish_segment(
    temp: TempFile,
    compressed: bool,
    shown: &Path,
    kind: SegmentKind,
    by_hash_in: Option<&Path>,
    visit: impl FnMut(Row) -> Result<()>,
) -> Result<SegmentManifestEntry> {
    let file = File::open(&temp.0)?;
    let mut entry = read_open_segment(file, compressed, Origin::Trusted, shown, kind, visit)?;
    if let Some(dir) = by_hash_in {
        let path = dir.join(format!("{}.ndjson.zst", entry.sha256));
        entry.path = path.to_string_lossy().into_owned();
        temp.rename(&path)?;
    } else {
        temp.rename(shown)?;
    }
    Ok(entry)
}

/// Segment files among `inputs` and in directories below them, sorted.
pub(crate) fn collect_segment_files(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for input in inputs {
        if input.is_file() {
            files.push(input.clone());
        } else if input.is_dir() {
            collect_files(input, false, &is_segment_name, &mut files)?;
        } else {
            bail!("segment path does not exist: {}", input.display());
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

/// Files that a contributor staged at `path` or below, sorted. Links are listed instead of followed,
/// because they can form cycles and lead out of the staging directory. Directories that cannot be
/// read are listed as well. [`open_staged`] fails for both, and says why.
pub(crate) fn collect_staged_files(
    path: &Path,
    wanted: impl Fn(&Path) -> bool,
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => collect_files(path, true, &wanted, &mut files)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => files.push(path.to_path_buf()),
    }
    files.sort();
    Ok(files)
}

/// Mark an error of the operating system as a [`HostFault`]. It says nothing about what is in a staged
/// file: too many files are open, the disk has a bad sector, or the file is not readable for us. So
/// the file may be good. The exception is a path that is too long, which no later run can read either.
pub(crate) fn mark_host_fault(err: anyhow::Error) -> anyhow::Error {
    let is_ours = err.chain().any(|cause| {
        // Decoders have errors of the same type, but without a number.
        cause.downcast_ref::<io::Error>().is_some_and(|err| {
            err.raw_os_error().is_some() && err.kind() != io::ErrorKind::InvalidFilename
        })
    });
    if is_ours && !err.is::<HostFault>() {
        err.context(HostFault)
    } else {
        err
    }
}

/// Open a file below `staging`, unless reading it could block, never end, or show a file from
/// elsewhere. The directories above it are checked too: one can have become a link since the files
/// were listed. Does not protect against an owner who replaces one between the check and the opening.
pub(crate) fn open_staged(staging: &Path, path: &Path) -> Result<File> {
    // Checked before opening: opening a FIFO would block.
    let file_type = fs::symlink_metadata(path)?.file_type();
    ensure!(!file_type.is_symlink(), "symbolic links cannot be staged");
    if file_type.is_dir() {
        // It is only listed if it could not be read. If it can be now, another run will find more.
        fs::read_dir(path)?;
        return Err(anyhow!("the directory could not be read before").context(HostFault));
    }
    ensure!(file_type.is_file(), "not a regular file");
    let listed = fs::canonicalize(staging)?.join(path.strip_prefix(staging)?);
    ensure!(
        fs::canonicalize(path)? == listed,
        "a directory above it was replaced by a symbolic link"
    );
    Ok(File::open(path)?)
}

fn collect_files(
    dir: &Path,
    staged: bool,
    wanted: &impl Fn(&Path) -> bool,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    // Only one directory is open at a time, however deep they are.
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let mut list = || -> Result<()> {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let mut file_type = entry.file_type()?;
                let refused = staged && file_type.is_symlink();
                if !staged && file_type.is_symlink() {
                    // Behind it could be a volume that is not mounted, with most of the segments.
                    file_type = fs::metadata(&path)
                        .with_context(|| format!("the link {} leads nowhere", path.display()))?
                        .file_type();
                }
                if file_type.is_dir() {
                    dirs.push(path);
                } else if refused || wanted(&path) {
                    out.push(path);
                }
            }
            Ok(())
        };
        match list() {
            Err(_) if staged => out.push(dir),
            listed => {
                listed.with_context(|| format!("failed to read directory {}", dir.display()))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn is_segment_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let name_or_stem = name.strip_suffix(".zst").unwrap_or(name);
            !name.starts_with('.')
                && (name_or_stem.ends_with(".ndjson") || name_or_stem.ends_with(".jsonl"))
        })
}

#[cfg(test)]
#[path = "segment_tests.rs"]
mod tests;
