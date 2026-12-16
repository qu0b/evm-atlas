//! Deterministic verification for source/decompilation submissions against target EVM bytecode.
//!
//! Assigns an objective [`VerificationTier`] without trusting submitters:
//! - [`VerificationTier::BytecodeExact`] (`T0`): bit-for-bit `keccak256` match including metadata.
//! - [`VerificationTier::BytecodeExecMatch`] (`T1`): bit-for-bit executable bytecode match after
//!   stripping trailing Solidity/Vyper CBOR auxdata and masking bounded immutable/library ranges.
//! - [`VerificationTier::RevmEquivalent`] (`T2`): reserved for differential `revm` execution proofs.
//! - [`VerificationTier::CandidateCompiled`] (`T3`): compiles to valid runtime bytecode matching
//!   recovered `evm-re` ABI selectors/proxy structure.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tiny_keccak::{Hasher, Keccak};

/// Maximum length in bytes of a single immutable or linked-library mask range (one EVM word).
pub const MAX_SINGLE_IMMUTABLE_RANGE_LEN: usize = 32;

/// Maximum fraction of executable bytecode bytes that may be masked as immutables/libraries (25%).
pub const MAX_IMMUTABLE_MASK_PCT: usize = 25;

/// Permissive SPDX license expressions accepted for decompiled source submissions.
pub const ALLOWED_SUBMISSION_LICENSES: &[&str] = &[
    "CC0-1.0",
    "MIT",
    "Apache-2.0",
    "MIT OR Apache-2.0",
    "Apache-2.0 OR MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Unlicense",
];

/// Objective verification tier for a `codehash` in the global progress index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTier {
    Unresolved,
    CandidateCompiled,
    RevmEquivalent,
    BytecodeExecMatch,
    BytecodeExact,
    SourcifyRef,
}

impl VerificationTier {
    /// Strict precedence rank (`SourcifyRef > BytecodeExact > BytecodeExecMatch > RevmEquivalent > CandidateCompiled > Unresolved`).
    pub fn rank(self) -> u8 {
        match self {
            Self::Unresolved => 0,
            Self::CandidateCompiled => 1,
            Self::RevmEquivalent => 2,
            Self::BytecodeExecMatch => 3,
            Self::BytecodeExact => 4,
            Self::SourcifyRef => 5,
        }
    }

    pub fn is_covered(self) -> bool {
        !matches!(self, Self::Unresolved)
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            Self::SourcifyRef => "S ",
            Self::BytecodeExact => "T0",
            Self::BytecodeExecMatch => "T1",
            Self::RevmEquivalent => "T2",
            Self::CandidateCompiled => "T3",
            Self::Unresolved => "  ",
        }
    }
}

/// Byte range inside executable runtime bytecode representing a constructor immutable or linked library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutableRange {
    pub offset: usize,
    pub len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Self-contained contributor submission bundle for a single target `codehash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionBundle {
    pub schema_version: u32,
    pub codehash: String,
    pub submitter: String,
    pub license: String,
    pub language: String,
    pub compiler: String,
    pub compiler_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimizer_runs: Option<u32>,
    #[serde(default)]
    pub via_ir: bool,
    #[serde(default)]
    pub sources: BTreeMap<String, String>,
    /// Optional target contract name when `sources` declares multiple contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_name: Option<String>,
    #[serde(default)]
    pub immutable_ranges: Vec<ImmutableRange>,
    /// Hex-encoded compiled runtime bytecode (`0x...` or bare hex; optional when verifying with `--solc`).
    #[serde(default)]
    pub compiled_runtime_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Detailed deterministic verification report for a submission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub accepted: bool,
    pub tier: Option<VerificationTier>,
    pub target_codehash: String,
    pub compiled_codehash: String,
    pub target_raw_len: usize,
    pub target_exec_len: usize,
    pub compiled_raw_len: usize,
    pub compiled_exec_len: usize,
    pub masked_bytes: usize,
    pub first_mismatch_offset: Option<usize>,
    pub selector_precision: f64,
    pub selector_recall: f64,
    pub selector_f1: f64,
    pub reason: String,
}

/// Compute lowercase `0x`-prefixed Keccak-256 hex digest.
pub fn keccak256_hex(bytes: &[u8]) -> String {
    let mut k = Keccak::v256();
    k.update(bytes);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    format!("0x{}", hex::encode(out))
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (zero external dependencies).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute lowercase hex SHA-256 digest (without `0x` prefix, matching manifest convention).
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Check whether `license` is in the explicit permissive SPDX allowlist for submissions.
pub fn is_allowed_submission_license(license: &str) -> bool {
    let trimmed = license.trim();
    ALLOWED_SUBMISSION_LICENSES.contains(&trimmed)
}

/// Decode `0x`-prefixed or bare hex bytecode string.
pub fn decode_hex_bytecode(raw: &str) -> Result<Vec<u8>> {
    let cleaned: String = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        bail!("hex bytecode has odd length ({})", cleaned.len());
    }
    hex::decode(&cleaned).context("invalid hex bytecode")
}

/// Validate immutable/library byte mask ranges against `exec_len` to prevent wildcard masking abuse.
pub fn validate_immutable_ranges(ranges: &[ImmutableRange], exec_len: usize) -> Result<Vec<bool>> {
    let mut mask = vec![false; exec_len];
    if ranges.is_empty() {
        return Ok(mask);
    }
    if exec_len == 0 {
        bail!("immutable_ranges cannot be specified for empty executable bytecode");
    }

    let mut total_masked = 0usize;
    for r in ranges {
        if r.len == 0 || r.len > MAX_SINGLE_IMMUTABLE_RANGE_LEN {
            bail!(
                "immutable range at offset {} has invalid length {} (allowed: 1..={})",
                r.offset,
                r.len,
                MAX_SINGLE_IMMUTABLE_RANGE_LEN
            );
        }
        let end = r
            .offset
            .checked_add(r.len)
            .ok_or_else(|| anyhow::anyhow!("immutable range overflow at offset {}", r.offset))?;
        if end > exec_len {
            bail!(
                "immutable range [{}..{}) exceeds executable bytecode length {}",
                r.offset,
                end,
                exec_len
            );
        }
        for slot in &mut mask[r.offset..end] {
            if *slot {
                bail!("overlapping immutable ranges around offset {}", r.offset);
            }
            *slot = true;
            total_masked += 1;
        }
    }

    // Cap total masked bytes: <= 25% of exec_len, with a 20-byte exception for minimal clones
    // (e.g., 45-byte EIP-1167 proxy carrying a 20-byte target address), strictly < exec_len.
    let pct_cap = (exec_len * MAX_IMMUTABLE_MASK_PCT) / 100;
    let max_allowed = pct_cap.max(20).min(exec_len.saturating_sub(1));
    if total_masked > max_allowed {
        bail!(
            "total masked immutable bytes ({total_masked}) exceeds maximum allowed ({max_allowed}) for exec_len={exec_len}"
        );
    }

    Ok(mask)
}

fn executable_slice(bytecode: &[u8]) -> &[u8] {
    match evm_re::metadata::parse_metadata(bytecode) {
        Some(meta) if meta.offset <= bytecode.len() => &bytecode[..meta.offset],
        _ => bytecode,
    }
}

fn prf(tp: usize, pred: usize, gt: usize) -> (f64, f64, f64) {
    if pred == 0 && gt == 0 {
        return (1.0, 1.0, 1.0);
    }
    let p = if pred == 0 {
        0.0
    } else {
        tp as f64 / pred as f64
    };
    let r = if gt == 0 { 0.0 } else { tp as f64 / gt as f64 };
    let f1 = if p + r == 0.0 {
        0.0
    } else {
        (2.0 * p * r) / (p + r)
    };
    (p, r, f1)
}

/// Deterministically verify compiled runtime bytecode against `target_runtime`.
pub fn verify_compiled_bytecode(
    target_runtime: &[u8],
    compiled_runtime: &[u8],
    immutable_ranges: &[ImmutableRange],
) -> VerificationReport {
    let target_codehash = keccak256_hex(target_runtime);
    let compiled_codehash = keccak256_hex(compiled_runtime);
    let target_exec = executable_slice(target_runtime);
    let compiled_exec = executable_slice(compiled_runtime);

    // Tier 0: Exact bit-for-bit bytecode match (including metadata).
    if target_runtime == compiled_runtime && !target_runtime.is_empty() {
        return VerificationReport {
            accepted: true,
            tier: Some(VerificationTier::BytecodeExact),
            target_codehash,
            compiled_codehash,
            target_raw_len: target_runtime.len(),
            target_exec_len: target_exec.len(),
            compiled_raw_len: compiled_runtime.len(),
            compiled_exec_len: compiled_exec.len(),
            masked_bytes: 0,
            first_mismatch_offset: None,
            selector_precision: 1.0,
            selector_recall: 1.0,
            selector_f1: 1.0,
            reason: "exact runtime bytecode match (T0)".to_string(),
        };
    }

    if compiled_runtime.is_empty() {
        return VerificationReport {
            accepted: false,
            tier: None,
            target_codehash,
            compiled_codehash,
            target_raw_len: target_runtime.len(),
            target_exec_len: target_exec.len(),
            compiled_raw_len: 0,
            compiled_exec_len: 0,
            masked_bytes: 0,
            first_mismatch_offset: Some(0),
            selector_precision: 0.0,
            selector_recall: 0.0,
            selector_f1: 0.0,
            reason: "compiled runtime bytecode is empty".to_string(),
        };
    }

    // Validate immutable ranges strictly before checking T1.
    let mask = match validate_immutable_ranges(immutable_ranges, target_exec.len()) {
        Ok(m) => m,
        Err(err) => {
            return VerificationReport {
                accepted: false,
                tier: None,
                target_codehash,
                compiled_codehash,
                target_raw_len: target_runtime.len(),
                target_exec_len: target_exec.len(),
                compiled_raw_len: compiled_runtime.len(),
                compiled_exec_len: compiled_exec.len(),
                masked_bytes: 0,
                first_mismatch_offset: None,
                selector_precision: 0.0,
                selector_recall: 0.0,
                selector_f1: 0.0,
                reason: format!("invalid immutable_ranges: {err}"),
            };
        }
    };
    let masked_bytes = mask.iter().filter(|&&b| b).count();

    // Tier 1: Executable bytecode match after CBOR stripping and bounded immutable masks.
    let mut first_mismatch = None;
    if target_exec.len() == compiled_exec.len() && !target_exec.is_empty() {
        for i in 0..target_exec.len() {
            if !mask[i] && target_exec[i] != compiled_exec[i] {
                first_mismatch = Some(i);
                break;
            }
        }
        if first_mismatch.is_none() {
            return VerificationReport {
                accepted: true,
                tier: Some(VerificationTier::BytecodeExecMatch),
                target_codehash,
                compiled_codehash,
                target_raw_len: target_runtime.len(),
                target_exec_len: target_exec.len(),
                compiled_raw_len: compiled_runtime.len(),
                compiled_exec_len: compiled_exec.len(),
                masked_bytes,
                first_mismatch_offset: None,
                selector_precision: 1.0,
                selector_recall: 1.0,
                selector_f1: 1.0,
                reason: if masked_bytes > 0 {
                    format!(
                        "executable bytecode match after CBOR strip and {masked_bytes} masked immutable bytes (T1)"
                    )
                } else {
                    "executable bytecode match after CBOR metadata strip (T1)".to_string()
                },
            };
        }
    } else {
        let min_len = target_exec.len().min(compiled_exec.len());
        first_mismatch = (0..min_len)
            .find(|&i| !mask.get(i).copied().unwrap_or(false) && target_exec[i] != compiled_exec[i])
            .or(Some(min_len));
    }

    // Tier 3: Compiled candidate with verified ABI selector / proxy structural alignment.
    let (target_analysis, _, _) = evm_re::analyze_bytecode(target_runtime);
    let (compiled_analysis, _, _) = evm_re::analyze_bytecode(compiled_runtime);

    let gt_sels: BTreeSet<&str> = target_analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    let pred_sels: BTreeSet<&str> = compiled_analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.as_str())
        .collect();
    let tp = gt_sels.intersection(&pred_sels).count();
    let (selector_precision, selector_recall, selector_f1) =
        prf(tp, pred_sels.len(), gt_sels.len());

    let abi_aligned = if !gt_sels.is_empty() {
        selector_f1 >= 0.80
    } else {
        pred_sels.is_empty() && target_analysis.proxy.kind == compiled_analysis.proxy.kind
    };

    if abi_aligned {
        VerificationReport {
            accepted: true,
            tier: Some(VerificationTier::CandidateCompiled),
            target_codehash,
            compiled_codehash,
            target_raw_len: target_runtime.len(),
            target_exec_len: target_exec.len(),
            compiled_raw_len: compiled_runtime.len(),
            compiled_exec_len: compiled_exec.len(),
            masked_bytes,
            first_mismatch_offset: first_mismatch,
            selector_precision,
            selector_recall,
            selector_f1,
            reason: format!(
                "compiled candidate matches recovered ABI (selector_f1={selector_f1:.4}, T3)"
            ),
        }
    } else {
        VerificationReport {
            accepted: false,
            tier: None,
            target_codehash,
            compiled_codehash,
            target_raw_len: target_runtime.len(),
            target_exec_len: target_exec.len(),
            compiled_raw_len: compiled_runtime.len(),
            compiled_exec_len: compiled_exec.len(),
            masked_bytes,
            first_mismatch_offset: first_mismatch,
            selector_precision,
            selector_recall,
            selector_f1,
            reason: format!(
                "bytecode mismatch and insufficient ABI alignment (selector_f1={selector_f1:.4})"
            ),
        }
    }
}

/// Validate a [`SubmissionBundle`] envelope and verify its compiled runtime against `target_runtime`.
pub fn verify_submission_bundle(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
) -> Result<VerificationReport> {
    if submission.schema_version != 1 {
        bail!(
            "unsupported submission schema_version {} (expected 1)",
            submission.schema_version
        );
    }
    if submission.submitter.trim().is_empty() {
        bail!("submission submitter must not be empty");
    }
    if !is_allowed_submission_license(&submission.license) {
        bail!(
            "submission license {:?} is not in permissive allowlist {:?}",
            submission.license,
            ALLOWED_SUBMISSION_LICENSES
        );
    }
    let expected_codehash = keccak256_hex(target_runtime);
    let claimed_codehash = crate::normalize_hex_lower(&submission.codehash);
    if claimed_codehash != expected_codehash {
        bail!(
            "submission codehash {claimed_codehash} does not match target bytecode codehash {expected_codehash}"
        );
    }
    let compiled = decode_hex_bytecode(&submission.compiled_runtime_hex)
        .context("failed to decode compiled_runtime_hex")?;
    Ok(verify_compiled_bytecode(
        target_runtime,
        &compiled,
        &submission.immutable_ranges,
    ))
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

/// Build a deterministic Solidity Standard JSON Input payload for `solc --standard-json`.
pub fn build_solc_standard_json(submission: &SubmissionBundle) -> Result<serde_json::Value> {
    if !submission.language.eq_ignore_ascii_case("solidity") {
        bail!(
            "solc standard-json runner only supports language=\"solidity\" (got {:?})",
            submission.language
        );
    }
    if submission.sources.is_empty() {
        bail!("submission bundle has empty `sources`; cannot compile with solc");
    }

    let mut sources_obj = serde_json::Map::new();
    for (filename, content) in &submission.sources {
        validate_source_path(filename)?;
        sources_obj.insert(filename.clone(), serde_json::json!({ "content": content }));
    }

    let mut settings = serde_json::Map::new();
    if let Some(runs) = submission.optimizer_runs {
        settings.insert(
            "optimizer".to_string(),
            serde_json::json!({ "enabled": true, "runs": runs }),
        );
    } else {
        settings.insert(
            "optimizer".to_string(),
            serde_json::json!({ "enabled": false }),
        );
    }
    if let Some(evm_ver) = &submission.evm_version {
        settings.insert(
            "evmVersion".to_string(),
            serde_json::Value::String(evm_ver.clone()),
        );
    }
    if submission.via_ir {
        settings.insert("viaIR".to_string(), serde_json::Value::Bool(true));
    }
    settings.insert(
        "outputSelection".to_string(),
        serde_json::json!({
            "*": {
                "*": [
                    "evm.deployedBytecode.object",
                    "evm.deployedBytecode.immutableReferences"
                ]
            }
        }),
    );

    Ok(serde_json::json!({
        "language": "Solidity",
        "sources": sources_obj,
        "settings": settings,
    }))
}

/// Compile `submission.sources` deterministically via `solc_bin --standard-json` and extract
/// `(compiled_runtime_bytes, compiler_immutable_ranges)`.
pub fn compile_submission_with_solc(
    submission: &SubmissionBundle,
    solc_bin: &Path,
) -> Result<(Vec<u8>, Vec<ImmutableRange>)> {
    let std_json = build_solc_standard_json(submission)?;
    let input_bytes = serde_json::to_vec(&std_json)?;

    let mut child = Command::new(solc_bin)
        .arg("--standard-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn solc binary {}", solc_bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&input_bytes)
            .context("failed to write standard-json input to solc stdin")?;
    }

    let output = child
        .wait_with_output()
        .context("failed while waiting for solc")?;
    if !output.status.success() {
        bail!(
            "solc exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)
        .context("failed to parse solc standard-json stdout")?;

    if let Some(errors) = parsed.get("errors").and_then(|v| v.as_array()) {
        let fatal: Vec<String> = errors
            .iter()
            .filter(|e| e.get("severity").and_then(|s| s.as_str()) == Some("error"))
            .map(|e| {
                e.get("formattedMessage")
                    .or_else(|| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("compiler error")
                    .trim()
                    .to_string()
            })
            .collect();
        if !fatal.is_empty() {
            bail!("solc compilation failed: {}", fatal.join("; "));
        }
    }

    let contracts = parsed
        .get("contracts")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow::anyhow!("solc output missing `contracts` object"))?;

    let mut candidates: Vec<(String, String, Vec<ImmutableRange>)> = Vec::new();
    for (_file, file_contracts) in contracts {
        let Some(map) = file_contracts.as_object() else {
            continue;
        };
        for (name, artifact) in map {
            if let Some(want) = &submission.contract_name
                && name != want
            {
                continue;
            }
            let Some(deployed) = artifact.get("evm").and_then(|e| e.get("deployedBytecode")) else {
                continue;
            };
            let Some(obj_hex) = deployed.get("object").and_then(|o| o.as_str()) else {
                continue;
            };
            let trimmed = obj_hex.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut imm_ranges = Vec::new();
            if let Some(imm_map) = deployed
                .get("immutableReferences")
                .and_then(|m| m.as_object())
            {
                for (ast_id, arr) in imm_map {
                    if let Some(items) = arr.as_array() {
                        for item in items {
                            if let (Some(off), Some(len)) = (
                                item.get("start").and_then(|v| v.as_u64()),
                                item.get("length").and_then(|v| v.as_u64()),
                            ) {
                                imm_ranges.push(ImmutableRange {
                                    offset: off as usize,
                                    len: len as usize,
                                    label: Some(format!("immutable_{ast_id}")),
                                });
                            }
                        }
                    }
                }
            }
            imm_ranges.sort_by_key(|r| (r.offset, r.len));
            candidates.push((name.clone(), trimmed.to_string(), imm_ranges));
        }
    }

    if candidates.is_empty() {
        bail!(
            "solc produced no non-empty deployedBytecode.object (contract_name={:?})",
            submission.contract_name
        );
    }
    if candidates.len() > 1 {
        let names: Vec<&str> = candidates.iter().map(|(n, _, _)| n.as_str()).collect();
        bail!(
            "solc produced multiple contracts ({}); specify `contract_name` in submission bundle",
            names.join(", ")
        );
    }

    let (_, obj_hex, imm_ranges) = candidates.into_iter().next().unwrap();
    if obj_hex.contains("__$") {
        bail!("compiled deployedBytecode contains unlinked library placeholder");
    }
    let bytes = decode_hex_bytecode(&obj_hex)
        .context("failed to decode solc deployedBytecode.object hex")?;
    Ok((bytes, imm_ranges))
}

/// Validate a [`SubmissionBundle`] and verify it either via live `solc_bin --standard-json`
/// compilation (when `solc_bin` is `Some`) or via its embedded `compiled_runtime_hex`.
pub fn verify_submission_with_compiler(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    solc_bin: Option<&Path>,
) -> Result<VerificationReport> {
    let Some(bin) = solc_bin else {
        return verify_submission_bundle(submission, target_runtime);
    };

    if submission.schema_version != 1 {
        bail!(
            "unsupported submission schema_version {} (expected 1)",
            submission.schema_version
        );
    }
    if submission.submitter.trim().is_empty() {
        bail!("submission submitter must not be empty");
    }
    if !is_allowed_submission_license(&submission.license) {
        bail!(
            "submission license {:?} is not in permissive allowlist {:?}",
            submission.license,
            ALLOWED_SUBMISSION_LICENSES
        );
    }
    let expected_codehash = keccak256_hex(target_runtime);
    let claimed_codehash = crate::normalize_hex_lower(&submission.codehash);
    if claimed_codehash != expected_codehash {
        bail!(
            "submission codehash {claimed_codehash} does not match target bytecode codehash {expected_codehash}"
        );
    }

    let (compiled, compiler_immutables) = compile_submission_with_solc(submission, bin)?;
    let ranges = if submission.immutable_ranges.is_empty() {
        &compiler_immutables
    } else {
        &submission.immutable_ranges
    };
    Ok(verify_compiled_bytecode(target_runtime, &compiled, ranges))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn verifies_t0_exact_and_t1_cbor_and_immutable_matches() {
        // Minimal runtime + two different Solidity CBOR tails
        let mut exec = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x73];
        exec.extend_from_slice(&[0x11; 20]); // immutable address at offset 6..26
        exec.extend_from_slice(&[0x50, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        // Add padding to exceed 80 bytes so 20-byte mask is <= 25%
        exec.extend_from_slice(&[0x00; 60]);

        let cbor_a = [
            0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x12, 0x20, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a, 0x00, 0x33,
        ];
        let mut cbor_b = cbor_a;
        cbor_b[10] = 0xbb;

        let mut target = exec.clone();
        target.extend_from_slice(&cbor_a);

        // T0 exact
        let r0 = verify_compiled_bytecode(&target, &target, &[]);
        assert!(r0.accepted);
        assert_eq!(r0.tier, Some(VerificationTier::BytecodeExact));

        // T1 different CBOR metadata only
        let mut compiled_diff_cbor = exec.clone();
        compiled_diff_cbor.extend_from_slice(&cbor_b);
        let r1 = verify_compiled_bytecode(&target, &compiled_diff_cbor, &[]);
        assert!(r1.accepted);
        assert_eq!(r1.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(r1.masked_bytes, 0);

        // T1 different immutable address with bounded mask
        let mut compiled_diff_imm = exec.clone();
        for b in &mut compiled_diff_imm[6..26] {
            *b = 0x22;
        }
        compiled_diff_imm.extend_from_slice(&cbor_b);
        let r1_imm = verify_compiled_bytecode(
            &target,
            &compiled_diff_imm,
            &[ImmutableRange {
                offset: 6,
                len: 20,
                label: Some("WETH".into()),
            }],
        );
        assert!(r1_imm.accepted);
        assert_eq!(r1_imm.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(r1_imm.masked_bytes, 20);
    }

    #[test]
    fn rejects_excessive_or_overlapping_immutable_masks() {
        let target = vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let compiled = vec![0x60, 0xff, 0x60, 0xff, 0x01, 0x00];
        let report = verify_compiled_bytecode(
            &target,
            &compiled,
            &[ImmutableRange {
                offset: 0,
                len: 6,
                label: None,
            }],
        );
        assert!(!report.accepted);
        assert!(report.reason.contains("invalid immutable_ranges"));

        let overlap = validate_immutable_ranges(
            &[
                ImmutableRange {
                    offset: 10,
                    len: 20,
                    label: None,
                },
                ImmutableRange {
                    offset: 25,
                    len: 10,
                    label: None,
                },
            ],
            200,
        );
        assert!(overlap.is_err());
    }
}
